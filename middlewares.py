"""
Centraliza seguridad y encabezados para toda la app.
Importa `build_app_security` en tu `main.py`.
"""

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse
import secrets
from urllib.parse import urlparse
from collections import defaultdict, deque
import time
from starlette.responses import JSONResponse

from app.config import settings

# DEBUG_MIDDLEWARE ────────────────────────────────────────────────────────────
from app.debug_logging import DebugLoggerMiddleware

# ──── CSRF ────────────────────────────────────────────────────────────────────
class CSRFMiddleware(BaseHTTPMiddleware):
    EXEMPT_PATHS = {
        "/api/token",
        "/api/csrf-init",          # ⬅ nuevo handshake
        "/api/verify-email",       # evita atascar el link del correo
        "/docs",
        "/login",
        "/register",
        "/api/register",
        "/openapi.json",
        "/", "/index.html", "/favicon.ico",
        "/api/payments/webhooks/stripe",  
    }
    STATIC_PREFIXES = ("/static",)  # sirve build de React

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        # ① Si NO es ruta /api, lo dejamos pasar de inmediato
        if not path.startswith("/api"):
            return await call_next(request)

        # ② Si es una ruta exenta (OPTIONS, estáticos, handshakes, etc.)
        if (
            request.method == "OPTIONS"
            or path in self.EXEMPT_PATHS
            or any(path.startswith(p) for p in self.STATIC_PREFIXES)
        ):
            return await call_next(request)

        # ③ Validación CSRF habitual
        csrf_cookie = request.cookies.get("csrf_token")
        csrf_header = request.headers.get("x-csrf-token")
        if not csrf_cookie or csrf_cookie != csrf_header:
            return PlainTextResponse("CSRF token inválido", status_code=403)

        return await call_next(request)
    
# ──── Ratelimiter ──────────────────────────────────────────────

class RateLimitMiddleware(BaseHTTPMiddleware):
    WINDOW = 60          # segundos
    MAX_HITS = 10
    TARGET_PATH = {"/api/token", "/api/register",
                "/api/login", "/api/payments/subscribe"}

    # Deque con límite → evita fuga de memoria
    _hits: dict[str, deque] = defaultdict(lambda: deque(maxlen=RateLimitMiddleware.MAX_HITS))

    async def dispatch(self, request: Request, call_next):
        # ✔ POST + ruta dentro del set (antes usaba == y nunca coincidía)
        if request.method == "POST" and request.url.path in self.TARGET_PATH:
            now = time.time()
            ip = request.client.host or "unknown"

            hits = self._hits[ip]
            # limpia marcas fuera de la ventana
            while hits and now - hits[0] > self.WINDOW:
                hits.popleft()
            hits.append(now)

            if len(hits) >= self.MAX_HITS:
                retry_after = int(self.WINDOW - (now - hits[0]))
                return JSONResponse(
                    {"detail": "Demasiados intentos, intenta nuevamente más tarde"},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )

        return await call_next(request)


# ──── BUILDER ────────────────────────────────────────────────────────────────
def build_app_security(app: FastAPI) -> None:
    """Inyecta todos los middlewares y encabezados."""

    # 1️⃣ CORS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,  # usamos cookies
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-CSRF-Token",
        ],
    )

    # 2️⃣ HTTPS solo en producción
    if settings.is_prod:
        app.add_middleware(HTTPSRedirectMiddleware)

    # 3️⃣ Host-header hardening
    trusted = [urlparse(o).hostname for o in settings.allowed_origins if o] + ["localhost"]
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=trusted)

    # 4️⃣ Encabezados seguros (HSTS, X-Frame-Options, etc.)
    @app.middleware("http")
    async def secure_headers(request: Request, call_next):
        resp: Response = await call_next(request)
        h: MutableHeaders = resp.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        if settings.is_prod:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    # 5️⃣ CSRF para las cookies
    app.add_middleware(CSRFMiddleware)

    # 6️⃣ Ratelimiter para /api/token
    app.add_middleware(RateLimitMiddleware)

    # DEBUG_MIDDLEWARE ─ se monta solo en dev
    if settings.env == "dev":
        app.add_middleware(DebugLoggerMiddleware)


# ──── UTILIDAD para crear nuevo par cookie-csrf en login ──────────────────────
def set_auth_cookies(response: Response, access_token: str):
    """
    Helper para /api/token: genera cookie JWT + csrf_token y
    expone el CSRF en cabecera para que el frontend lo guarde.
    """
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="Lax",
        domain=settings.cookie_domain,
    )
    csrf = secrets.token_urlsafe(16)
    response.set_cookie(
        key="csrf_token",
        value=csrf,
        secure=settings.secure_cookies,
        samesite="Lax",
        domain=settings.cookie_domain,
    )
    response.headers["X-CSRF-Token"] = csrf
