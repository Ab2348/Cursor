# app/auth.py
from datetime import datetime, timedelta, timezone
from typing import Optional
import logging

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer          # ← seguimos aceptando header Bearer
from jose import JWTError, jwt
from sqlalchemy.orm import Session

from .database import get_db
from . import models
from app.config import settings

# ─── JWT ──────────────────────────────────────────────────────────────────────
SECRET_KEY = settings.secret_key
ALGORITHM  = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1_440  # 24 h

# Fallback: permite “Authorization: Bearer …” si no viene cookie
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/token", auto_error=False)

def create_access_token(data: dict,
                        expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": int(expire.timestamp())})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

# ─── DEPENDENCIAS ────────────────────────────────────────────────────────────
def _extract_token(request: Request, header_token: str | None) -> str | None:
    """Busca JWT primero en cookie, luego en Authorization header."""
    return request.cookies.get("access_token") or header_token

def get_current_user(
    request: Request,
    header_token: str | None = Depends(oauth2_scheme),
    db: Session             = Depends(get_db)
) -> models.User:
    token = _extract_token(request, header_token)
    if not token:
        raise HTTPException(status_code=401, detail="No autenticado")

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        exp     = payload.get("exp")
        if user_id is None or exp is None:
            raise HTTPException(status_code=401, detail="Token sin `sub` o `exp`")
    except JWTError:
        raise HTTPException(status_code=401, detail="Token inválido")

    user = db.get(models.User, int(user_id))
    if not user:
        raise HTTPException(status_code=401, detail="Usuario no encontrado")

    user.token_exp = int(exp)           # útil para refresh downstream
    return user

def should_refresh_token(token_exp: int) -> bool:
    return (token_exp - datetime.now(timezone.utc).timestamp()) < 3_600  # 60 min

def require_role(role_name: str):
    def checker(current_user: models.User = Depends(get_current_user)):
        # ——— LOG AQUÍ ———
        logging.getLogger("uvicorn.error").info(
            "🔐 user_id=%s | rol_actual=%s | rol_requerido=%s",
            current_user.id, current_user.role.name, role_name
        )
        # ——————————————
        if current_user.role.name != role_name:
            raise HTTPException(status_code=403, detail="Permiso denegado")
        return current_user
    return checker

def get_current_user_optional(
    request: Request,
    header_token: str | None = Depends(oauth2_scheme),
    db: Session             = Depends(get_db)
) -> Optional[models.User]:
    token = _extract_token(request, header_token)
    if not token:
        return None
    try:
        return get_current_user(request, header_token, db)
    except HTTPException:
        return None
