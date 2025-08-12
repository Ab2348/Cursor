
#* ====================
#* 1) Standard library
#* ====================
import json
import os
import re
import shutil
import logging                              
from datetime import datetime, timedelta, timezone
from pathlib import Path
from secrets import token_urlsafe
from typing import Any, Dict, List, Optional
import secrets
import tempfile, os

#* ====================
#* 2) Third-party
#* ====================
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import (
    APIRouter,
    BackgroundTasks,
    Body,
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
    Request
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles
from jose import JWTError, jwt
from sqlalchemy import select, text
from sqlalchemy.orm import Session, joinedload

#* ====================
#* 3) Local application
#*====================
from .auth import (
    create_access_token,
    get_current_user,
    get_current_user_optional,
    require_role,
    should_refresh_token,
)
from .database import SessionLocal, engine, get_db
from . import crud, models, schemas
from .services.cache import refresh_top_documents_cache
from app.config import redis_client, settings
from app.schemas import DocumentMasterSimple, DocumentInstanceUpdate
from app.utils.docx_utils import extract_placeholders
from app.utils.email import send_verification_email
from app.utils.storage import save_uploaded_file
from app.middlewares import set_auth_cookies, build_app_security
from app.utils.field_enricher import enrich_fields
from app.utils import payments_and_tokens 
from app.utils.storage import get_storage


# TODO

if settings.env == "dev":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        force=True,                      # ← sobreescribe la config previa de Uvicorn
    )

# TODO: Desactivar en producción.

#* ------------------------------
#* 1) Configuraciones generales
#* ------------------------------
SECRET_KEY = settings.secret_key
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 1440  # 24 horas
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/token")


models.Base.metadata.create_all(bind=engine)

app = FastAPI()

# Routers principales
from fastapi.routing import APIRouter

# Router raíz de API
api_router = APIRouter(prefix="/api")

# Router de templates (/api/templates)
router = APIRouter(prefix="/templates")

# Router de admin (/api/admin)
admin_router = APIRouter(prefix="/admin", tags=["admin"])

from app.middlewares import build_app_security
build_app_security(app)



# 2) Scheduler
scheduler = AsyncIOScheduler()

# 3)
def _refresh_top_docs_job() -> None:
    db = SessionLocal()
    try:
        refresh_top_documents_cache(db)
    finally:
        db.close()

# 4) 
@app.on_event("startup")
async def startup_scheduler():
    scheduler.add_job(
        _refresh_top_docs_job,
        trigger="interval",
        minutes=15,
        id="refresh_top_docs"
    )
    scheduler.start()

# 
@app.on_event("shutdown")
async def shutdown_scheduler():
    scheduler.shutdown()


#* ------------------------------
#* 2) Evento de startup
#* ------------------------------
@app.on_event("startup")
def init_roles() -> None:
    with SessionLocal() as db:
        for rid, name in ((1, "admin"), (2, "mod"), (3, "user")):
            if not crud.get_role_by_name(db, name):
                db.add(models.Role(id=rid, name=name))
        db.commit()


#* ------------------------------
#* 3) De usuario
#* ------------------------------

# 3.1) Redirige la raíz a /docs (para facilitar exploración con Swagger)
@api_router.get("/", include_in_schema=False)
def redirect_to_docs():
    return RedirectResponse(url="/docs")

# 3.2) Iniciar sesión y establecer cookies de autenticación y CSRF
@api_router.post("/token",
    tags=["usuarios"],
)
def login_for_access_token(
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    user = crud.get_user_by_email(db, form_data.username)
    if not user or not crud.verify_password(form_data.password, user.password):
        raise HTTPException(status_code=401, detail="Usuario o contraseña incorrectos")
    if not user.is_verified:
        raise HTTPException(status_code=403, detail="Debes verificar tu email primero")

    token_data   = {"sub": str(user.id), "role": user.role.name}
    access_token = create_access_token(data=token_data)
    set_auth_cookies(response, access_token)
    return {"detail": "login ok"}


# 3.3) Inicializa token CSRF en cookies (handshake previo al login)
@api_router.get("/csrf-init", tags=["security"], summary="Handshake CSRF")
def csrf_init(response: Response):
    token = secrets.token_urlsafe(32)
    set_auth_cookies(response, access_token="")  # JWT vacío solo para setear flags
    response.set_cookie(
        key="csrf_token",
        value=token,
        httponly=False,
        secure=settings.secure_cookies,
        samesite="Lax",
        domain=settings.cookie_domain,
    )
    response.headers["X-CSRF-Token"] = token
    return {"csrf_token": token}

# 3.4) Cierra la sesión del usuario eliminando cookies en el cliente
@api_router.post("/logout",
    tags=["usuarios"],
    summary="Cerrar sesión del usuario actual",
    status_code=status.HTTP_200_OK,
)
def logout_user(response: Response):
    """
    Elimina las cookies de autenticación (JWT y CSRF).
    No invalida el token en el servidor.
    """
    cookie_flags = dict(
        domain=settings.cookie_domain,
        secure=settings.secure_cookies,
        httponly=True,
        samesite="Lax",
        path="/",
    )

    response.delete_cookie("access_token", **cookie_flags)
    response.delete_cookie("csrf_token", **cookie_flags)

    return {"detail": "Sesión cerrada correctamente"}

# 3.5) Registra un nuevo usuario y envía email de verificación
@api_router.post("/register",
    tags=["usuarios"],
)
def register_user(
    user: schemas.UserCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    if crud.get_user_by_email(db, user.email):
        raise HTTPException(status_code=400, detail="Email ya registrado")

    db_user = crud.create_user(db, user, verified=False)

    token = token_urlsafe(32)
    exp   = datetime.utcnow() + timedelta(hours=24)
    db.add(models.EmailVerification(user_id=db_user.id, token=token, expires_at=exp))
    db.commit()

    background_tasks.add_task(
        send_verification_email, db_user.email, db_user.full_name, token
    )

    return {"msg": "Revisa tu correo y confirma el registro en las próximas 24 h."}

# 3.6) Devuelve al usuario autenticado actual
@api_router.get("/users/me",
    response_model=schemas.User,
    tags=["usuarios"],
    summary="Devolver al usuario autenticado",
)
def get_me(
    response: Response,
    current_user: models.User = Depends(get_current_user),
):
    if should_refresh_token(current_user.token_exp):
        response.headers["X-New-Token"] = create_access_token(
            data={"sub": str(current_user.id), "role": current_user.role.name}
        )
    return current_user

# 3.7) Verifica email del usuario y redirige con token de acceso
@api_router.get("/verify-email",
    tags=["usuarios"],
)
def verify_email(token: str, db: Session = Depends(get_db)):
    record = (
        db.query(models.EmailVerification)
        .options(joinedload(models.EmailVerification.user))
        .filter(models.EmailVerification.token == token)
        .first()
    )

    if not record or record.expires_at < datetime.utcnow():
        raise HTTPException(status_code=400, detail="Token inválido o expirado")

    user = record.user
    user.is_verified = True
    db.delete(record)
    db.commit()

    token_data = {"sub": str(user.id), "role": user.role.name}
    access_token = create_access_token(data=token_data)

    frontend_url = os.getenv("FRONTEND_BASE_URL")
    return RedirectResponse(
        url=f"{frontend_url}/verified-login?token={access_token}",
        status_code=302
    )


#* ------------------------------
#* 4) Rutas de documentos y plantillas
#* ------------------------------

# 4.1) Lista todos los documentos maestros según permisos del usuario
@api_router.get("/document-masters")
def list_document_masters(
    skip: int = 0,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
    response: Response = None
):
    if current_user.role.name == "admin":
        docs = db.query(models.DocumentMaster).offset(skip).all()
    else:
        docs = (
            db.query(models.DocumentMaster)
            .filter(models.DocumentMaster.is_public == True)
            .offset(skip)
            .all()
        )

    if should_refresh_token(current_user.token_exp) and response is not None:
        response.headers["X-New-Token"] = create_access_token(
            data={"sub": str(current_user.id), "role": current_user.role.name}
        )

    return docs

# 4.2) Devuelve el top N de documentos más usados (cacheados)
@api_router.get("/documents/top",
        response_model=List[DocumentMasterSimple],
        summary="Top N documentos más usados (cached)")
def get_top_documents(
    limit: int = Query(6, ge=1, le=50),
    db: Session = Depends(get_db)
):
    cache_key = f"top_docs_json_{limit}"
    raw = redis_client.get(cache_key)

    if not raw:
        # refrescamos la caché con el tamaño solicitado
        refresh_top_documents_cache(db, limit=limit)
        raw = redis_client.get(cache_key) or "[]"

    return json.loads(raw)[:limit]

#4.2.1) Devuelve el top N de documentos más usados manualmente
@api_router.post("/admin/refresh-top-docs", tags=["admin"])
def force_refresh_top_docs(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role("admin"))  # solo admin
):
    refresh_top_documents_cache(db)
    return {"detail": "Top documentos refrescado manualmente"}

# 4.3) Devuelve los detalles de un documento maestro por ID
@api_router.get("/document-masters/{document_id}")
def get_document_master(
    document_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
    response: Response = None
):
    doc = crud.get_document_master(db, document_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Documento no encontrado")

    if should_refresh_token(current_user.token_exp) and response is not None:
        response.headers["X-New-Token"] = create_access_token(
            data={"sub": str(current_user.id), "role": current_user.role.name}
        )

    return doc

# 4.4) Crea una nueva plantilla de documento a partir de un archivo DOCX
@router.post("/", response_model=schemas.DocumentMaster, status_code=status.HTTP_201_CREATED)
async def create_template(
    file: UploadFile = File(..., media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    title: str = Form(...),
    category: str = Form(...),
    description: str | None = Form(None),
    is_public: bool = Form(False),
    db: Session = Depends(get_db)
):
    if not file.filename.lower().endswith(".docx"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="El archivo debe tener extensión .docx")

    # 1) Guardar la plantilla en el storage activo
    saved_path = save_uploaded_file(file, subfolder="templates")

    # 2) Extraer campos desde una copia temporal (descargada del storage)
    from app.utils.storage import get_storage
    import tempfile, os
    storage = get_storage()

    tmp_path = None
    try:
        data = storage.open(saved_path)
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name

        fields = extract_placeholders(tmp_path)
    finally:
        if tmp_path:
            try: os.remove(tmp_path)
            except OSError: pass

    fields = enrich_fields(fields)

    master = crud.create_document_master(
        db=db,
        title=title,
        category=category,
        description=description,
        is_public=is_public,
        docx_path=saved_path,   # ruta lógica de storage
        fields=fields
    )
    return master

# 4.5) Crea una instancia de documento a partir de una plantilla seleccionada
@router.post("/{document_id}/instantiate", response_model=schemas.DocumentInstance)
def instantiate_document(
    document_id: int,
    data: schemas.DocumentInstanceCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """
    Usa `document_id` de la URL como fuente de verdad.
    Si `data.template_id` viene y no coincide, responde 400.
    """
    # 1) Verificar existencia de la plantilla
    tmpl = crud.get_document_master(db, document_id)
    if not tmpl:
        raise HTTPException(status_code=404, detail="Plantilla no encontrada")

    # 2) Validar consistencia si el body trae template_id
    if getattr(data, "template_id", None) is not None and data.template_id != document_id:
        raise HTTPException(
            status_code=400,
            detail=f"template_id del body ({data.template_id}) no coincide con document_id de la URL ({document_id})",
        )

    # 3) Forzar el id de plantilla desde la URL
    normalized = schemas.DocumentInstanceCreate(
        template_id=document_id,
        form_data=data.form_data,
    )

    inst = crud.create_document_instance(db, current_user.id, normalized)
    return inst

# 4.6) Devuelve el PDF de la vista previa protegida de una plantilla (ahora desde storage)
@api_router.get("/templates/{template_id}/preview",
    response_class=Response,
    summary="Obtener la vista prerenderizada protegida (PDF) de una plantilla",
)
def get_template_preview(
    template_id: int,
    db: Session = Depends(get_db),
    current_user: Optional[models.User] = Depends(get_current_user_optional)
):
    tmpl = crud.get_document_master(db, template_id)
    if not tmpl or not tmpl.preview_path:
        raise HTTPException(status_code=404, detail="Preview no encontrada")

    # Intensidad según suscripción
    has_sub   = current_user and crud.user_has_active_subscription(db, current_user.id)
    intensity = 0.1 if has_sub else 1.0

    storage = get_storage()

    # Intentar servir una variante ya precalculada
    import os
    base, ext = os.path.splitext(tmpl.preview_path)
    variant = f"{base}{'_light' if intensity < 1.0 else '_protected'}{ext}"

    data: bytes | None = None
    try:
        data = storage.open(variant)
        filename = os.path.basename(variant)
    except Exception:
        # Fallback: degradar en caliente desde el PDF limpio
        clean_bytes = storage.open(tmpl.preview_path)
        from app.utils.pdf_utils import degrade_pdf
        import tempfile

        in_path = out_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f_in:
                f_in.write(clean_bytes)
                in_path = f_in.name
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f_out:
                out_path = f_out.name

            degrade_pdf(in_path, out_path, intensity)
            with open(out_path, "rb") as f:
                data = f.read()
            filename = "preview_light.pdf" if intensity < 1.0 else "preview_protected.pdf"
        finally:
            for p in (in_path, out_path):
                if p:
                    try: os.remove(p)
                    except OSError: pass

    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


# 4.7) Lista las instancias de documentos del usuario autenticado
@api_router.get("/myinstances")
def list_my_instances(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    instances = (
        db.query(models.DocumentInstance)
        .options(
            joinedload(models.DocumentInstance.template).load_only(
                models.DocumentMaster.id,
                models.DocumentMaster.title,
                models.DocumentMaster.category
            )
        )
        .filter(models.DocumentInstance.user_id == current_user.id)
    )
    return list(instances)

# 4.8) Devuelve una instancia de documento del usuario autenticado
@api_router.get("/myinstances/{instance_id}")
def get_my_instance(
    instance_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    inst = crud.get_document_instance(db, instance_id)
    if not inst:
        raise HTTPException(status_code=404, detail="Instancia no encontrada")

    if current_user.role.name != "admin" and inst.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="No tienes permiso para ver esta instancia")

    return inst

# 4.9) Actualiza los datos de una instancia de documento del usuario autenticado
@api_router.patch("/myinstances/{instance_id}",
    response_model=schemas.DocumentInstance,
    summary="Actualizar datos de la instancia (form_data)"
)
def update_my_instance(
    instance_id: int,
    data: DocumentInstanceUpdate = Body(...),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    inst = crud.get_document_instance(db, instance_id)
    if not inst:
        raise HTTPException(status_code=404, detail="Instancia no encontrada")

    if current_user.role.name != "admin":
        if inst.user_id != current_user.id or not crud.user_has_access_to_document(db, current_user.id, instance_id):
            raise HTTPException(status_code=403, detail="No tienes permiso para editar esta instancia")

    # Ahora `form_data` ya viene validado por Pydantic
    form_data = data.form_data or {}
    inst.form_data = form_data
    db.commit()
    db.refresh(inst)

    template = inst.template
    if not template:
        raise HTTPException(status_code=500, detail="No se encontró la plantilla original")

    # 1) DOCX
    if getattr(template, "docx_path", None):
        return JSONResponse(
            status_code=200,
            content={"message": "Datos guardados (plantilla DOCX). Usa POST /myinstances/{instance_id}/preview para regenerar la vista previa."}
        )

    # 2) Texto
    def render_txt(content: str, context: dict) -> str:
        def repl(match):
            key = match.group(1).strip()
            return str(context.get(key, f"{{{{{key}}}}}"))
        return re.sub(r"{{\s*(.*?)\s*}}", repl, content or "")

    if hasattr(template, "content"):
        inst.final_render = render_txt(template.content, form_data)
        db.commit()
        db.refresh(inst)
        return JSONResponse(
            status_code=200,
            content={"message": "Documento de texto actualizado y renderizado correctamente."}
        )

    # 3) Genérico
    return JSONResponse(
        status_code=200,
        content={"message": "Datos guardados correctamente."}
    )

# 4.10) Devuelve el documento final renderizado de la instancia
@api_router.get("/myinstances/{instance_id}/rendered")
def get_rendered_document(
    instance_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    inst = crud.get_document_instance(db, instance_id)
    if not inst:
        raise HTTPException(status_code=404, detail="Instancia no encontrada")

    if current_user.role.name != "admin" and inst.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="No tienes permiso para ver este documento")

    if not inst.final_render:
        raise HTTPException(status_code=400, detail="Este documento aún no ha sido renderizado")

    return {"final_render": inst.final_render}

# 4.11) Elimina una instancia de documento del usuario autenticado
@api_router.delete("/myinstances/{instance_id}")
def delete_my_instance(
    instance_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    inst = crud.get_document_instance(db, instance_id)
    if not inst:
        raise HTTPException(status_code=404, detail="Instancia no encontrada")
    
    if current_user.role.name != "admin" and inst.user_id != current_user.id:
        raise HTTPException(status_code=403, detail="No tienes permiso para eliminar esta instancia")

    # (3) Limpieza de archivos en storage asociados a la instancia
    storage = get_storage()
    subfolder = f"instances/{instance_id}"
    # Rutas conocidas/determinísticas
    candidate_paths = set()
    # Referencias persistidas en BD
    for p in (getattr(inst, "preview_render", None), getattr(inst, "final_render", None), getattr(inst, "docx_path", None)):
        if p: candidate_paths.add(p)
    # Nombres convencionales (por si no estuvieran en BD)
    candidate_paths.update({
        f"{subfolder}/preview_light.pdf",
        f"{subfolder}/preview_protected.pdf",
        f"{subfolder}/final.pdf",
        f"{subfolder}/{instance_id}.docx",
    })
    # Borrado best-effort
    for p in candidate_paths:
        try:
            storage.delete(p)
        except Exception:
            pass

    db.delete(inst)
    db.commit()
    return Response(status_code=204)

# 4.12) Regenera la vista previa protegida (PDF) de la instancia (devuelve bytes desde storage)
@api_router.post("/myinstances/{instance_id}/preview",
    response_class=Response,
    summary="Regenerar vista previa protegida (PDF) de la instancia"
)
def regenerate_instance_preview(
    instance_id: int,
    payload: DocumentInstanceUpdate = Body(...),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    inst = crud.get_document_instance(db, instance_id)
    if not inst or (current_user.role.name != "admin" and inst.user_id != current_user.id):
        raise HTTPException(status_code=404, detail="Instancia no encontrada")

    # `payload.form_data` validado
    form_data = payload.form_data or {}
    if form_data:
        inst.form_data = form_data
        db.commit()
        db.refresh(inst)

    # Intensidad según suscripción
    intensity = 0.1 if crud.user_has_active_subscription(db, current_user.id) else 1.0

    # Genera/sobrescribe el PDF en storage
    preview_storage_path = crud.generate_instance_preview(db, inst, intensity)

    data = get_storage().open(preview_storage_path)
    filename = "preview_light.pdf" if intensity < 1.0 else "preview_protected.pdf"

    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )

# 4.13) Genera y descarga el PDF final de la instancia (usa storage)
@api_router.post("/myinstances/{instance_id}/purchase",
    summary="Generar y descargar el PDF final de la instancia",
    response_class=Response,
    responses={
        200: {"content": {"application/pdf": {}}},
        403: {"description": "Suscripción no válida"},
        404: {"description": "Instancia no encontrada"}
    }
)
def purchase_instance(
    instance_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user)
):
    # 1. Verificar existencia y permisos
    inst = db.query(models.DocumentInstance).filter_by(id=instance_id).first()
    if not inst or (current_user.role.name != "admin" and inst.user_id != current_user.id):
        raise HTTPException(status_code=404, detail="Instancia no encontrada")

    # 2. Verificar suscripción si no es admin
    if current_user.role.name != "admin":
        if not crud.user_has_active_subscription(db, current_user.id):
            raise HTTPException(
                status_code=403,
                detail="Necesitas una suscripción activa para generar el PDF final"
            )

    # 3. Generar PDF final y guardar ruta lógica en storage
    crud.generate_final_render(db, inst)

    # 4. Registrar compra si no existe
    if not inst.is_paid:
        crud.create_document_purchase(db, user_id=current_user.id, instance_id=inst.id)
        inst.is_paid = True
        db.commit()

    # 5. Descargar bytes desde el storage
    if not inst.final_render:
        raise HTTPException(status_code=500, detail="No se pudo generar el PDF final")

    data = get_storage().open(inst.final_render)

    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="final.pdf"'}
    )


# 4.14) Descarga el PDF final de una instancia (requiere token de compra) — storage
@api_router.get("/myinstances/{instance_id}/download", response_class=Response)
def download_my_instance(
    instance_id: int,
    token: str = Query(...),
    db: Session = Depends(get_db)
):
    purchase = crud.get_document_purchase_by_token(db, token)
    if not purchase or purchase.instance_id != instance_id:
        raise HTTPException(status_code=403, detail="Token inválido o sin permiso")

    inst = crud.get_document_instance(db, instance_id)
    if not inst or not inst.final_render:
        raise HTTPException(status_code=404, detail="Documento no encontrado o no generado")

    data = get_storage().open(inst.final_render)

    return Response(
        content=data,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="final.pdf"'}
    )



#* ------------------------------
#* 5) Rutas de suscripciones
#* ------------------------------

# 5.1) Lista todos los planes de suscripción disponibles
@api_router.get("/subscription-plans",
    tags=["suscripciones"],
)
def list_plans(db: Session = Depends(get_db)):
    return crud.get_subscription_plans(db)

# 5.2) Suscribe al usuario autenticado a un plan específico
#@api_router.post("/subscriptions/subscribe",
#    response_model=schemas.UserSubscription,
#    status_code=status.HTTP_201_CREATED,
#    tags=["suscripciones"],
#)
#def subscribe(
#    data: schemas.UserSubscriptionCreate,
#    db: Session = Depends(get_db),
#    current_user: models.User = Depends(get_current_user),
#):
#    plan = crud.get_subscription_plan(db, data.plan_id)
#    if not plan:
#        raise HTTPException(
#            status_code=status.HTTP_404_NOT_FOUND,
#            detail="El plan de suscripción no existe",
#        )
#
#    sub = crud.create_user_subscription(db, current_user.id, data)
#    return sub
#

# 5.3) Devuelve la suscripción activa del usuario autenticado
@api_router.get("/subscriptions/my",
    response_model=schemas.UserSubscription,
    tags=["suscripciones"],
)
def my_subscription(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    sub = crud.get_user_subscription(db, current_user.id)
    if not sub:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No tienes ninguna suscripción activa",
        )
    return sub

# 5.4) Cancela la suscripción vigente del usuario autenticado
@api_router.post("/subscriptions/cancel",
    response_model=schemas.UserSubscription,
    tags=["suscripciones"],
)
def cancel_my_subscription(
    payload: schemas.UserSubscriptionCancel,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    sub = crud.cancel_user_subscription(db, current_user.id)
    if not sub:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No tienes ninguna suscripción vigente para cancelar",
        )
    return sub


#! ------------------------------
#! Rutas de admin
#! ------------------------------

# ? 1) Crear plantilla de documento (admin) — idéntico a 4.4 pero en ruta de admin
@admin_router.post(
    "/templates/",
    dependencies=[Depends(require_role("admin"))],
    response_model=schemas.DocumentMaster,
    status_code=status.HTTP_201_CREATED,
    summary="Crear plantilla de documento (sube un .docx)"
)
async def create_template_admin(
    file: UploadFile = File(
        ...,
        media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    ),
    title: str = Form(...),
    category: str = Form(...),
    description: str | None = Form(None),
    is_public: bool = Form(False),
    db: Session = Depends(get_db)
):
    if not file.filename.lower().endswith(".docx"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="El archivo debe tener extensión .docx"
        )

    saved_path = save_uploaded_file(file, subfolder="templates")

    storage = get_storage()

    tmp_path = None
    try:
        data = storage.open(saved_path)
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name

        fields = extract_placeholders(tmp_path)
    finally:
        if tmp_path:
            try: os.remove(tmp_path)
            except OSError: pass

    fields = enrich_fields(fields)

    master = crud.create_document_master(
        db=db,
        title=title,
        category=category,
        description=description,
        is_public=is_public,
        docx_path=saved_path,
        fields=fields
    )
    return master


#? 2) Lista todas las instancias de documentos por parte de un admin
@admin_router.get("/instances", dependencies=[Depends(require_role("admin"))])
def list_all_instances(db: Session = Depends(get_db)):
    instances = (
        db.query(models.DocumentInstance)
        .options(
            joinedload(models.DocumentInstance.owner),
            joinedload(models.DocumentInstance.template),
        )
        .all()
    )

    def _parse(fd):
        if isinstance(fd, str):
            try:
                return json.loads(fd)
            except json.JSONDecodeError:
                return {}
        return fd

    return [
        {
            "id": inst.id,
            "user_email": inst.owner.email,
            "template_title": inst.template.title,
            "created_at": inst.created_at.isoformat(),
            "form_data": _parse(inst.form_data),
        }
        for inst in instances
    ]


#? 3) Elimina todas las instancias de documentos por parte de un admin
@admin_router.delete("/purge-instances", dependencies=[Depends(require_role("admin"))])
def delete_all_instances(db: Session = Depends(get_db)):

    storage = get_storage()

    # 1) Recolectar rutas de storage a borrar (antes de borrar BD)
    instances = db.query(models.DocumentInstance).all()
    to_delete: set[str] = set()
    for inst in instances:
        subfolder = f"instances/{inst.id}"
        # Persistidas en BD
        for p in (getattr(inst, "preview_render", None), getattr(inst, "final_render", None), getattr(inst, "docx_path", None)):
            if p: to_delete.add(p)
        # Determinísticas
        to_delete.update({
            f"{subfolder}/preview_light.pdf",
            f"{subfolder}/preview_protected.pdf",
            f"{subfolder}/final.pdf",
            f"{subfolder}/{inst.id}.docx",
        })

    # 2) Borrar en storage (best-effort)
    for p in to_delete:
        try:
            storage.delete(p)
        except Exception:
            pass

    # (Opcional) si el backend ofrece borrado por prefijo, intenta limpiar directorios vacíos
    try:
        if hasattr(storage, "delete_prefix"):
            # Limpia cada carpeta instances/{id}/ completa
            for inst in instances:
                storage.delete_prefix(f"instances/{inst.id}/")
    except Exception:
        pass

    # 3) Borrar en BD y resetear contador
    db.query(models.DocumentInstance).delete()
    db.commit()

    db.execute(text("ALTER TABLE document_instances AUTO_INCREMENT = 1"))
    db.commit()

    return {"detail": "Todas las instancias eliminadas (storage y BD) y contador reiniciado."}


#? 4) Lista todos los planes de suscripción por parte de un admin
@admin_router.get("/subscription-plans/", response_model=List[schemas.SubscriptionPlan])
def read_subscription_plans_admin(db: Session = Depends(get_db)):
    return crud.get_subscription_plans(db)


#? 5) Crea un nuevo plan de suscripción por parte de un admin
@admin_router.post(
    "/subscription-plans/",
    response_model=schemas.SubscriptionPlan,
    status_code=status.HTTP_201_CREATED,
)
def create_subscription_plan_admin(
    plan_data: schemas.SubscriptionPlanCreate, db: Session = Depends(get_db)
):
    return crud.create_subscription_plan(db, plan_data)


#? 6) Actualiza un plan de suscripción por parte de un admin
@admin_router.patch("/subscription-plans/{plan_id}", response_model=schemas.SubscriptionPlan)
def update_subscription_plan_admin(
    plan_id: int, plan_data: schemas.SubscriptionPlanCreate, db: Session = Depends(get_db)
):
    # Si se quiere marcar este como "featured", desmarcar los demás
    if getattr(plan_data, "featured", False):
        db.query(models.SubscriptionPlan).filter(models.SubscriptionPlan.featured == True).update({models.SubscriptionPlan.featured: False})
        db.commit()
    plan = crud.update_subscription_plan(db, plan_id, plan_data)
    if not plan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Plan de suscripción no encontrado",
        )
    return plan


#? 7) Elimina un plan de suscripción por parte de un admin
@admin_router.delete("/subscription-plans/{plan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_subscription_plan_admin(plan_id: int, db: Session = Depends(get_db)):
    ok = crud.delete_subscription_plan(db, plan_id)
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Plan de suscripción no encontrado",
        )
    return


#? 8) Elimina todos los planes de suscripción por parte de un admin
@admin_router.delete("/subscription-plans/", status_code=status.HTTP_204_NO_CONTENT)
def delete_all_subscription_plans_admin(db: Session = Depends(get_db)):
    crud.delete_all_subscription_plans(db)
    return


#? 9) Lista todas las suscripciones de usuarios por parte de un admin
@admin_router.get(
    "/subscriptions/",
    response_model=List[schemas.AdminSubscription],
    dependencies=[Depends(require_role("admin"))],
)
def read_all_subscriptions(db: Session = Depends(get_db)):
    usuarios = db.query(models.User).all()
    resultado: List[schemas.AdminSubscription] = []
    for u in usuarios:
        sub = crud.get_user_subscription(db, u.id)
        resultado.append(
            schemas.AdminSubscription(
                user_id=u.id,
                user_email=u.email,
                plan=sub.plan if sub else None,
                start_at=sub.start_at if sub else None,
                end_at=sub.end_at if sub else None,
                active=sub.active if sub else False,
                cancelled=sub.cancelled if sub else False,
            )
        )
    return resultado


#? 10) Actualiza la suscripción de un usuario por parte de un admin
@admin_router.patch("/subscriptions/{user_id}", response_model=schemas.UserSubscription)
def update_subscription_by_user(
    user_id: int, payload: schemas.UserSubscriptionUpdate, db: Session = Depends(get_db)
):
    sub = crud.get_user_subscription(db, user_id)
    if not sub:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No se encontró ninguna suscripción activa para este usuario",
        )
    if payload.days_delta is not None:
        nueva_fecha = sub.end_at + timedelta(days=payload.days_delta)
        if nueva_fecha < datetime.utcnow():
            sub.end_at, sub.active, sub.cancelled = nueva_fecha, False, True
        else:
            sub.end_at = nueva_fecha
    if payload.active is not None:
        sub.active, sub.cancelled = payload.active, (
            False if payload.active else sub.cancelled
        )
    db.commit()
    db.refresh(sub)
    return sub


#? 11) Asigna una suscripción a un usuario por parte de un admin
@admin_router.post("/subscriptions/{user_id}",
    response_model=schemas.UserSubscription,
    status_code=status.HTTP_201_CREATED,
)
def assign_subscription_by_admin(
    user_id: int, payload: schemas.AdminAssignSubscription, db: Session = Depends(get_db)
):
    return crud.assign_subscription_to_user(db, user_id, payload.plan_id)


#? 12) Elimina la suscripción activa de un usuario por parte de un admin
@admin_router.delete("/subscriptions/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Eliminar por completo la suscripción activa de un usuario",
)
def delete_subscription_by_user(user_id: int, db: Session = Depends(get_db)):
    deleted = crud.delete_user_subscription(db, user_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No se encontró suscripción activa para este usuario",
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ? 13) Elimina todas las instancias y plantillas (purge-all) — limpia almacenamiento solo si es local
@admin_router.delete("/purge-all", dependencies=[Depends(require_role("admin"))])
def delete_all_data(db: Session = Depends(get_db)):


    storage = get_storage()

    # 1) Recolectar rutas de storage (ANTES de borrar BD)
    masters = db.query(models.DocumentMaster).all()
    instances = db.query(models.DocumentInstance).all()

    to_delete: set[str] = set()

    # Plantillas: preview base + variantes + docx
    for doc in masters:
        if getattr(doc, "preview_path", None):
            base, ext = os.path.splitext(doc.preview_path)
            to_delete.add(doc.preview_path)
            to_delete.add(f"{base}_light{ext}")
            to_delete.add(f"{base}_protected{ext}")
        if getattr(doc, "docx_path", None):
            to_delete.add(doc.docx_path)

    # Instancias: preview/final/docx y convenciones
    for inst in instances:
        subfolder = f"instances/{inst.id}"
        for p in (getattr(inst, "preview_render", None), getattr(inst, "final_render", None), getattr(inst, "docx_path", None)):
            if p: to_delete.add(p)
        to_delete.update({
            f"{subfolder}/preview_light.pdf",
            f"{subfolder}/preview_protected.pdf",
            f"{subfolder}/final.pdf",
            f"{subfolder}/{inst.id}.docx",
        })

    # 2) Borrar en storage (best-effort)
    for p in to_delete:
        try:
            storage.delete(p)
        except Exception:
            pass

    # (Opcional) borrado por prefijo si existe
    try:
        if hasattr(storage, "delete_prefix"):
            storage.delete_prefix("previews/")
            storage.delete_prefix("templates/")
            for inst in instances:
                storage.delete_prefix(f"instances/{inst.id}/")
    except Exception:
        pass

    # 3) Borrar BD y resetear contadores
    db.query(models.DocumentInstance).delete()
    db.query(models.DocumentMaster).delete()
    db.commit()

    db.execute(text("ALTER TABLE document_instances AUTO_INCREMENT = 1"))
    db.execute(text("ALTER TABLE documents_master AUTO_INCREMENT = 1"))
    db.commit()

    # 4) En local, además limpiamos el directorio físico
    if settings.storage_backend_normalized == "local":
        base = Path(settings.local_storage_path)
        if base.exists():
            shutil.rmtree(base)
        base.mkdir(parents=True, exist_ok=True)

    return {"detail": "Todo eliminado en storage y BD; contadores reiniciados"}


# ? 14) Eliminar una plantilla y su preview — ahora usando storage.delete
@admin_router.delete("/templates/{template_id}",
    status_code=204,
    summary="Eliminar una plantilla y su preview (PDF)"
)
def delete_template(template_id: int, db: Session = Depends(get_db)):
    doc = db.scalars(
        select(models.DocumentMaster).where(models.DocumentMaster.id == template_id)
    ).first()
    if not doc:
        raise HTTPException(status_code=404, detail="Plantilla no encontrada")

    storage = get_storage()

    # Borrar preview base y variantes si existen
    if doc.preview_path:
        try:
            storage.delete(doc.preview_path)
        except Exception:
            pass
        base, ext = os.path.splitext(doc.preview_path)
        for suffix in ("_light", "_protected"):
            try:
                storage.delete(f"{base}{suffix}{ext}")
            except Exception:
                pass

    # Borrar la docx asociada si la hay
    if getattr(doc, "docx_path", None):
        try:
            storage.delete(doc.docx_path)
        except Exception:
            pass

    db.delete(doc)
    db.commit()



#? 15) Elimina todas las plantillas por parte de un admin
@admin_router.delete("/purge-templates", dependencies=[Depends(require_role("admin"))])
def delete_all_templates(db: Session = Depends(get_db)):
    db.query(models.DocumentMaster).delete()
    db.commit()

    db.execute(text("ALTER TABLE documents_master AUTO_INCREMENT = 1"))
    db.commit()

    return {"detail": "Todas las plantillas eliminadas y contador reiniciado."}




#! ------------------------------
#! 6) Inclusión de routers
#! ------------------------------

# Construcción de la ruta al build de React
FRONTEND_BUILD = Path(
    os.getenv(
        "FRONTEND_BUILD_DIR",
        Path(__file__).resolve().parent.parent.parent / "frontend" / "build"
    )
).resolve()

if not FRONTEND_BUILD.exists():
    raise RuntimeError(f"Carpeta de build no encontrada: {FRONTEND_BUILD}")

app.mount(
    "/static",
    StaticFiles(directory=FRONTEND_BUILD / "static"),
    name="static"
)

# 2) Agregar routers hijos al router principal de la API
api_router.include_router(router)
api_router.include_router(admin_router)
api_router.include_router(payments_and_tokens.router)

# 3) Agregar el router principal a la app
app.include_router(api_router)

# 4) Frontend: index y catch-all (excluye /api/*)
@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(FRONTEND_BUILD / "index.html")

@app.get("/{full_path:path}", include_in_schema=False)
async def react_router(full_path: str):
    # Si es una llamada al API, devolvemos 404 para que FastAPI la maneje
    if full_path.startswith("api/"):
        raise HTTPException(status_code=404)

    # Servimos el index.html y añadimos X-Robots-Tag para que
    # los buscadores no indexen rutas como /admin/*
    response = FileResponse(FRONTEND_BUILD / "index.html")
    response.headers["X-Robots-Tag"] = "noindex"
    return response


