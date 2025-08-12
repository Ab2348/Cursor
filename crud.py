# app/crud.py

import uuid
import json
import re
import os
import html
import io
import tempfile
from contextlib import contextmanager
from datetime import date
import bleach
from fastapi import HTTPException, UploadFile
from app.utils.docx_utils import render_docx
from app.utils.pdf_utils import degrade_pdf
from app.config import settings
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import text
from passlib.context import CryptContext
from . import models, schemas
from .models import DocumentUsageDaily
from sqlalchemy.dialects.mysql import insert as mysql_insert
from pathlib import Path
from app.services.processing import get_processor
from app.utils.storage import get_storage

# ---------------------------
# Configuración de contraseñas
# ---------------------------
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def _clean(value: str) -> str:
    """Elimina etiquetas/atributos HTML y recorta espacios."""
    return bleach.clean(value, tags=[], attributes={}, strip=True).strip()

# ---------------------------
# Helpers de Fase 2 (storage)
# ---------------------------
def _fetch_storage_to_temp(storage_path: str, suffix: str = "") -> str:
    """
    [DEPRECADO] Preferir `storage_to_tempfile(...)` para asegurar limpieza incluso ante excepciones.
    Se deja por compatibilidad, pero los nuevos usos deben migrarse al context manager.
    """
    data = get_storage().open(storage_path)
    fd, tmp_path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    return tmp_path

@contextmanager
def storage_to_tempfile(storage_path: str, suffix: str = ""):
    """
    Descarga un archivo del storage a un archivo temporal y garantiza su borrado
    aun si hay excepciones en el bloque `with`.
    Yield: ruta al archivo temporal.
    """
    data = get_storage().open(storage_path)
    fd, tmp_path = tempfile.mkstemp(suffix=suffix)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        yield tmp_path
    finally:
        try:
            os.remove(tmp_path)
        except FileNotFoundError:
            pass
        except Exception:
            # No bloqueamos el flujo por fallos de cleanup
            pass

def _upload_local_to_storage(local_path: str, subfolder: str, filename: str) -> str:
    """
    Sube un archivo local al storage activo y retorna la ruta lógica.
    """
    with open(local_path, "rb") as f:
        data = f.read()
    return get_storage().save(data, subfolder=subfolder, filename=filename)

def _instance_subfolder(instance_id: int) -> str:
    return f"instances/{instance_id}"

def _instance_docx_logical_path(instance_id: int) -> str:
    """Ruta lógica determinística para el DOCX de instancia."""
    return f"instances/{instance_id}/{instance_id}.docx"

def _preview_filename(intensity: float) -> str:
    return "preview_light.pdf" if intensity < 1.0 else "preview_protected.pdf"

# ---------------------------
# Roles
# ---------------------------
def get_role_by_name(db: Session, name: str) -> models.Role | None:
    return db.query(models.Role).filter(models.Role.name == name).first()

# ---------------------------
# Usuarios
# ---------------------------
def get_user_by_email(db: Session, email: str) -> models.User | None:
    email = _clean(email)                     # ← sanea antes de consultar
    return db.query(models.User).filter(models.User.email == email).first()

def create_user(
    db: Session,
    user: schemas.UserCreate,
    verified: bool = False
) -> models.User:
    hashed = get_password_hash(user.password)

    db_user = models.User(
        email=_clean(user.email),
        password=hashed,
        full_name=_clean(user.full_name) if user.full_name else None,
        role_id=3,
        is_verified=verified,
    )

    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user

def get_users(db: Session, skip: int = 0, limit: int = 10) -> list[models.User]:
    return db.query(models.User).offset(skip).limit(limit).all()

# ---------------------------
# Plantillas de documento
# ---------------------------
def create_document_master(
    db: Session,
    title: str,
    category: str,
    description: str | None,
    is_public: bool,
    docx_path: str,
    fields: list[str],
) -> models.DocumentMaster:
    """
    Registra la plantilla y genera un PDF limpio base de preview.
    En Fase 2, todo preview persistente se guarda por el backend de storage.
    """
    db_obj = models.DocumentMaster(
        title=title,
        category=category,
        description=description,
        is_public=is_public,
        docx_path=docx_path,   # <- ahora es ruta lógica de storage
        fields=fields,
    )
    db.add(db_obj)
    db.commit()
    db.refresh(db_obj)

    # Generar preview base LIMPIO a través del processor y subirlo al storage
    proc = get_processor()
    with tempfile.TemporaryDirectory() as td:
        # Traer el .docx de storage a temp local (con cleanup garantizado)
        with storage_to_tempfile(docx_path, suffix=".docx") as tmp_docx:
            # 1) Generar PDF limpio (sin degradado) en temp
            clean_pdf_local = proc.generate_final(
                template_path=tmp_docx,
                context={},                # sin datos aún
                output_dir=Path(td),
            )

        # 2) Subir clean preview al storage (ruta lógica controlada)
        previews_sub = "previews"
        clean_name = f"{db_obj.id}.pdf"
        clean_storage_path = _upload_local_to_storage(str(clean_pdf_local), previews_sub, clean_name)

        db_obj.preview_path = clean_storage_path

        # 3) (Opcional) precalentar variantes degradadas
        try:
            base_no_ext = Path(td) / f"{db_obj.id}"
            light_local = str(base_no_ext) + "_light.pdf"
            prot_local  = str(base_no_ext) + "_protected.pdf"
            degrade_pdf(str(clean_pdf_local), light_local, intensity=0.1)
            degrade_pdf(str(clean_pdf_local), prot_local,  intensity=1.0)
            _upload_local_to_storage(light_local, previews_sub, f"{db_obj.id}_light.pdf")
            _upload_local_to_storage(prot_local,  previews_sub, f"{db_obj.id}_protected.pdf")
        except Exception:
            # No bloquea el alta
            pass

        db.commit()
        db.refresh(db_obj)

    return db_obj


def get_documents_master(db: Session, skip: int = 0, limit: int = 10) -> list[models.DocumentMaster]:
    return db.query(models.DocumentMaster).offset(skip).limit(limit).all()

def get_document_master(db: Session, document_id: int) -> models.DocumentMaster | None:
    return db.query(models.DocumentMaster).filter(models.DocumentMaster.id == document_id).first()

# ---------------------------
# Instancias personalizadas
# ---------------------------
def create_document_instance(db: Session, user_id: int, inst_data: schemas.DocumentInstanceCreate) -> models.DocumentInstance:
    """
    Crea una nueva instancia de documento personalizada:
    - Renderiza solo el DOCX, lo sube al storage y deja preview/final en None.
    """
    db_inst = models.DocumentInstance(
        template_id=inst_data.template_id,
        user_id=user_id,
        form_data=inst_data.form_data,
        is_paid=False
    )
    db.add(db_inst)
    db.commit()
    db.refresh(db_inst)

    increment_daily_usage(db, db_inst.template_id)

    # Recuperar la plantilla (ruta lógica) y llevarla a temp
    template = db.get(models.DocumentMaster, inst_data.template_id)
    if not template:
        raise FileNotFoundError("Template no encontrado.")
    # Descargar plantilla a /tmp con cleanup garantizado
    with storage_to_tempfile(template.docx_path, suffix=".docx") as tmp_template_docx:
        with tempfile.TemporaryDirectory() as td:
            # Generar DOCX local
            out_docx_local = os.path.join(td, f"{db_inst.id}.docx")
            render_docx(tmp_template_docx, inst_data.form_data, out_docx_local)

            # Validar tamaño mínimo
            if not os.path.exists(out_docx_local) or os.path.getsize(out_docx_local) < 1024:
                raise ValueError(f"DOCX de salida vacío o dañado: {out_docx_local}")

            # Subir DOCX al storage: instances/{id}/{id}.docx
            inst_sub = _instance_subfolder(db_inst.id)
            docx_storage_path = _upload_local_to_storage(out_docx_local, inst_sub, f"{db_inst.id}.docx")

    db_inst.final_render = None
    db_inst.preview_render = None
    # Persistimos la ruta lógica del DOCX personalizado si el modelo la expone.
    # Requiere columna `docx_path` en DocumentInstance (ver migración).
    if hasattr(db_inst, "docx_path"):
        db_inst.docx_path = docx_storage_path
    db.commit()
    db.refresh(db_inst)
    return db_inst


def generate_instance_preview(
    db: Session,
    instance: models.DocumentInstance,
    intensity: float = 1.0
) -> str:
    """
    Renderiza el DOCX de la instancia, obtiene un PDF (limpio o ya degradado
    según el processor activo) y sube el preview final al storage.
    Devuelve la ruta lógica del preview.
    """
    proc = get_processor()

    # Preferimos el DOCX personalizado de la instancia (auditabilidad/reproducibilidad),
    # con fallback a la plantilla si aún no existe docx_path en BD.
    source_docx_logical = getattr(instance, "docx_path", None) or instance.template.docx_path

    with storage_to_tempfile(source_docx_logical, suffix=".docx") as tmp_docx:
        with tempfile.TemporaryDirectory() as td:
            # 1) Pedir preview al processor (salida local en temp)
            preview_local = proc.generate_preview(
                template_path=tmp_docx,
                context=instance.form_data,
                output_dir=Path(td),
                intensity=intensity,
            )

            # 2) Si el processor remoto devuelve PDF limpio, degradar localmente
            if settings.processing_backend_normalized in {"remote", "external"}:
                base, _ = os.path.splitext(str(preview_local))
                out_pdf_local = f"{base}{'_light' if intensity < 1.0 else '_protected'}.pdf"
                degrade_pdf(str(preview_local), out_pdf_local, intensity)
                final_local = out_pdf_local
            else:
                # LocalProcessor ya devuelve protegido
                final_local = str(preview_local)

            # 3) Subir al storage → instances/{id}/preview_*.pdf
            inst_sub = _instance_subfolder(instance.id)
            preview_name = _preview_filename(intensity)
            preview_storage_path = _upload_local_to_storage(final_local, inst_sub, preview_name)

    instance.preview_render = preview_storage_path
    db.commit()
    db.refresh(instance)
    return preview_storage_path


def generate_final_render(db: Session, instance: models.DocumentInstance) -> None:
    """
    Genera el PDF final y lo sube al storage en instances/{id}/final.pdf.
    """
    proc = get_processor()

    # Usar el DOCX personalizado si existe; esto "congela" el estado exacto (auditoría / reproducibilidad).
    source_docx_logical = getattr(instance, "docx_path", None) or instance.template.docx_path
    with storage_to_tempfile(source_docx_logical, suffix=".docx") as tmp_docx:
        with tempfile.TemporaryDirectory() as td:
            final_pdf_local = proc.generate_final(
                template_path=tmp_docx,
                context=instance.form_data,
                output_dir=Path(td),
            )
            inst_sub = _instance_subfolder(instance.id)
            final_storage_path = _upload_local_to_storage(str(final_pdf_local), inst_sub, "final.pdf")

    instance.final_render = final_storage_path
    db.commit()


def get_document_instances_by_user(
    db: Session, user_id: int, skip: int = 0, limit: int = 10
) -> list[models.DocumentInstance]:
    return (
        db.query(models.DocumentInstance)
        .filter(models.DocumentInstance.user_id == user_id)
        .offset(skip)
        .limit(limit)
        .all()
    )


def get_document_instance(db: Session, instance_id: int):
    return db.query(models.DocumentInstance).filter(models.DocumentInstance.id == instance_id).first()


def render_instance_html(template, instance):
    html_out = template.html
    for field, value in instance.form_data.items():
        safe_field = html.escape(str(field))
        safe_value = html.escape(str(value))
        html_out = html_out.replace(
            f"{{{{{field}}}}}",
            f'<span class="filled" data-field="{safe_field}">{safe_value}</span>'
        )
    return html_out

# ---------------------------
# Planes de suscripción
# ---------------------------
def get_subscription_plans(db: Session) -> list[models.SubscriptionPlan]:
    return db.query(models.SubscriptionPlan).all()


def get_subscription_plan(db: Session, plan_id: int) -> models.SubscriptionPlan | None:
    return db.query(models.SubscriptionPlan).filter(models.SubscriptionPlan.id == plan_id).first()


def create_subscription_plan(
    db: Session, plan_data: schemas.SubscriptionPlanCreate
) -> models.SubscriptionPlan:
    db_plan = models.SubscriptionPlan(**plan_data.dict())
    db.add(db_plan)
    db.commit()
    db.refresh(db_plan)
    return db_plan

def update_subscription_plan(
    db: Session,
    plan_id: int,
    plan_data: schemas.SubscriptionPlanCreate
) -> models.SubscriptionPlan | None:
    """
    Modifica los datos de un SubscriptionPlan existente.
    Retorna el plan actualizado, o None si no existe.
    """
    plan = get_subscription_plan(db, plan_id)
    if not plan:
        return None

    # Sobrescribir todos los campos basados en plan_data
    plan.name = plan_data.name
    plan.price = plan_data.price
    plan.duration_days = plan_data.duration_days
    plan.featured = plan_data.featured 

    db.commit()
    db.refresh(plan)
    return plan


def delete_subscription_plan(db: Session, plan_id: int) -> bool:
    """
    Elimina un SubscriptionPlan por su ID.
    Retorna True si se eliminó correctamente, False si no se encontró.
    """
    plan = get_subscription_plan(db, plan_id)
    if not plan:
        return False

    db.delete(plan)
    db.commit()
    return True

def delete_all_subscription_plans(db: Session) -> None:
    """
    Borra todos los registros de subscription_plans y reinicia el AUTO_INCREMENT.
    """
    # 1) Eliminar todos los registros de la tabla
    db.execute(text("DELETE FROM subscription_plans"))
    db.commit()

    # 2) Reiniciar el AUTO_INCREMENT a 1
    db.execute(text("ALTER TABLE subscription_plans AUTO_INCREMENT = 1"))
    db.commit()


def assign_subscription_to_user(db: Session, user_id: int, plan_id: int) -> models.UserSubscription:
    """
    Crea una nueva suscripción para un usuario (por parte del admin).
    Si el usuario ya tiene una suscripción activa, lanza error.
    """
    existing = get_user_subscription(db, user_id)
    if existing:
        raise HTTPException(status_code=400, detail="El usuario ya tiene una suscripción activa.")

    plan = db.get(models.SubscriptionPlan, plan_id)
    if not plan:
        raise HTTPException(status_code=404, detail="Plan de suscripción no encontrado.")

    now = datetime.utcnow()
    sub = models.UserSubscription(
        user_id=user_id,
        plan_id=plan.id,
        start_at=now,
        end_at=now + timedelta(days=plan.duration_days),
        active=True,
        cancelled=False
    )
    db.add(sub)
    db.commit()
    db.refresh(sub)
    return sub



# ---------------------------
# Suscripciones de usuario
# ---------------------------
def create_user_subscription(
    db: Session, user_id: int, sub_data: schemas.UserSubscriptionCreate
) -> models.UserSubscription:
    """
    Crea o extiende la suscripción del usuario:
    - Si existe una suscripción vigente (active=True y fechas válidas), extiende `end_at`
      y restablece cancelled=False.
    - Si no, crea una suscripción nueva desde ahora.
    """
    now = datetime.utcnow()
    plan = get_subscription_plan(db, sub_data.plan_id)

    # 1) Verificar si ya hay una suscripción activa
    existing = (
        db.query(models.UserSubscription)
        .filter(
            models.UserSubscription.user_id == user_id,
            models.UserSubscription.active == True,
            models.UserSubscription.start_at <= now,
            models.UserSubscription.end_at >= now,
        )
        .first()
    )

    if existing:
        # Extender la suscripción actual
        existing.end_at = existing.end_at + timedelta(days=plan.duration_days)
        # Si el usuario había marcado cancelled=True, lo reactivamos al renovar
        existing.cancelled = False
        db.commit()
        db.refresh(existing)
        return existing

    # 2) No hay suscripción vigente: crear una nueva
    start = now
    end = start + timedelta(days=plan.duration_days)
    db_sub = models.UserSubscription(
        user_id=user_id,
        plan_id=plan.id,
        start_at=start,
        end_at=end,
        active=True,
        cancelled=False,  # Inicialmente no está cancelada
    )
    db.add(db_sub)
    db.commit()
    db.refresh(db_sub)
    return db_sub


def user_has_active_subscription(db: Session, user_id: int) -> bool:
    now = datetime.utcnow()
    sub = db.query(models.UserSubscription).filter(
        models.UserSubscription.user_id == user_id,
        models.UserSubscription.active == True,
        models.UserSubscription.start_at <= now,
        models.UserSubscription.end_at >= now
    ).first()
    return sub is not None

def get_user_subscription(db: Session, user_id: int) -> models.UserSubscription | None:
    now = datetime.utcnow()
    return (
        db.query(models.UserSubscription)
        .filter(
            models.UserSubscription.user_id == user_id,
            models.UserSubscription.active == True,
            models.UserSubscription.cancelled == False,       # aseguramos que no esté “cancelada”
            models.UserSubscription.start_at <= now,
            models.UserSubscription.end_at >= now,
        )
        .order_by(models.UserSubscription.end_at.desc())
        .first()
    )

def cancel_user_subscription(db: Session, user_id: int) -> models.UserSubscription | None:
    """
    Marca `cancelled=True` en la suscripción activa del usuario.
    Si no tiene suscripción vigente, retorna None.
    """
    now = datetime.utcnow()
    sub = (
        db.query(models.UserSubscription)
        .filter(
            models.UserSubscription.user_id == user_id,
            models.UserSubscription.active == True,
            models.UserSubscription.start_at <= now,
            models.UserSubscription.end_at >= now,
        )
        .first()
    )
    if not sub:
        return None

    sub.cancelled = True
    db.commit()
    db.refresh(sub)
    return sub


def delete_user_subscription(db: Session, user_id: int) -> bool:
    """
    Busca la suscripción activa (aquella con active=True y fechas vigentes)
    asociada al user_id, y la elimina de la base de datos.
    Si no encontró ninguna, retorna False. Si la borró, retorna True.
    """
    from datetime import datetime

    now = datetime.utcnow()
    # Filtramos tal como lo hacía get_user_subscription
    sub_activa = (
        db.query(models.UserSubscription)
        .filter(
            models.UserSubscription.user_id == user_id,
            models.UserSubscription.active == True,
            models.UserSubscription.start_at <= now,
            models.UserSubscription.end_at >= now,
        )
        .first()
    )
    if not sub_activa:
        return False

    db.delete(sub_activa)
    db.commit()
    return True

def get_all_subscriptions(db: Session) -> list[models.UserSubscription]:
    """
    Devuelve todas las suscripciones (activas, canceladas o vencidas).
    Para uso administrativo.
    """
    return db.query(models.UserSubscription).all()

def update_user_subscription(
    db: Session,
    subscription_id: int,
    sub_update: schemas.UserSubscriptionUpdate
) -> models.UserSubscription | None:
    """
    Permite al administrador modificar `end_at` o `active` de una suscripción.
    Retorna la suscripción actualizada o None si no existe.
    """
    sub = db.query(models.UserSubscription).filter(models.UserSubscription.id == subscription_id).first()
    if not sub:
        return None

    if sub_update.end_at is not None:
        sub.end_at = sub_update.end_at
    if sub_update.active is not None:
        sub.active = sub_update.active

    db.commit()
    db.refresh(sub)
    return sub

# ---------------------------
# Compras individuales
# ---------------------------
def create_document_purchase(
    db: Session, user_id: int, instance_id: int
) -> models.DocumentPurchase:
    token = str(uuid.uuid4())
    db_purchase = models.DocumentPurchase(
        user_id=user_id,
        instance_id=instance_id,
        access_token=token
    )
    db.add(db_purchase)
    db.commit()
    db.refresh(db_purchase)
    return db_purchase


def get_document_purchase_by_token(db: Session, token: str) -> models.DocumentPurchase | None:
    return db.query(models.DocumentPurchase).filter(
        models.DocumentPurchase.access_token == token
    ).first()

# ---------------------------
# Validación de acceso final
# ---------------------------
def user_has_access_to_document(
    db: Session, user_id: int, instance_id: int
) -> bool:
    inst = get_document_instance(db, instance_id)
    if not inst or inst.user_id != user_id:
        return False
    if inst.is_paid:
        return True
    if user_has_active_subscription(db, user_id):
        return True
    purchase = db.query(models.DocumentPurchase).filter(
        models.DocumentPurchase.user_id == user_id,
        models.DocumentPurchase.instance_id == instance_id
    ).first()
    return purchase is not None

# ---------------------------
# Uso diario de documentos
# ---------------------------
def increment_daily_usage(db: Session, doc_id: int) -> None:
    """
    Aumenta en 1 el uso del documento para el día actual,
    usando un upsert MySQL para escalabilidad.
    """
    stmt = mysql_insert(DocumentUsageDaily).values(
        doc_id=doc_id,
        day=date.today(),
        usage_count=1,
    )
    on_dup = stmt.on_duplicate_key_update(
        usage_count=stmt.inserted.usage_count + 1
    )
    db.execute(on_dup)

# ---------------------------
# Stripe: idempotencia
# ---------------------------
def stripe_event_exists(db: Session, event_id: str) -> bool:
    return db.query(models.StripeEventLog).filter_by(event_id=event_id).first() is not None

def register_stripe_event(db: Session, event_id: str, ev_type: str) -> None:
    db.add(models.StripeEventLog(event_id=event_id, type=ev_type))
    db.commit()

# ---------------------------
# Stripe: operaciones por stripe_subscription_id
# ---------------------------
def extend_subscription_by_stripe_id(db: Session, stripe_sub_id: str) -> None:
    sub = db.query(models.UserSubscription).filter_by(stripe_subscription_id=stripe_sub_id).first()
    if not sub:
        return
    plan = db.get(models.SubscriptionPlan, sub.plan_id)
    sub.end_at = sub.end_at + timedelta(days=plan.duration_days)
    sub.cancelled = False
    db.commit()

def cancel_subscription_by_stripe_id(db: Session, stripe_sub_id: str) -> None:
    sub = db.query(models.UserSubscription).filter_by(stripe_subscription_id=stripe_sub_id).first()
    if not sub:
        return
    sub.active = False
    sub.cancelled = True
    db.commit()


def get_subscription_plan_by_price_id(db: Session, price_id: str):
    """Devuelve el SubscriptionPlan cuyo external_price_id coincide con `price_id`."""
    return (
        db.query(models.SubscriptionPlan)
        .filter(models.SubscriptionPlan.external_price_id == price_id)
        .first()
    )
