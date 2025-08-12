from datetime import datetime
from typing import Optional, Dict, Any, List, Union, Literal

import bleach               
import re
from pydantic import BaseModel, EmailStr, constr, Field, HttpUrl, field_validator

# ============================================================================
# 1) Esquemas para Roles
# ============================================================================
class RoleBase(BaseModel):
    name: str


class Role(RoleBase):
    id: int

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# 2) Esquemas para Usuario (login / registro)
# ---------------------------------------------------------------------------
import re
import bleach
from datetime import datetime
from typing import Optional, List, Dict, Any

from pydantic import (
    BaseModel,
    EmailStr,
    field_validator,   # v2
    constr,
)

# ---------- helper común ----------
def _clean(value: str) -> str:
    """Sanitiza con bleach (sin etiquetas) y recorta espacios."""
    return bleach.clean(value, tags=[], attributes={}, strip=True).strip()


# =======================
# 2.1  UserBase (público)
# =======================
class UserBase(BaseModel):
    email: EmailStr
    full_name: Optional[str] = None

    # Sanitizado PREVIO
    @field_validator("email", mode="before")
    @classmethod
    def _sanitize_email(cls, v: str) -> str:
        return _clean(v)

    @field_validator("full_name", mode="before")
    @classmethod
    def _sanitize_name(cls, v: Optional[str]) -> Optional[str]:
        return _clean(v) if v is not None else v

    # Regex de nombre
    @field_validator("full_name")
    @classmethod
    def _full_name_regex(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            pattern = r"^[\w\sÁÉÍÓÚáéíóúÑñ.'-]+$"
            if not re.match(pattern, v):
                raise ValueError("El nombre completo contiene caracteres inválidos")
        return v


# =========================
# 2.2  UserCreate (privado)
# =========================
class UserCreate(UserBase):
    password: str = Field(
        min_length=8,
        max_length=128,
        description="Debe contener al menos una mayúscula, una minúscula y un número"
    )

    @field_validator("password")
    @classmethod
    def _strong(cls, v: str) -> str:
        import re
        pat = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).+$"
        if not re.match(pat, v):
            raise ValueError(
                "La contraseña debe contener al menos una mayúscula, una minúscula y un número"
            )
        return v


# =========================
# 2.3  User (respuesta)
# =========================
class Role(BaseModel):  # ← simplificado; conserva tu versión real
    id: int
    name: str

    class Config:
        from_attributes = True


class User(UserBase):
    id: int
    role_id: int
    role: Role
    is_verified: bool
    created_at: datetime

    class Config:
        from_attributes = True


# ============================================================================
# 3) Esquemas para DocumentMaster (Plantilla)
# ============================================================================
class DocumentMasterBase(BaseModel):
    title: str
    description: Optional[str] = None
    category: str
    is_public: bool = False


class DocumentMasterCreate(DocumentMasterBase):
    pass  # el archivo .docx se recibe vía FastAPI UploadFile


class DocumentMasterSimple(BaseModel):
    id: int
    title: str
    category: str

class FieldMeta(BaseModel):
    name: str
    label: str
    hint: Optional[str] = None
    type: str = "text"
    required: bool = False

class DocumentMaster(DocumentMasterBase):
    id: int
    docx_path: str

    fields: List[FieldMeta]

    preview_path: Optional[str] = None
    created_at: datetime

    class Config:
        from_attributes = True




# ============================================================================
# 4) Esquemas para DocumentInstance (Copia Personalizada)
# ============================================================================
class DocumentInstanceBase(BaseModel):
    template_id: int
    form_data: Dict[str, Any]


class DocumentInstanceUpdate(BaseModel):
    form_data: Optional[Dict[str, Any]] = None

    class Config:
        extra = "forbid"


class DocumentInstanceCreate(DocumentInstanceBase):
    pass


class DocumentInstance(BaseModel):
    id: int
    user_id: int
    template_id: int
    form_data: Dict[str, Any]
    is_paid: bool
    preview_render: Optional[str]
    final_render: Optional[str]
    created_at: datetime
    template: DocumentMasterSimple

    class Config:
        from_attributes = True


# ============================================================================
# 5) Planes de suscripción
# ============================================================================
class SubscriptionPlanBase(BaseModel):
    name: str
    price: float
    duration_days: int
    featured: bool = False 
    payment_link_url: str  # ← agrega este campo, requerido
    external_price_id: Optional[str] = None  # ← puede ser opcional



class SubscriptionPlanCreate(SubscriptionPlanBase):
    pass


class SubscriptionPlan(SubscriptionPlanBase):
    id: int

    class Config:
        from_attributes = True


# ============================================================================
# 6) Suscripciones de usuario
# ============================================================================
class UserSubscriptionBase(BaseModel):
    plan_id: int


class UserSubscriptionCreate(UserSubscriptionBase):
    pass


class UserSubscriptionUpdate(BaseModel):
    days_delta: Optional[int] = None
    active: Optional[bool] = None


class UserSubscriptionCancel(BaseModel):
    motivo: Optional[str] = None


class UserSubscription(UserSubscriptionBase):
    id: int
    user_id: int
    start_at: datetime
    end_at: datetime
    active: bool
    cancelled: bool
    plan: SubscriptionPlan

    class Config:
        from_attributes = True


class AdminAssignSubscription(BaseModel):
    plan_id: int


# ============================================================================
# 7) Compras individuales de documentos
# ============================================================================
class DocumentPurchaseBase(BaseModel):
    instance_id: int


class DocumentPurchaseCreate(DocumentPurchaseBase):
    pass


class DocumentPurchase(DocumentPurchaseBase):
    id: int
    user_id: int
    purchased_at: datetime
    access_token: str

    class Config:
        from_attributes = True


# ============================================================================
# 8) DTOs de administración
# ============================================================================
class AdminSubscription(BaseModel):
    user_id: int
    user_email: str
    plan: Optional[SubscriptionPlan] = None
    start_at: Optional[datetime] = None
    end_at: Optional[datetime] = None
    active: bool
    cancelled: bool

    class Config:
        from_attributes = True


class SubscriptionPayRequest(BaseModel):
    plan_id: int

class PaymentURL(BaseModel):
    url: HttpUrl


class SessionStatus(BaseModel):
    """Devuelve el estado de la sesión de Checkout."""
    status: Literal["open", "complete", "expired"]