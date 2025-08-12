from sqlalchemy import (
    Column, Integer, String, Text, ForeignKey,
    DateTime, Boolean, Numeric, Date, func, JSON
)
from sqlalchemy.dialects.mysql import JSON
from sqlalchemy.orm import relationship
from .database import Base

# ---------------------------
# Roles de usuario
# ---------------------------
class Role(Base):
    __tablename__ = "roles"

    id   = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False)  # "admin", "mod", "user"

# ---------------------------
# Usuarios
# ---------------------------
class User(Base):
    __tablename__ = "users"

    id         = Column(Integer, primary_key=True, index=True)
    email      = Column(String(255), unique=True, nullable=False)
    password   = Column(String(255), nullable=False)
    full_name  = Column(String(255))
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False, default=3)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    is_verified = Column(Boolean, default=False, nullable=False)


    # Relaciones
    role      = relationship("Role")
    instances = relationship("DocumentInstance", back_populates="owner", cascade="all, delete")

# ---------------------------
# Plantillas de documento
# ---------------------------
class DocumentMaster(Base):
    __tablename__ = "documents_master"

    id          = Column(Integer, primary_key=True, index=True)
    title       = Column(String(255), nullable=False)
    description = Column(Text)
    category    = Column(String(100), nullable=False)

    # NUEVAS columnas
    docx_path   = Column(String(500), nullable=False)          # ruta al .docx
    fields       = Column(JSON, nullable=False, default=list)
    preview_path = Column(String(500))                         # miniatura opcional

    is_public   = Column(Boolean, default=False)
    created_at  = Column(DateTime(timezone=True), server_default=func.now())

    instances = relationship(
        "DocumentInstance",
        back_populates="template",
        cascade="all, delete",
    )

    daily_usage = relationship(
        "DocumentUsageDaily",
        back_populates="document",
        cascade="all, delete-orphan",
    )


# ---------------------------
# Instancias personalizadas
# ---------------------------
class DocumentInstance(Base):
    __tablename__ = "document_instances"

    id            = Column(Integer, primary_key=True, index=True)
    template_id   = Column(Integer, ForeignKey("documents_master.id", ondelete="CASCADE"), nullable=False)
    user_id       = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    form_data = Column(JSON, nullable=False)
    is_paid       = Column(Boolean, default=False)

    preview_render = Column(String(500))                    # PNG/JPG
    final_render   = Column(String(500))                    # PDF final
    created_at     = Column(DateTime(timezone=True), server_default=func.now())
    template  = relationship("DocumentMaster", back_populates="instances")
    owner     = relationship("User", back_populates="instances")
    purchases = relationship("DocumentPurchase",
                            back_populates="instance",
                            cascade="all, delete-orphan")


# ---------------------------
# Planes de suscripción
# ---------------------------
class SubscriptionPlan(Base):
    __tablename__ = "subscription_plans"

    id            = Column(Integer, primary_key=True, index=True)
    name          = Column(String(100), nullable=False)     # "mensual", "anual"
    price         = Column(Numeric(10, 2), nullable=False)
    duration_days = Column(Integer, nullable=False)         # 30, 365
    featured = Column(Boolean, default=False, nullable=False)  # ← AGREGA ESTA LÍNEA
    payment_link_url   = Column(String(500), nullable=False)      # ← nuevo
    external_price_id  = Column(String(255))                      # ← nuevo



    subscriptions = relationship("UserSubscription", back_populates="plan", cascade="all, delete")

# ---------------------------
# Suscripciones de usuario
# ---------------------------
class UserSubscription(Base):
    __tablename__ = "user_subscriptions"

    id         = Column(Integer, primary_key=True, index=True)
    user_id    = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    plan_id    = Column(Integer, ForeignKey("subscription_plans.id", ondelete="CASCADE"), nullable=False)
    start_at   = Column(DateTime(timezone=True), server_default=func.now())
    end_at     = Column(DateTime(timezone=True))
    active     = Column(Boolean, default=True)
    cancelled  = Column(Boolean, default=False)  # Nuevo campo: True si el usuario solicitó cancelación
    stripe_subscription_id = Column(String(255))


    user = relationship("User")
    plan = relationship("SubscriptionPlan", back_populates="subscriptions")

# ---------------------------
# Compras individuales de documento
# ---------------------------
class DocumentPurchase(Base):
    __tablename__ = "document_purchases"

    id            = Column(Integer, primary_key=True, index=True)
    instance_id   = Column(Integer, ForeignKey("document_instances.id", ondelete="CASCADE"), nullable=False)
    user_id       = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    purchased_at  = Column(DateTime(timezone=True), server_default=func.now())
    access_token  = Column(String(255), unique=True, nullable=False)  # token para descarga

    instance = relationship("DocumentInstance", back_populates="purchases")
    user     = relationship("User")


# ---------------------------
# Verificación de cuenta 
# ---------------------------

class EmailVerification(Base):
    __tablename__ = "email_verifications"

    id         = Column(Integer, primary_key=True, index=True)
    user_id    = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token      = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False)

    user = relationship("User")

# ---------------------------
# Uso diario
# ---------------------------

# 2) Definición de la nueva tabla document_usage_daily

class DocumentUsageDaily(Base):
    __tablename__ = "document_usage_daily"

    doc_id      = Column(
        Integer,
        ForeignKey("documents_master.id", ondelete="CASCADE"),
        primary_key=True
    )
    day         = Column(Date, primary_key=True, index=True)
    usage_count = Column(Integer, nullable=False, default=1)

    # Relación inversa hacia DocumentMaster
    document = relationship("DocumentMaster", back_populates="daily_usage")

# ---------------------------
# Eventos Stripe (idempotencia)
# ---------------------------
class StripeEventLog(Base):
    __tablename__ = "stripe_event_log"

    event_id    = Column(String(255), primary_key=True, index=True)
    type        = Column(String(100), nullable=False)
    received_at = Column(DateTime(timezone=True), server_default=func.now())