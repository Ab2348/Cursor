# app/config.py
from pydantic_settings import BaseSettings
from pydantic import Field, field_validator, validator
import redis

class Settings(BaseSettings):
    # ----- Conexión BD -----
    db_host: str = Field(..., alias="DB_HOST")
    db_port: int = Field(..., alias="DB_PORT")
    db_user: str = Field(..., alias="DB_USER")
    db_password: str = Field(..., alias="DB_PASSWORD")
    db_name: str = Field(..., alias="DB_NAME")

    secret_key: str = Field(..., alias="SECRET_KEY")

    # ----- Vars de seguridad -----
    allowed_origins: list[str] = Field(..., alias="ALLOWED_ORIGINS")
    cookie_domain: str | None = Field(None, alias="COOKIE_DOMAIN")
    secure_cookies: bool = Field(False, alias="SECURE_COOKIES")   # true solo en prod
    env: str = Field(..., alias="ENV")                            # dev | prod
    csrf_secret: str = Field(..., alias="CSRF_SECRET")

    # ----- Email  -----
    brevo_api_key: str = Field(..., alias="BREVO_API_KEY")
    brevo_sender_email: str = Field(..., alias="BREVO_SENDER_EMAIL")
    verification_base_url: str = Field(..., alias="VERIFICATION_BASE_URL")
    brevo_template_id: int | None = Field(None, alias="BREVO_TEMPLATE_ID")

    # ----- Redis -----
    redis_url: str = Field(..., alias="REDIS_URL")


    # ----- Stripe -----
    stripe_secret_key: str = Field(..., alias="STRIPE_SECRET_KEY")
    stripe_webhook_secret: str = Field(..., alias="STRIPE_WEBHOOK_SECRET")
    payment_token_secret: str = Field(..., alias="PAYMENT_TOKEN_SECRET")

    # ---------------------------------------------------------------------
    #                    SELECCIÓN DE BACKENDS 
    # ---------------------------------------------------------------------
    processing_backend: str = Field("local", alias="PROCESSING_BACKEND")  # local | remote | external | cloudconvert
    remote_processor_url: str = Field(
        "", alias="REMOTE_PROCESSOR_URL"
    )  

    # Almacenamiento (Fase 2: este cambio)
    storage_backend: str = Field(..., alias="STORAGE_BACKEND")  # local | external | s3
    local_storage_path: str = Field(..., alias="LOCAL_STORAGE_PATH")

    # API externa (laptop) compartida para almacenamiento externo (y opcionalmente procesador externo)
    external_api_base_url: str = Field("", alias="EXTERNAL_API_BASE_URL")
    external_api_token: str = Field("", alias="EXTERNAL_API_TOKEN")

    # Opcional: credenciales S3/minio (solo si STORAGE_BACKEND=s3)
    s3_endpoint_url: str | None = Field(None, alias="S3_ENDPOINT_URL")
    s3_region_name: str | None = Field(None, alias="S3_REGION_NAME")
    s3_access_key_id: str | None = Field(None, alias="S3_ACCESS_KEY_ID")
    s3_secret_access_key: str | None = Field(None, alias="S3_SECRET_ACCESS_KEY")
    s3_bucket_name: str | None = Field(None, alias="S3_BUCKET_NAME")

    # ----- utilidades -----
    @property
    def is_prod(self) -> bool:
        return self.env.lower() == "prod"

    # ALLOWED_ORIGINS llega como lista separada por comas
    @validator("allowed_origins", pre=True)
    def split_origins(cls, v: str | list[str]):
        if isinstance(v, str):
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    @property
    def storage_backend_normalized(self) -> str:
        return (self.storage_backend or "").lower().strip()

    @property
    def processing_backend_normalized(self) -> str:
        return (self.processing_backend or "").lower().strip()

    @property
    def external_api_base(self) -> str:
        return (self.external_api_base_url or "").rstrip("/")

    class Config:
        env_file = ".env"
        extra = "ignore"
        case_sensitive = False

settings = Settings()

# Configuración de Redis
redis_client = redis.Redis.from_url(
    settings.redis_url,
    decode_responses=True,     # ← igual que antes
)
