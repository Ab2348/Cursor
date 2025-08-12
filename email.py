from sib_api_v3_sdk import Configuration, ApiClient, TransactionalEmailsApi, SendSmtpEmail
from app.config import settings

def send_verification_email(email: str, full_name: str | None, token: str) -> None:
    # 1) Configuración de la API de Brevo
    cfg = Configuration()
    cfg.api_key["api-key"] = settings.brevo_api_key

    # 2) Construcción de datos del correo
    link = f"{settings.verification_base_url}?token={token}"
    sender = {"name": "Soporte", "email": settings.brevo_sender_email}
    to = [{"email": email, "name": full_name or ""}]

    if settings.brevo_template_id:
        # Usar plantilla en Brevo
        data = SendSmtpEmail(
            to=to,
            template_id=settings.brevo_template_id,
            params={"VERIFY_URL": link, "FULL_NAME": full_name or ""},
            sender=sender,
        )
    else:
        # HTML simple si no hay plantilla
        html = (
            f"<p>Hola {full_name or ''},</p>"
            f"<p>Confirma tu cuenta haciendo clic en el enlace:</p>"
            f"<p><a href='{link}'>Verificar cuenta</a></p>"
        )
        data = SendSmtpEmail(
            to=to,
            subject="Verifica tu cuenta",
            html_content=html,
            sender=sender,
        )

    # 3) Envío usando ApiClient sin context manager
    api_client = ApiClient(cfg)
    try:
        api = TransactionalEmailsApi(api_client)
        api.send_transac_email(data)
    finally:
        pass
