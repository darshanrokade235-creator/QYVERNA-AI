"""QYVERNA AI - Optional SMTP Alerting. Disabled unless MAIL_ENABLED=1."""
import logging
import smtplib
from email.mime.text import MIMEText

from config import Config

log = logging.getLogger("qyverna.mailer")


def send_alert(subject: str, body: str, to: str = None) -> bool:
    """Send an alert email. Returns True on success, False otherwise."""
    recipient = to or Config.MAIL_TO
    if not Config.MAIL_ENABLED or not recipient or not Config.MAIL_USER:
        log.info("Email alert skipped (disabled or not configured): %s", subject)
        return False
    try:
        msg = MIMEText(body, "plain", "utf-8")
        msg["Subject"] = subject
        msg["From"] = Config.MAIL_USER
        msg["To"] = recipient
        with smtplib.SMTP(Config.MAIL_HOST, Config.MAIL_PORT, timeout=15) as smtp:
            smtp.starttls()
            smtp.login(Config.MAIL_USER, Config.MAIL_PASSWORD)
            smtp.send_message(msg)
        log.info("Alert email sent to %s", recipient)
        return True
    except Exception as exc:  # pragma: no cover
        log.error("Email alert failed: %s", exc)
        return False
