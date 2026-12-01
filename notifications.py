"""Explicitly enabled incident email over certificate-verified SMTP TLS."""

import os
import smtplib
import ssl
from email.headerregistry import Address
from email.errors import HeaderParseError
from email.message import EmailMessage


def email_settings():
    required = ("HOST", "USER", "PASSWORD", "FROM", "TO")
    settings = {key: os.environ.get("LOGSENTINEL_SMTP_" + key, "") for key in required}
    missing = ["LOGSENTINEL_SMTP_" + key for key, value in settings.items() if not value]
    if missing:
        raise ValueError("Missing email settings: " + ", ".join(missing))
    if any(char.isspace() or ord(char) < 32 for char in settings["HOST"]):
        raise ValueError("SMTP host must be a hostname without spaces or control characters")
    try:
        settings["PORT"] = int(os.environ.get("LOGSENTINEL_SMTP_PORT", "465"))
    except ValueError as error:
        raise ValueError("SMTP port must be an integer") from error
    if not 1 <= settings["PORT"] <= 65535:
        raise ValueError("SMTP port must be between 1 and 65535")
    for key in ("FROM", "TO"):
        try:
            address = Address(addr_spec=settings[key])
        except (ValueError, HeaderParseError) as error:
            raise ValueError("SMTP FROM and TO must each be a single email address") from error
        if not address.username or not address.domain:
            raise ValueError("SMTP FROM and TO must each include an email domain")
    return settings


def send_incident_email(incident, settings):
    state = "RESOLVED" if incident["closed_at"] else "ACKNOWLEDGED" if incident["acknowledged_at"] else "OPEN"
    message = EmailMessage()
    message["From"] = settings["FROM"]
    message["To"] = settings["TO"]
    message["Subject"] = f"LogSentinel incident {incident['id']}: {state}"
    message.set_content(f"Service: {incident['name']}\nIncident: {incident['id']}\nState: {state}\n"
                        f"Opened UTC: {incident['opened_at']}\nResolved UTC: {incident['closed_at'] or '-'}\n")
    try:
        with smtplib.SMTP_SSL(settings["HOST"], settings["PORT"], timeout=10,
                              context=ssl.create_default_context()) as server:
            server.login(settings["USER"], settings["PASSWORD"])
            server.send_message(message)
    except (smtplib.SMTPException, OSError) as error:
        # Provider responses can contain account details, so keep the CLI error generic.
        raise ValueError("Email submission failed. Check SMTP settings and retry with incident-email --id") from error
