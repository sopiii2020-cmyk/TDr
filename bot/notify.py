"""Delivery of the report to Eitaa (eitaayar.ir) and/or e-mail (SMTP).

Both channels are optional: when the credentials are not configured the
delivery is skipped with a warning and the workflow still succeeds.
"""

from __future__ import annotations

import mimetypes
import os
import smtplib
from email.message import EmailMessage

import requests

EITAAYAR_BASE = "https://eitaayar.ir/api"


def send_eitaa(cfg, text: str, file_path: str | None) -> bool:
    """Send to Eitaa via the eitaayar.ir bot API (sendFile + sendMessage)."""
    if not cfg.eitaa_token or not cfg.eitaa_chat_id:
        print("[notify] eitaa skipped: EITAA_TOKEN / EITAA_CHAT_ID not set")
        return False
    ok = False
    if file_path and os.path.exists(file_path):
        url = f"{EITAAYAR_BASE}/{cfg.eitaa_token}/sendFile"
        with open(file_path, "rb") as fh:
            files = {"file": (os.path.basename(file_path), fh,
                              mimetypes.guess_type(file_path)[0] or "application/octet-stream")}
            try:
                resp = requests.post(url, data={"chat_id": cfg.eitaa_chat_id,
                                                "caption": text[:1000]},
                                     files=files, timeout=60)
                print(f"[notify] eitaa sendFile -> HTTP {resp.status_code}: {resp.text[:200]}")
                ok = resp.ok
            except Exception as exc:
                print(f"[notify] eitaa sendFile failed: {exc}")
    # plain text message as well, so the list is readable inside the chat
    url = f"{EITAAYAR_BASE}/{cfg.eitaa_token}/sendMessage"
    try:
        resp = requests.post(url, data={"chat_id": cfg.eitaa_chat_id,
                                        "text": text[:4000]}, timeout=60)
        print(f"[notify] eitaa sendMessage -> HTTP {resp.status_code}: {resp.text[:200]}")
        ok = ok or resp.ok
    except Exception as exc:
        print(f"[notify] eitaa sendMessage failed: {exc}")
    return ok


def send_email(cfg, text: str, file_paths) -> bool:
    """Send the report as an e-mail with attachments over SMTP."""
    if not cfg.smtp_host or not cfg.smtp_user or not cfg.smtp_pass:
        print("[notify] e-mail skipped: SMTP_HOST / SMTP_USER / SMTP_PASS not set")
        return False
    message = EmailMessage()
    message["Subject"] = "گزارش 20 پروکسی برتر MTProto تلگرام"
    message["From"] = cfg.smtp_user
    message["To"] = cfg.mail_to
    message.set_content(text)
    for path in file_paths:
        if path and os.path.exists(path):
            data = open(path, "rb").read()
            message.add_attachment(
                data, maintype="application", subtype="octet-stream",
                filename=os.path.basename(path))
    try:
        if cfg.smtp_port == 465:
            server = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port, timeout=60)
        else:
            server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=60)
            server.starttls()
        with server:
            server.login(cfg.smtp_user, cfg.smtp_pass)
            server.send_message(message)
        print(f"[notify] e-mail sent to {cfg.mail_to}")
        return True
    except Exception as exc:
        print(f"[notify] e-mail failed: {exc}")
        return False


def deliver(cfg, text: str, file_paths) -> None:
    """Best-effort delivery over every configured channel."""
    send_eitaa(cfg, text, file_paths[0] if file_paths else None)
    send_email(cfg, text, file_paths)
