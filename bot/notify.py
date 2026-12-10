"""Delivery of the report to Eitaa (eitaayar.ir) and/or e-mail (SMTP).

Both channels are optional: when the credentials are not configured the
delivery is skipped with a warning and the workflow still succeeds.

Eitaa specifics: eitaayar.ir mirrors the Telegram bot API, so ``chat_id``
must be the NUMERIC id of the chat. A username like ``@alienstar`` normally
returns ``400: chat not found``. To make delivery work without manual
troubleshooting this module:

1. tries the configured ``EITAA_CHAT_ID``,
2. falls back to a chat id remembered from a previous run
   (``results/state.json``),
3. asks the bot for ``getUpdates`` and tries every chat that ever wrote to
   the bot — after the user presses START once, their numeric id is
   discovered automatically — and
4. remembers the chat id that worked, so later runs deliver instantly.
"""

from __future__ import annotations

import json
import mimetypes
import os
import smtplib
import time
from email.message import EmailMessage

import requests

EITAAYAR_BASE = "https://eitaayar.ir/api"

HINT = ("Eitaa delivery failed: no working chat id. Open Eitaa, find your own "
        "bot (the one whose token is stored in EITAA_TOKEN), press START and "
        "send any message once. The numeric chat id is then discovered "
        "automatically on the next run.")


def _state_path(cfg) -> str:
    return os.path.join(cfg.out_dir, "state.json")


def _load_state(cfg) -> dict:
    try:
        with open(_state_path(cfg), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_state(cfg, patch: dict) -> None:
    try:
        data = _load_state(cfg)
        data.update(patch)
        data["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
        with open(_state_path(cfg), "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    except Exception as exc:
        print(f"[notify] state save failed: {exc}")


def _call(cfg, method: str, data: dict, files: dict | None = None):
    """POST one eitaayar method; return (ok, description). ok is the JSON ok."""
    resp = requests.post(f"{EITAAYAR_BASE}/{cfg.eitaa_token}/{method}",
                         data=data, files=files, timeout=90)
    try:
        payload = resp.json()
    except Exception:
        payload = {}
    ok = bool(payload.get("ok"))
    desc = payload.get("description") or (resp.text[:120] if not ok else "OK")
    return ok, desc


def _discovered_chats(cfg) -> list:
    """Chat ids of everyone who ever wrote to the bot (needs one START)."""
    try:
        resp = requests.get(f"{EITAAYAR_BASE}/{cfg.eitaa_token}/getUpdates",
                            timeout=30)
        payload = resp.json()
    except Exception as exc:
        print(f"[notify] getUpdates failed: {exc}")
        return []
    if not isinstance(payload, dict):
        return []
    if payload.get("ok") is False:
        print(f"[notify] getUpdates -> {payload.get('description')}")
        return []
    updates = payload.get("result") or []
    chats = []
    for upd in updates if isinstance(updates, list) else []:
        for key in ("message", "edited_message", "channel_post",
                    "edited_channel_post", "chat_member", "my_chat_member"):
            chat = (upd.get(key) or {}).get("chat") or {}
            cid = chat.get("id")
            if cid is None:
                continue
            label = chat.get("username") or chat.get("first_name") \
                or chat.get("type", "chat")
            chats.append((str(cid), str(label)))
    return chats


def _candidates(cfg) -> list:
    """Ordered, de-duplicated (chat_id, label) pairs to try."""
    out: list = []

    def add(cid, label):
        cid = str(cid).strip()
        if cid and all(cid != c for c, _ in out):
            out.append((cid, label))

    if cfg.eitaa_chat_id:
        add(cfg.eitaa_chat_id, "secret")
    remembered = _load_state(cfg).get("eitaa_chat_id")
    if remembered:
        add(remembered, "remembered")
    for cid, label in _discovered_chats(cfg):
        add(cid, f"getUpdates:{label}")
    return out


def send_eitaa(cfg, text: str, file_path: str | None) -> bool:
    """Send the .atpr file + summary to Eitaa, auto-resolving the chat id."""
    if not cfg.eitaa_token:
        print("[notify] eitaa skipped: EITAA_TOKEN not set")
        return False

    candidates = _candidates(cfg)
    if not candidates:
        print(f"[notify] eitaa: no chat id available. {HINT}")
        return False
    print(f"[notify] eitaa candidates: {[c[0] for c in candidates]}")

    sent_to = None
    file_ok = False

    if file_path and os.path.exists(file_path):
        filename = os.path.basename(file_path)
        mime = mimetypes.guess_type(file_path)[0] or "application/octet-stream"
        for cid, label in candidates:
            with open(file_path, "rb") as fh:
                files = {"file": (filename, fh, mime)}
                try:
                    ok, desc = _call(cfg, "sendFile",
                                     {"chat_id": cid, "caption": text[:1000]},
                                     files=files)
                except Exception as exc:
                    print(f"[notify] sendFile chat {cid}: exception {exc}")
                    continue
            print(f"[notify] sendFile chat {cid} ({label}) -> "
                  f"{'OK' if ok else desc}")
            if ok:
                file_ok, sent_to = True, cid
                break
    else:
        print("[notify] eitaa sendFile skipped: file missing")

    text_ok = False
    targets = [(sent_to, "working chat")] if sent_to else candidates
    for cid, _ in targets:
        try:
            ok, desc = _call(cfg, "sendMessage",
                             {"chat_id": cid, "text": text[:4000]})
        except Exception as exc:
            print(f"[notify] sendMessage chat {cid}: exception {exc}")
            continue
        print(f"[notify] sendMessage chat {cid} -> {'OK' if ok else desc}")
        if ok:
            text_ok = True
            if not sent_to:
                sent_to = cid
            break

    if sent_to:
        _save_state(cfg, {"eitaa_chat_id": sent_to})
        print(f"[notify] eitaa delivered to chat {sent_to} "
              f"(id remembered for next runs)")
        return file_ok or text_ok

    print(f"[notify] eitaa delivery FAILED for every candidate. {HINT}")
    return False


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
    """Best-effort delivery over every configured channel, with a verdict."""
    eitaa_ok = send_eitaa(cfg, text, file_paths[0] if file_paths else None)
    mail_ok = send_email(cfg, text, file_paths)
    print(f"[deliver] verdict: eitaa={'OK' if eitaa_ok else 'FAILED'} | "
          f"email={'OK' if mail_ok else 'not configured / FAILED'}")
    if not (eitaa_ok or mail_ok):
        print("[deliver] WARNING: nothing was delivered; results are still "
              "committed to the repository under results/.")
