"""Delivery of the report to Eitaa (eitaayar.ir) and/or e-mail (SMTP).

Both channels are optional: when the credentials are not configured the
delivery is skipped with a warning and the workflow still succeeds.

Eitaa specifics (per the official eitaayar.ir API guide):
* only three methods exist: getMe, sendMessage, sendFile/sendDocument —
  there is NO getUpdates, so the bot cannot discover chats by itself;
* the bot can post ONLY to channels/groups where it is an ADMIN;
* ``chat_id`` is the numeric id shown in the eitaayar.ir panel ("channels"
  section) or a public channel username WITHOUT the leading ``@``;
* personal accounts cannot be messaged through this API.

Therefore this module:
1. validates the token with ``getMe`` (so a wrong token is obvious),
2. tries every sensible form of ``EITAA_CHAT_ID`` (with and without ``@``,
   plus the id remembered from a previous successful run in
   ``results/state.json``),
3. falls back from ``sendFile`` to ``sendDocument`` if needed, and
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

HINT = ("eitaayar.ir can post ONLY to channels/groups where the bot is an "
        "ADMIN — it cannot message personal accounts. Fix: in Eitaa add your "
        "bot (the one in EITAA_TOKEN) as an ADMIN of your channel, then set "
        "EITAA_CHAT_ID to that channel's username WITHOUT '@' or to the "
        "numeric id shown in your eitaayar.ir panel (channels section).")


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
    """POST one eitaayar method; return (ok, description, payload).

    ``ok`` mirrors the JSON ``ok`` field (HTTP 200 alone means nothing).
    """
    resp = requests.post(f"{EITAAYAR_BASE}/{cfg.eitaa_token}/{method}",
                         data=data, files=files, timeout=90)
    try:
        payload = resp.json()
    except Exception:
        payload = {}
    ok = bool(payload.get("ok"))
    desc = payload.get("description") or (resp.text[:120] if not ok else "OK")
    return ok, desc, payload


def _variants(value) -> list:
    """All sensible spellings of a chat id: '@x' -> ['@x', 'x']."""
    v = str(value or "").strip()
    if not v:
        return []
    return [v, v[1:]] if v.startswith("@") else [v]


def _candidates(cfg) -> list:
    """Ordered, de-duplicated (chat_id, label) pairs to try."""
    out: list = []

    def add(cid, label):
        cid = str(cid).strip()
        if cid and all(cid != c for c, _ in out):
            out.append((cid, label))

    remembered = _load_state(cfg).get("eitaa_chat_id")
    if remembered:
        for v in _variants(remembered):
            add(v, "remembered")
    if cfg.eitaa_chat_id:
        for v in _variants(cfg.eitaa_chat_id):
            add(v, "secret")
    return out


def send_eitaa(cfg, text: str, files_with_captions) -> bool:
    """Send one or more files (each with its own caption) + summary to Eitaa.

    ``files_with_captions`` is a list of ``(file_path, caption)`` tuples, in
    the order they should appear in the channel (top20 first, then the two
    ADSL lists).  Once a working chat id is found it is reused for the
    remaining files without retrying the other candidates.
    """
    if not cfg.eitaa_token:
        print("[notify] eitaa skipped: EITAA_TOKEN not set")
        return False

    # token self-check: proves the token works and shows WHICH bot it is
    try:
        ok_me, me_desc, me = _call(cfg, "getMe", {})
    except Exception as exc:
        print(f"[notify] eitaa getMe failed: {exc}")
        return False
    if not ok_me:
        print(f"[notify] eitaa token check FAILED: {me_desc} "
              f"(EITAA_TOKEN is wrong or expired)")
        return False
    bot = me.get("result") or {}
    print(f"[notify] eitaa token OK, bot: "
          f"{bot.get('username') or bot.get('first_name') or 'unknown'} "
          f"(id {bot.get('id')})")

    candidates = _candidates(cfg)
    if not candidates:
        print(f"[notify] eitaa: no chat id configured. {HINT}")
        return False
    print(f"[notify] eitaa candidates: {[c[0] for c in candidates]}")

    sent_to = None
    file_ok = 0
    file_wanted = 0

    for file_path, caption in files_with_captions:
        if not (file_path and os.path.exists(file_path)):
            print(f"[notify] eitaa sendFile skipped, file missing: {file_path}")
            continue
        file_wanted += 1
        filename = os.path.basename(file_path)
        mime = mimetypes.guess_type(file_path)[0] or "application/octet-stream"
        # the chat that worked for the first file goes first for the rest
        ordered = ([(sent_to, "working chat")] if sent_to else []) + candidates
        for cid, label in ordered:
            ok = False
            try:
                with open(file_path, "rb") as fh:
                    files = {"file": (filename, fh, mime)}
                    ok, desc, _ = _call(cfg, "sendFile",
                                        {"chat_id": cid,
                                         "caption": (caption or text)[:1000]},
                                        files=files)
                    if not ok and "method not found" in str(desc).lower():
                        with open(file_path, "rb") as fh2:
                            files = {"file": (filename, fh2, mime)}
                            ok, desc, _ = _call(cfg, "sendDocument",
                                                {"chat_id": cid,
                                                 "caption": (caption or text)[:1000]},
                                                files=files)
            except Exception as exc:
                print(f"[notify] sendFile {filename} chat {cid}: exception {exc}")
                continue
            print(f"[notify] sendFile {filename} chat {cid} ({label}) -> "
                  f"{'OK' if ok else desc}")
            if ok:
                file_ok += 1
                if not sent_to:
                    sent_to = cid
                break

    if file_wanted == 0:
        print("[notify] eitaa sendFile skipped: no file present")

    text_ok = False
    targets = [(sent_to, "working chat")] if sent_to else candidates
    for cid, _ in targets:
        try:
            ok, desc, _ = _call(cfg, "sendMessage",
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
              f"({file_ok}/{file_wanted} files + text; remembered for next runs)")
        return bool(file_ok or text_ok)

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


def deliver(cfg, text: str, file_paths, eitaa_files=None) -> None:
    """Best-effort delivery over every configured channel, with a verdict.

    ``eitaa_files`` is an optional list of ``(path, caption)`` for Eitaa;
    when omitted, the first ``file_paths`` entry is sent alone.
    """
    if eitaa_files is None:
        eitaa_files = [(file_paths[0], text)] if file_paths else []
    eitaa_ok = send_eitaa(cfg, text, eitaa_files)
    mail_ok = send_email(cfg, text, file_paths)
    print(f"[deliver] verdict: eitaa={'OK' if eitaa_ok else 'FAILED'} | "
          f"email={'OK' if mail_ok else 'not configured / FAILED'}")
    if not (eitaa_ok or mail_ok):
        print("[deliver] WARNING: nothing was delivered; results are still "
              "committed to the repository under results/.")
