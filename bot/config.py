"""Runtime configuration, all values can be overridden with environment vars."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


@dataclass
class Config:
    # --- testing -------------------------------------------------------------
    max_candidates: int = _env_int("MAX_CANDIDATES", 3000)
    concurrency: int = _env_int("CONCURRENCY", 120)
    probe_timeout: float = _env_float("PROBE_TIMEOUT", 8.0)
    deadline_seconds: int = _env_int("DEADLINE_SECONDS", 900)
    dc_id: int = _env_int("DC_ID", 2)
    top_n: int = _env_int("TOP_N", 20)
    top_backup_n: int = _env_int("TOP_BACKUP_N", 50)

    # --- output --------------------------------------------------------------
    out_dir: str = os.getenv("OUT_DIR", "results")

    # --- extra sources -------------------------------------------------------
    tme_channels: list = field(default_factory=lambda: [
        c.strip() for c in os.getenv("TME_CHANNELS", "").split(",") if c.strip()])

    # --- credentials (all optional) -------------------------------------------
    github_token: str = os.getenv("GITHUB_TOKEN", "")
    # Eitaa messenger (eitaayar.ir bot API)
    eitaa_token: str = os.getenv("EITAA_TOKEN", "")
    eitaa_chat_id: str = os.getenv("EITAA_CHAT_ID", "")
    # e-mail delivery over SMTP
    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = _env_int("SMTP_PORT", 465)
    smtp_user: str = os.getenv("SMTP_USER", "")
    smtp_pass: str = os.getenv("SMTP_PASS", "")
    mail_to: str = os.getenv("MAIL_TO") or "Rahbarnejad@chmail.ir"
