"""Rank the tested proxies and write the output artefacts.

Iran-aware ranking order (for a user on Rightel / Irancell / MCI / TIC):
  1. proof level        : dc > tls > tcp (real Telegram DC relay is proof #1)
  2. secret kind        : FakeTLS first - classic MTProto is DPI-blocked inside
                          Iran, FakeTLS mimics HTTPS and survives
  3. hosted in Iran     : domestic IPs stay reachable from Iranian ISPs even
                          during shutdowns and use free domestic traffic
  4. delay, then ping   : fastest first inside the same class
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from . import stability as _stability

_LEVEL_ORDER = {"dc": 0, "tls": 1, "tcp": 2, "none": 3}
_KIND_ORDER = {"faketls": 0, "secure": 1, "classic": 2}


def rank(pairs, geo=None, stability=None) -> list:
    """Return every working proxy sorted best-first (caller slices top-N).

    ``stability`` is the map from stability.load / stability.update; proxies
    that survived several consecutive runs are preferred inside the same
    proof class, so one-shot flappers sink below proven survivors.
    """
    geo = geo or {}
    stability = stability or {}

    def sort_key(entry):
        proxy, result = entry
        country = (geo.get(proxy.dedupe_key) or {}).get("cc")
        streak = _stability.streak(stability, proxy) if stability else 0
        return (_LEVEL_ORDER.get(result.level, 9),
                _KIND_ORDER.get(proxy.secret.kind, 8),
                0 if country == "IR" else 1,
                -streak,
                result.latency_ms(),
                result.tcp_ms if result.tcp_ms is not None else 10 ** 9)

    return sorted([e for e in pairs if e[1].level != "none"], key=sort_key)


def proxy_link(proxy, ip: str | None = None) -> str:
    """tg://proxy link, pinned to the IPv4 the probe actually reached.

    Publishing the verified IP instead of the source domain protects the
    link against Iranian ISP DNS poisoning / hijacking of small domains -
    the FakeTLS SNI still travels inside the secret, so nothing else
    changes for the client or the server.
    """
    host = ip or proxy.server
    return (f"tg://proxy?server={host}&port={proxy.port}"
            f"&secret={proxy.secret.hex()}")


def _country(proxy, geo) -> str:
    return (geo.get(proxy.dedupe_key) or {}).get("cc") or "-"


def _delay_stats(entries) -> dict | None:
    """min/avg/max measured handshake delay of a list (for last_run.json)."""
    values = [e[1].latency_ms() for e in entries]
    values = [v for v in values if v and v < 10 ** 9]
    if not values:
        return None
    return {"min": min(values), "avg": round(sum(values) / len(values)),
            "max": max(values)}


def _class_tag(proxy) -> str:
    tag = proxy.secret.kind
    if proxy.secret.emulate_tls:
        tag += "+TLS"
    return tag


def write_reports(cfg, ranked, stats, geo=None, adsl_lists=None) -> dict:
    """Write results/top20.atpr, top20.txt, top50.txt (backup) and last_run.json.

    When ``adsl_lists`` is passed it is also summarised inside last_run.json
    (file names, counts, and the ranked servers per provider group).
    """
    geo = geo or {}
    os.makedirs(cfg.out_dir, exist_ok=True)
    now = datetime.now(timezone.utc)

    top = ranked[:cfg.top_n]
    backup = ranked[:cfg.top_backup_n]

    # ------------------------------------------------ .atpr : one link per line
    # Links are pinned to the verified IPv4 (result.ip), not the source
    # domain, so ISP-level DNS poisoning cannot break them.
    atpr_path = os.path.join(cfg.out_dir, "top20.atpr")
    with open(atpr_path, "w", encoding="utf-8") as fh:
        for proxy, result in top:
            fh.write(proxy_link(proxy, result.ip) + "\n")

    # ------------------------------------------------ .txt : copy-friendly list
    # The .txt files are made for select-all -> copy -> paste into Telegram,
    # so they contain ONLY the tg://proxy links, nothing else (no header,
    # no numbering, no notes).  Per-proxy ping/delay/class details live in
    # last_run.json; run summary goes to the Eitaa / e-mail message text.
    txt_path = os.path.join(cfg.out_dir, "top20.txt")
    with open(txt_path, "w", encoding="utf-8") as fh:
        for proxy, result in top:
            fh.write(proxy_link(proxy, result.ip) + "\n")

    # ------------------------------------------------ backup list for the user
    backup_path = os.path.join(cfg.out_dir, "top50.txt")
    with open(backup_path, "w", encoding="utf-8") as fh:
        for proxy, result in backup:
            fh.write(proxy_link(proxy, result.ip) + "\n")

    # ------------------------------------------------ .json : machine readable
    json_path = os.path.join(cfg.out_dir, "last_run.json")
    payload = {
        "generated_at": now.isoformat(timespec="seconds"),
        "stats": stats,
        "adsl_files": {},
        "proxies": [
            {
                "rank": index,
                "server": proxy.server,
                "ip": result.ip,
                "port": proxy.port,
                "secret": proxy.secret.hex(),
                "kind": proxy.secret.kind,
                "faketls": proxy.secret.emulate_tls,
                "country": _country(proxy, geo),
                "isp": (geo.get(proxy.dedupe_key) or {}).get("isp", ""),
                "source": proxy.source,
                "level": result.level,
                "ping_ms": result.tcp_ms,
                "delay_ms": result.rtt_ms,
                "link": proxy_link(proxy, result.ip),
            }
            for index, (proxy, result) in enumerate(top, 1)
        ],
    }
    if adsl_lists:
        pinned = set(adsl_lists.get("pinned") or [])

        def _pin_count(entries):
            return sum(1 for p, r in entries
                       if f"{(r.ip or p.server or '').lower()}:{p.port}"
                       in pinned)

        payload["adsl_files"] = {
            label: {
                "file": f"{stem}.atpr",
                "providers": providers,
                "count": len(entries),
                "faketls": sum(1 for p, _ in entries if p.secret.emulate_tls),
                "iran_hosted": sum(1 for p, _ in entries
                                   if _country(p, geo) == "IR"),
                "line_verified": _pin_count(entries),
                "delay_ms": _delay_stats(entries),
                "ordered_by": ("line-verified-first-then-score"
                               if pinned and _pin_count(entries)
                               else "score-then-ping"),
                "servers": [f"{p.server}:{p.port}" for p, _ in entries],
            }
            for label, stem, providers, entries in (
                ("tci", "Adsl_1", "مخابرات (TCI)", adsl_lists.get("tci", [])),
                ("mxat", "Adsl_2", "مکس‌نت / آسیانت", adsl_lists.get("mxat", [])),
            )
        }
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)

    return {"atpr": atpr_path, "txt": txt_path,
            "backup": backup_path, "json": json_path}


def summary_text(cfg, ranked, stats, geo=None) -> str:
    """Persian summary used by the Eitaa / e-mail notifications."""
    geo = geo or {}
    top = ranked[:cfg.top_n]
    if not ranked:
        return ("گزارش پروکسی تلگرام: هیچ پروکسی سالمی پیدا نشد."
                f" (تست شده: {stats['tested']})")
    best_proxy, best = ranked[0]
    tls_in_top = sum(1 for p, _ in top if p.secret.emulate_tls)
    iran_in_top = sum(1 for p, _ in top if _country(p, geo) == "IR")
    lines = [
        "20 پروکسی برتر MTProto تلگرام (بهینه برای ایران)",
        f"تست شده: {stats['tested']} | تأیید با دیتاسنتر: {stats['dc']}"
        f" | FakeTLS تأییدشده: {stats.get('faketls', 0)} "
        f"| داخل ایران: {stats.get('iran', 0)}",
        f"تست دومرحله‌ای قبل از ارسال: {stats.get('reverified', 0)} پروکسی "
        "هم اکنون زنده‌اند (لینک‌ها با IP مستقیم و بدون DNS)",
        f"ترکیب ۲۰ برتر: {tls_in_top} پروکسی FakeTLS + {iran_in_top} سرور داخل ایران",
        f"فایل‌های ویژه ADSL: Adsl_1.atpr (مخابرات) و Adsl_2.atpr "
        f"(مکس‌نت و آسیانت) — هرکدام {cfg.top_n} پروکسی؛ مدخل‌های اول همان "
        "سرور تأییدشده روی خط واقعی کاربر است (results/user_verified.json) "
        "و بقیه بر اساس امتیاز خط و پینگ مرتب شده‌اند",
        f"بهترین پروکسی: ping={best.tcp_ms}ms delay={best.rtt_ms}ms "
        f"class={_class_tag(best_proxy)} country={_country(best_proxy, geo)}",
        "",
        "پنج مورد اول:",
    ]
    for index, (proxy, result) in enumerate(top[:5], 1):
        lines.append(f"{index}) ping={result.tcp_ms}ms delay={result.rtt_ms}ms "
                     f"{_class_tag(proxy)} {_country(proxy, geo)}"
                     f" -> {result.ip or proxy.server}:{proxy.port}")
    lines.append("")
    lines.append("راهنمای مهم: لینک‌ها را فقط در تلگرام رسمی به‌روز باز کنید "
                 "(نسخه 7 به بعد). در ایتا یا نسخه‌های قدیمی تلگرام، FakeTLS "
                 "پشتیبانی نمی‌شود و همه پروکسی‌ها Unavailable نشان داده می‌شوند. "
                 "اگر یکی وصل نشد، مورد بعدی را امتحان کنید.")
    lines.append("نکته دربارهٔ Unavailable اولیه: بعد از ایمپورت گروهی، تلگرام "
                 "همهٔ پروکسی‌ها را تقریباً هم‌زمان با تایم‌اوت کوتاه چک می‌کند "
                 "و روی ADSL ایران معمولاً اولش همه Unavailable می‌خوانند — ولی "
                 "روی هر کد که بزنید وصل می‌شود و پینگش نمایش داده می‌شود. "
                 "این خرابی لیست نیست؛ رفتار خود تلگرام است.")
    lines.append("پروکسی‌های FakeTLS و سرورهای داخل ایران از داخل ایران "
                 "بهترین شانس اتصال را دارند. لیست پشتیبان در ریپو: results/top50.txt")
    lines.append(f"زمان: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    return "\n".join(lines)
