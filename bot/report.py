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

_LEVEL_ORDER = {"dc": 0, "tls": 1, "tcp": 2, "none": 3}
_KIND_ORDER = {"faketls": 0, "secure": 1, "classic": 2}


def rank(pairs, geo=None) -> list:
    """Return every working proxy sorted best-first (caller slices top-N)."""
    geo = geo or {}

    def sort_key(entry):
        proxy, result = entry
        country = (geo.get(proxy.dedupe_key) or {}).get("cc")
        return (_LEVEL_ORDER.get(result.level, 9),
                _KIND_ORDER.get(proxy.secret.kind, 8),
                0 if country == "IR" else 1,
                result.latency_ms(),
                result.tcp_ms if result.tcp_ms is not None else 10 ** 9)

    return sorted([e for e in pairs if e[1].level != "none"], key=sort_key)


def proxy_link(proxy) -> str:
    return (f"tg://proxy?server={proxy.server}&port={proxy.port}"
            f"&secret={proxy.secret.hex()}")


def _country(proxy, geo) -> str:
    return (geo.get(proxy.dedupe_key) or {}).get("cc") or "-"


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
    tls_in_top = sum(1 for p, _ in top if p.secret.emulate_tls)
    iran_in_top = sum(1 for p, _ in top if _country(p, geo) == "IR")

    # ------------------------------------------------ .atpr : one link per line
    atpr_path = os.path.join(cfg.out_dir, "top20.atpr")
    with open(atpr_path, "w", encoding="utf-8") as fh:
        for proxy, _ in top:
            fh.write(proxy_link(proxy) + "\n")

    # ------------------------------------------------ .txt : human-readable list
    txt_path = os.path.join(cfg.out_dir, "top20.txt")
    lines = [
        "20 پروکسی برتر MTProto برای تلگرام (بهینه برای اینترنت ایران)",
        f"زمان گزارش: {now.strftime('%Y-%m-%d %H:%M UTC')}",
        f"تست شده: {stats['tested']} | تأیید با دیتاسنتر تلگرام: {stats['dc']} "
        f"| FakeTLS تأییدشده: {stats.get('faketls', 0)} | فقط TCP: {stats['tcp']} "
        f"| داخل ایران: {stats.get('iran', 0)}",
        f"در ۲۰ برتر: {tls_in_top} پروکسی FakeTLS (مقاوم به فیلترینگ) و "
        f"{iran_in_top} سرور داخل ایران",
        "",
    ]
    for index, (proxy, result) in enumerate(top, 1):
        ping = result.tcp_ms if result.tcp_ms is not None else "-"
        delay = result.rtt_ms if result.rtt_ms is not None else "-"
        lines.append(f"{index}. ping={ping}ms delay={delay}ms "
                     f"class={_class_tag(proxy)} country={_country(proxy, geo)} "
                     f"src={proxy.source}")
        lines.append(f"   {proxy_link(proxy)}")
    lines.append("")
    lines.append("نکته: پروکسی‌های class=faketls+TLS و country=IR از داخل ایران "
                 "بهترین شانس اتصال را دارند؛ اگر یکی Unavailable بود، مورد بعدی "
                 "را امتحان کنید یا از لیست پشتیبان (top50.txt) استفاده کنید.")
    with open(txt_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

    # ------------------------------------------------ backup list for the user
    backup_path = os.path.join(cfg.out_dir, "top50.txt")
    blines = [
        f"لیست پشتیبان {cfg.top_backup_n} پروکسی (وقتی ۲۰ تا اول کار نکردند)",
        f"زمان گزارش: {now.strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    for index, (proxy, result) in enumerate(backup, 1):
        ping = result.tcp_ms if result.tcp_ms is not None else "-"
        delay = result.rtt_ms if result.rtt_ms is not None else "-"
        blines.append(f"{index}. ping={ping}ms delay={delay}ms "
                      f"class={_class_tag(proxy)} country={_country(proxy, geo)}")
        blines.append(f"   {proxy_link(proxy)}")
    with open(backup_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(blines))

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
                "link": proxy_link(proxy),
            }
            for index, (proxy, result) in enumerate(top, 1)
        ],
    }
    if adsl_lists:
        payload["adsl_files"] = {
            label: {
                "file": f"{stem}.atpr",
                "providers": providers,
                "count": len(entries),
                "faketls": sum(1 for p, _ in entries if p.secret.emulate_tls),
                "iran_hosted": sum(1 for p, _ in entries
                                   if _country(p, geo) == "IR"),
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
        f"ترکیب ۲۰ برتر: {tls_in_top} پروکسی FakeTLS + {iran_in_top} سرور داخل ایران",
        f"فایل‌های ویژه ADSL: Adsl_1.atpr (مخابرات) و Adsl_2.atpr "
        f"(مکس‌نت و آسیانت) — هرکدام {cfg.top_n} پروکسی",
        f"بهترین پروکسی: ping={best.tcp_ms}ms delay={best.rtt_ms}ms "
        f"class={_class_tag(best_proxy)} country={_country(best_proxy, geo)}",
        "",
        "پنج مورد اول:",
    ]
    for index, (proxy, result) in enumerate(top[:5], 1):
        lines.append(f"{index}) ping={result.tcp_ms}ms delay={result.rtt_ms}ms "
                     f"{_class_tag(proxy)} {_country(proxy, geo)}"
                     f" -> {proxy.server}:{proxy.port}")
    lines.append("")
    lines.append("پروکسی‌های FakeTLS و سرورهای داخل ایران از داخل ایران "
                 "بهترین شانس اتصال را دارند. لیست پشتیبان در ریپو: results/top50.txt")
    lines.append(f"زمان: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    return "\n".join(lines)
