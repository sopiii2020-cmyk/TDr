"""Rank the tested proxies and write the output artefacts (.atpr, .txt, .json)."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone

_LEVEL_ORDER = {"dc": 0, "tls": 1, "tcp": 2, "none": 3}


def rank(pairs, top_n: int = 20) -> list:
    """Sort (proxy, result) pairs: DC-verified first, then by delay and ping."""
    def sort_key(entry):
        result = entry[1]
        return (_LEVEL_ORDER.get(result.level, 9),
                result.latency_ms(),
                result.tcp_ms if result.tcp_ms is not None else 10 ** 9)

    ranked = sorted([e for e in pairs if e[1].level != "none"], key=sort_key)
    return ranked[:top_n]


def proxy_link(proxy) -> str:
    return (f"tg://proxy?server={proxy.server}&port={proxy.port}"
            f"&secret={proxy.secret.hex()}")


def write_reports(cfg, ranked, stats) -> dict:
    """Write results/top20.atpr, results/top20.txt and results/last_run.json."""
    os.makedirs(cfg.out_dir, exist_ok=True)
    now = datetime.now(timezone.utc)

    # ------------------------------------------------ .atpr : one link per line
    atpr_path = os.path.join(cfg.out_dir, "top20.atpr")
    with open(atpr_path, "w", encoding="utf-8") as fh:
        for proxy, _ in ranked:
            fh.write(proxy_link(proxy) + "\n")

    # ------------------------------------------------ .txt : human-readable list
    txt_path = os.path.join(cfg.out_dir, "top20.txt")
    lines = [
        "20 پروکسی برتر MTProto برای تلگرام",
        f"زمان گزارش: {now.strftime('%Y-%m-%d %H:%M UTC')}",
        f"تست شده: {stats['tested']} | تأیید شده با دیتاسنتر تلگرام: "
        f"{stats['dc']} | تأیید FakeTLS: {stats['tls']} | فقط TCP: {stats['tcp']}",
        "",
    ]
    for index, (proxy, result) in enumerate(ranked, 1):
        ping = result.tcp_ms if result.tcp_ms is not None else "-"
        delay = result.rtt_ms if result.rtt_ms is not None else "-"
        lines.append(f"{index}. ping={ping}ms delay={delay}ms type={proxy.secret.kind}"
                     f" level={result.level} src={proxy.source}")
        lines.append(f"   {proxy_link(proxy)}")
    lines.append("")
    lines.append("نکته: برای استفاده، لینک هر خط را در تلگرام باز کنید یا فایل atpr را در تلگرام باز کنید.")
    with open(txt_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))

    # ------------------------------------------------ .json : machine readable
    json_path = os.path.join(cfg.out_dir, "last_run.json")
    payload = {
        "generated_at": now.isoformat(timespec="seconds"),
        "stats": stats,
        "proxies": [
            {
                "rank": index,
                "server": proxy.server,
                "port": proxy.port,
                "secret": proxy.secret.hex(),
                "kind": proxy.secret.kind,
                "source": proxy.source,
                "level": result.level,
                "ping_ms": result.tcp_ms,
                "delay_ms": result.rtt_ms,
                "link": proxy_link(proxy),
            }
            for index, (proxy, result) in enumerate(ranked, 1)
        ],
    }
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)

    return {"atpr": atpr_path, "txt": txt_path, "json": json_path}


def summary_text(cfg, ranked, stats) -> str:
    """Persian summary used by the Eitaa / e-mail notifications."""
    if not ranked:
        return ("گزارش پروکسی تلگرام: هیچ پروکسی سالمی پیدا نشد."
                f" (تست شده: {stats['tested']})")
    best = ranked[0][1]
    lines = [
        "20 پروکسی برتر MTProto تلگرام",
        f"تست شده: {stats['tested']} | تأیید با دیتاسنتر: {stats['dc']}"
        f" | FakeTLS: {stats['tls']} | فقط TCP: {stats['tcp']}",
        f"بهترین پروکسی: ping={best.tcp_ms}ms delay={best.rtt_ms}ms",
        "",
        "پنج مورد اول:",
    ]
    for index, (proxy, result) in enumerate(ranked[:5], 1):
        lines.append(f"{index}) ping={result.tcp_ms}ms delay={result.rtt_ms}ms"
                     f" -> {proxy.server}:{proxy.port}")
    lines.append("")
    lines.append("فایل کامل (atpr + لیست کامل) پیوست است / در ریپو نتایج/ موجود است.")
    lines.append(f"زمان: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    return "\n".join(lines)
