"""Entry point: collect -> probe -> rank -> write reports -> notify.

Designed for GitHub Actions (cron every 6 hours) but also runnable locally:
    python3 -m bot.main
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time

from .config import Config
from .geoip import enrich
from .notify import deliver
from .probe import probe_all
from .report import rank, summary_text, write_reports
from .sources import collect_proxies


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="MTProto proxy finder bot")
    parser.add_argument("--limit", type=int, default=None,
                        help="override MAX_CANDIDATES (handy for local tests)")
    parser.add_argument("--out-dir", type=str, default=None,
                        help="override output directory")
    parser.add_argument("--timeout", type=int, default=None,
                        help="override total deadline in seconds")
    parser.add_argument("--skip-notify", action="store_true",
                        help="do not send to Eitaa / e-mail")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    cfg = Config()
    if args.limit is not None:
        cfg.max_candidates = args.limit
    if args.out_dir is not None:
        cfg.out_dir = args.out_dir
    if args.timeout is not None:
        cfg.deadline_seconds = args.timeout

    started = time.monotonic()
    print("[main] collecting MTProto proxy candidates ...")
    candidates = collect_proxies(cfg)
    if not candidates:
        print("[main] ERROR: no proxies collected from any source")
        return 1

    targets = [{
        "host": p.server,
        "port": p.port,
        "key16": p.secret.key,
        "padded": p.secret.padded,
        "emulate_tls": p.secret.emulate_tls,
        "domain": p.secret.domain,
        "proxy": p,
    } for p in candidates]

    deadline = started + cfg.deadline_seconds
    print(f"[main] probing {len(targets)} proxies "
          f"(concurrency={cfg.concurrency}, timeout={cfg.probe_timeout}s, "
          f"deadline={cfg.deadline_seconds}s) ...")
    pairs_raw = asyncio.run(probe_all(
        targets, concurrency=cfg.concurrency, timeout=cfg.probe_timeout,
        deadline=deadline, dc_id=cfg.dc_id))
    pairs = [(t["proxy"], r) for t, r in pairs_raw]

    stats = {"collected": len(candidates), "tested": len(pairs),
             "dc": 0, "tls": 0, "tcp": 0, "failed": 0}
    for _, result in pairs:
        if result.level == "dc":
            stats["dc"] += 1
        elif result.level == "tls":
            stats["tls"] += 1
        elif result.level == "tcp":
            stats["tcp"] += 1
        else:
            stats["failed"] += 1
    stats["faketls"] = sum(1 for p, r in pairs
                           if r.level in ("dc", "tls") and p.secret.emulate_tls)

    # ---- GeoIP enrichment: tag proxies hosted in Iran -----------------------
    try:
        geo = enrich(pairs)
    except Exception as exc:
        print(f"[geo] enrichment failed, continuing without it: {exc}")
        geo = {}
    stats["iran"] = sum(1 for v in geo.values() if v.get("cc") == "IR")

    ranked = rank(pairs, geo)
    paths = write_reports(cfg, ranked, stats, geo)
    stats["duration_s"] = round(time.monotonic() - started, 1)

    print("[main] ---- summary ----")
    print(f"[main] tested={stats['tested']} dc={stats['dc']} tls={stats['tls']} "
          f"tcp={stats['tcp']} failed={stats['failed']} "
          f"duration={stats['duration_s']}s")
    for index, (proxy, result) in enumerate(ranked[:10], 1):
        print(f"[main] #{index:2d} ping={result.tcp_ms}ms delay={result.rtt_ms}ms "
              f"level={result.level} {proxy.server}:{proxy.port}")

    text = summary_text(cfg, ranked, stats, geo)
    if args.skip_notify:
        print("[notify] skipped (--skip-notify)")
    else:
        deliver(cfg, text, [paths["atpr"], paths["txt"], paths["backup"]])
    print("[main] done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
