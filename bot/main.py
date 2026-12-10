"""Entry point: collect -> probe -> collapse -> rank -> re-verify -> notify.

Designed for GitHub Actions (cron every 6 hours) but also runnable locally:
    python3 -m bot.main

Quality gates before anything reaches the user:
1. every proxy must pass a full MTProto relay handshake (req_pq_multi ->
   resPQ nonce echo, "dc" proof level);
2. duplicate endpoints (same ip+port+secret published under several
   sub-domains) are collapsed so no server hogs several slots;
3. the finalists are probed a SECOND time right before the files are
   written - flappers and rate-limited servers are dropped at the cost of
   a few extra seconds, not at the cost of an "Unavailable" for the user;
4. proxies that survive several consecutive runs outrank one-shot hits
   (stability streaks, see bot/stability.py).
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import time

from . import adsl
from . import stability
from .config import Config
from .geoip import enrich
from .notify import deliver
from .probe import probe_all
from .report import rank, summary_text, write_reports
from .sources import collect_proxies

# Finalists re-probed just before writing (covers top50 + 2x Adsl_20 + refill).
REVERIFY_POOL = 120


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


def _collapse_endpoints(pairs) -> list:
    """Merge entries whose emitted link would be identical.

    Iranian farms publish one endpoint under 3-5 sub-domains (all resolving
    to the same IP with the same secret).  Without collapsing, top20 would
    spend several slots - or show literal duplicate lines - on the same
    server.  The fastest-probed representative of each endpoint wins.
    """
    best: dict = {}
    for proxy, result in pairs:
        host = result.ip or proxy.server.lower()
        key = (host, proxy.port, proxy.secret.hex())
        current = best.get(key)
        if current is None or result.latency_ms() < current[1].latency_ms():
            best[key] = (proxy, result)
    collapsed = list(best.values())
    if len(collapsed) != len(pairs):
        print(f"[main] collapsed {len(pairs)} -> {len(collapsed)} unique endpoints")
    return collapsed


def main(argv=None) -> int:
    args = parse_args(argv)
    cfg = Config()
    if args.limit is not None:
        cfg.max_candidates = args.limit
    if args.out_dir is not None:
        cfg.out_dir = args.out_dir
    if args.timeout is not None:
        cfg.deadline_seconds = args.timeout

    # streaks from previous runs (results/state.json, committed by Actions)
    stability_map = stability.load(cfg)
    if stability_map:
        veterans = sum(1 for v in stability_map.values()
                       if int(v.get("streak") or 0) > 0)
        print(f"[stability] {veterans} proxies with a surviving streak")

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
    pairs = _collapse_endpoints([(t["proxy"], r) for t, r in pairs_raw])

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

    ranked = rank(pairs, geo, stability_map)

    # ---- second verification pass: deliver only what verified twice ---------
    shortlist = ranked[:REVERIFY_POOL]
    short_keys = {stability.endpoint_key(p) for p, _ in shortlist}
    if shortlist:
        re_deadline = time.monotonic() + max(60.0, cfg.deadline_seconds / 4.0)
        re_targets = [t for t in targets
                      if stability.endpoint_key(t["proxy"]) in short_keys]
        print(f"[main] second verification pass over {len(re_targets)} "
              "finalists ...")
        re_pairs = asyncio.run(probe_all(
            re_targets, concurrency=min(cfg.concurrency, 60),
            timeout=cfg.probe_timeout, deadline=re_deadline, dc_id=cfg.dc_id))
        final_dc = {stability.endpoint_key(t["proxy"])
                    for t, r in re_pairs if r.level == "dc"}
        verified_keys = ({stability.endpoint_key(p)
                          for p, r in pairs if r.level == "dc"}
                         - short_keys) | final_dc
        before = len(ranked)
        ranked = [e for e in ranked
                  if stability.endpoint_key(e[0]) in verified_keys]
        print(f"[main] second pass: {len(final_dc)}/{len(re_targets)} finalists "
              f"re-verified; dropped {before - len(ranked)} flappers")
    else:
        verified_keys = {stability.endpoint_key(p)
                         for p, r in pairs if r.level == "dc"}
    stats["reverified"] = len(ranked)

    # fold this run into the streak map (re-verified survivors keep streaking)
    stability_map = stability.update(cfg, pairs, verified_keys)

    # ---- two extra 20-item lists tuned for Iranian ADSL ISPs ----------------
    #   Adsl_1.atpr -> مخابرات (TCI)     Adsl_2.atpr -> مکس‌نت / آسیانت
    adsl_lists = None
    adsl_paths = {}
    try:
        adsl_lists = adsl.select(ranked, geo, stability_map)
        stats["adsl_tci"] = len(adsl_lists["tci"])
        stats["adsl_mxat"] = len(adsl_lists["mxat"])
        adsl_paths = adsl.write_files(cfg, adsl_lists)
    except Exception as exc:
        print(f"[adsl] selection failed, continuing without Adsl files: {exc}")

    paths = write_reports(cfg, ranked, stats, geo, adsl_lists=adsl_lists)
    paths.update(adsl_paths)
    stats["duration_s"] = round(time.monotonic() - started, 1)

    print("[main] ---- summary ----")
    print(f"[main] tested={stats['tested']} dc={stats['dc']} tls={stats['tls']} "
          f"tcp={stats['tcp']} failed={stats['failed']} "
          f"reverified={stats['reverified']} "
          f"adsl_tci={stats.get('adsl_tci', 0)} adsl_mxat={stats.get('adsl_mxat', 0)} "
          f"duration={stats['duration_s']}s")
    for index, (proxy, result) in enumerate(ranked[:10], 1):
        print(f"[main] #{index:2d} ping={result.tcp_ms}ms delay={result.rtt_ms}ms "
              f"level={result.level} {result.ip or proxy.server}:{proxy.port}")

    text = summary_text(cfg, ranked, stats, geo)
    if args.skip_notify:
        print("[notify] skipped (--skip-notify)")
    else:
        eitaa_files = [(paths["atpr"], text)]
        if adsl_paths.get("tci_atpr"):
            eitaa_files.append((adsl_paths["tci_atpr"], adsl.CAPTION_TCI))
        if adsl_paths.get("mxat_atpr"):
            eitaa_files.append((adsl_paths["mxat_atpr"], adsl.CAPTION_MXAT))
        attachments = [paths["atpr"], paths["txt"], paths["backup"]]
        attachments += [adsl_paths[k] for k in ("tci_atpr", "tci_txt",
                                                "mxat_atpr", "mxat_txt")
                        if adsl_paths.get(k)]
        deliver(cfg, text, attachments, eitaa_files=eitaa_files)
    print("[main] done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
