"""GeoIP enrichment - find proxies actually hosted in Iran.

Why it matters: proxies on Iranian IPs are reachable from Iranian ISPs
(Rightel / Irancell / MCI / TIC ADSL) even when international links are
throttled or shut down, and traffic to them is free domestic traffic.
The ranking in report.py puts Iranian-hosted proxies first inside their
proof class.

Data source: the free ip-api.com batch endpoint (no key, up to 100 IPs per
request, ~15 requests/minute). Everything is fault tolerant: on any failure
an empty/partial map is returned and ranking simply skips the Iran bonus.
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor

import requests

BATCH_URL = "http://ip-api.com/batch?fields=status,countryCode,isp,org,query"
BATCH_SIZE = 100
BATCH_PAUSE = 4.0
POOL_CAP = 990          # stay well inside the free-tier rate limit
_LEVEL = {"dc": 0, "tls": 1, "tcp": 2, "none": 9}


def _resolve(host: str):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def enrich(pairs) -> dict:
    """Return ``{proxy.dedupe_key: {"cc": ..., "isp": ..., "org": ...}}``.

    ``pairs`` is the list of (proxy, ProbeResult) tuples from probe_all.
    ``org`` lets the ADSL scorer detect Cloudflare-fronted relays, which the
    2026-12-10 field test showed failing on the user's real Iranian line.
    """
    geo: dict = {}
    survivors = [(p, r) for p, r in pairs if r.level in ("dc", "tls")]
    if not survivors:
        return geo

    # Only the best part of the list needs geo data for the final ranking.
    best = sorted(survivors,
                  key=lambda e: (_LEVEL.get(e[1].level, 9),
                                 e[1].latency_ms()))[:POOL_CAP]

    hosts: dict = {}
    for proxy, _ in best:
        if proxy.server.lower().endswith(".ir"):
            geo[proxy.dedupe_key] = {"cc": "IR", "isp": ".ir domain"}
        else:
            hosts[proxy.dedupe_key] = proxy.server

    # ---- resolve hostnames to IPs (concurrently, never abort the run) ------
    ips: dict = {}
    if hosts:
        with ThreadPoolExecutor(max_workers=64) as pool:
            futures = {key: pool.submit(_resolve, host)
                       for key, host in hosts.items()}
            for key, fut in futures.items():
                try:
                    ip = fut.result(timeout=25)
                except Exception:
                    ip = None
                if ip:
                    ips[key] = ip
    print(f"[geo] resolved {len(ips)} of {len(hosts)} hosts to IPs")

    # ---- batch lookup on unique IPs ----------------------------------------
    unique_ips = sorted(set(ips.values()))
    for start in range(0, len(unique_ips), BATCH_SIZE):
        chunk = unique_ips[start:start + BATCH_SIZE]
        try:
            resp = requests.post(BATCH_URL, json=chunk, timeout=30)
            rows = resp.json() if resp.ok else []
        except Exception as exc:
            print(f"[geo] ip-api batch failed: {exc}")
            rows = []
        by_ip = {}
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("query"):
                by_ip[row["query"]] = row
        for key, ip in ips.items():
            if ip in by_ip:
                row = by_ip[ip]
                geo[key] = {"cc": row.get("countryCode"),
                            "isp": (row.get("isp") or "")[:60],
                            "org": (row.get("org") or "")[:60]}
        if start + BATCH_SIZE < len(unique_ips):
            time.sleep(BATCH_PAUSE)

    iran = sum(1 for v in geo.values() if v.get("cc") == "IR")
    print(f"[geo] geo data for {len(geo)} proxies, IR-hosted: {iran}")
    return geo
