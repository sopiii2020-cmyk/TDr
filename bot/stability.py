"""Consecutive-run stability tracking (anti-flapper, anti-rotation).

Iranian proxy farms rotate or throttle their secrets all the time: a proxy
that answered a real Telegram relay handshake today can be dead two hours
later, while the same farm publishes the endpoint under five different
sub-domains.  The user only sees the result: an "Unavailable" proxy.

This module remembers, per endpoint, how many consecutive runs ended with a
verified ``req_pq_multi`` -> ``resPQ`` relay ("streak").  In the ranking a
proxy that survived the last N runs beats a same-class proxy that only just
appeared, so the delivered files are dominated by servers that stay alive
between runs instead of one-shot flappers.

The map is persisted in ``results/state.json`` (key ``"stability"``) — the
same file ``notify.py`` uses for the Eitaa chat id — and the workflow
commits it after every run, so streaks survive across scheduled runs.
"""

from __future__ import annotations

import json
import os
import time

KEY = "stability"
MAX_ENTRIES = 4000  # keep state.json small; plenty of head-room


def _path(cfg) -> str:
    return os.path.join(cfg.out_dir, "state.json")


def endpoint_key(proxy) -> str:
    """JSON-safe string key for a proxy (dedupe_key is a tuple)."""
    server, port, secret = proxy.dedupe_key
    return f"{server}|{port}|{secret}"


def load(cfg) -> dict:
    """Return the persisted {endpoint_key: {"streak": n, ...}} map."""
    try:
        with open(_path(cfg), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        stored = data.get(KEY) if isinstance(data, dict) else None
        return dict(stored) if isinstance(stored, dict) else {}
    except Exception:
        return {}


def save(cfg, stability: dict) -> None:
    """Read-modify-write state.json so other keys (eitaa_chat_id) survive."""
    try:
        try:
            with open(_path(cfg), "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        data[KEY] = stability
        data["updated_at"] = time.strftime("%Y-%m-%d %H:%M:%S UTC",
                                           time.gmtime())
        os.makedirs(os.path.dirname(_path(cfg)) or ".", exist_ok=True)
        with open(_path(cfg), "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
    except Exception as exc:
        print(f"[stability] save failed: {exc}")


def streak(stability: dict, proxy) -> int:
    """Consecutive successful runs for this proxy (0 when unknown)."""
    entry = stability.get(endpoint_key(proxy))
    if not isinstance(entry, dict):
        return 0
    try:
        return int(entry.get("streak") or 0)
    except (TypeError, ValueError):
        return 0


def update(cfg, pairs, verified_keys) -> dict:
    """Fold this run's outcome into the persisted map and return it.

    ``pairs``            : [(proxy, ProbeResult)] from the main probing pass
    ``verified_keys``    : set of endpoint keys considered *delivered* (main
                           pass AND second verification both said dc).  A
                           main-pass dc hit outside this set counts as a miss
                           - the proxy flapped between our two probes.
    """
    now = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    current = load(cfg)
    touched = set()
    for proxy, result in pairs:
        key = endpoint_key(proxy)
        touched.add(key)
        entry = current.get(key) if isinstance(current.get(key), dict) else {}
        ok = (result.level == "dc"
              and (key in verified_keys or not verified_keys))
        hits = int(entry.get("hits") or 0)
        misses = int(entry.get("misses") or 0)
        if ok:
            hits += 1
        else:
            misses += 1
        current[key] = {
            "streak": (int(entry.get("streak") or 0) + 1) if ok else 0,
            "hits": hits,
            "misses": misses,
            "level": result.level,
            "last": now,
        }

    # Prune: keep everything probed this run plus recent streaking survivors.
    # Entries whose endpoint stopped being probed (e.g. a domain variant that
    # was collapsed into another) expire after a week without runs.
    def _recent(entry) -> bool:
        last = entry.get("last") if isinstance(entry, dict) else None
        if not last:
            return False
        try:
            then = time.mktime(time.strptime(last, "%Y-%m-%d %H:%M:%S UTC"))
            return (time.time() - then) < 7 * 24 * 3600
        except ValueError:
            return True  # unparseable: keep, never punish silently

    pruned = {k: v for k, v in current.items()
              if k in touched or (_recent(v)
                                  and isinstance(v, dict)
                                  and int(v.get("streak") or 0) > 0)}
    if len(pruned) > MAX_ENTRIES:
        ordered = sorted(pruned.items(),
                         key=lambda kv: int(kv[1].get("streak") or 0),
                         reverse=True)
        pruned = dict(ordered[:MAX_ENTRIES])
    save(cfg, pruned)
    return pruned
