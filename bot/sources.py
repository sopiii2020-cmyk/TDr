"""Collect MTProto proxies from public sources spread across GitHub and the web.

Every source is optional and fault tolerant: a failing source is skipped with a
warning and never aborts the run. Collected proxies are validated (secret shape
per TDLib rules) and de-duplicated on (host, port, canonical secret).
"""

from __future__ import annotations

import json
import os
import random
import re
import struct
from dataclasses import dataclass

import requests

from .secret import Secret, SecretError

USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
HTTP_TIMEOUT = 25

_LINK_RE = re.compile(
    r"(?:tg://proxy|https?://t\.me/proxy)\?server=([^&\s\"'<>]+)"
    r"&port=(\d+)&secret=([0-9a-zA-Z\-_=%]+)")
# host:port@secret / host:port:secret lines
_LINE_RE = re.compile(
    r"^([A-Za-z0-9_.\-]+):(\d{2,5})[@:]([0-9a-fA-F]{32,400})$")
_CODE_RE = re.compile(r"tg://proxy\?server=([^&\"'\\\s<>]+)&port=(\d+)&secret=([0-9a-zA-Z\-_=%]+)")


@dataclass(frozen=True)
class Proxy:
    server: str
    port: int
    secret: Secret
    source: str

    @property
    def link(self) -> str:
        return f"tg://proxy?server={self.server}&port={self.port}&secret={self.secret.hex()}"

    @property
    def dedupe_key(self) -> tuple:
        return (self.server.lower(), self.port, self.secret.hex())


def _get(url: str, **kwargs) -> requests.Response:
    headers = {"User-Agent": USER_AGENT, **kwargs.pop("headers", {})}
    return requests.get(url, headers=headers, timeout=HTTP_TIMEOUT, **kwargs)


def _proxies_from_links(text: str, source: str) -> list:
    found = []
    for server, port, secret in _LINK_RE.findall(text):
        try:
            found.append(Proxy(server.strip("[]"), int(port), Secret.from_link(secret), source))
        except (SecretError, ValueError):
            continue
    return found


def _proxies_from_lines(text: str, source: str) -> list:
    found = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = _LINE_RE.match(line)
        if not match:
            continue
        host, port, secret_hex = match.groups()
        try:
            found.append(Proxy(host, int(port), Secret.from_link(secret_hex), source))
        except (SecretError, ValueError):
            continue
    return found


def _proxies_from_json(items, source: str) -> list:
    found = []
    for item in items:
        try:
            host = str(item.get("host") or item.get("server") or item.get("ip")).strip()
            port = int(item.get("port"))
            secret = str(item.get("secret"))
            found.append(Proxy(host, port, Secret.from_link(secret), source))
        except (SecretError, ValueError, AttributeError, TypeError):
            continue
    return found


# --------------------------------------------------------------------------- sources
def source_mtpro_xyz(cfg=None):
    """mtpro.xyz public JSON API (behind Cloudflare; may fail from datacenter IPs)."""
    try:
        data = _get("https://mtpro.xyz/api/?type=mtproto").json()
        return _proxies_from_json(data if isinstance(data, list) else [], "mtpro.xyz")
    except Exception as exc:
        print(f"[source] mtpro.xyz failed: {exc}")
        return []


def source_solispirit(cfg=None):
    """SoliSpirit/mtproto all_proxies.txt (t.me/proxy links)."""
    try:
        text = _get("https://raw.githubusercontent.com/SoliSpirit/mtproto/master/"
                    "all_proxies.txt").text
        return (_proxies_from_links(text, "solispirit")
                or _proxies_from_lines(text, "solispirit"))
    except Exception as exc:
        print(f"[source] solispirit failed: {exc}")
        return []


def source_grim1313(cfg=None):
    """Grim1313/mtproto-for-telegram all_proxies.txt (t.me/proxy links)."""
    try:
        text = _get("https://raw.githubusercontent.com/Grim1313/mtproto-for-telegram/"
                    "master/all_proxies.txt").text
        return (_proxies_from_links(text, "grim1313")
                or _proxies_from_lines(text, "grim1313"))
    except Exception as exc:
        print(f"[source] grim1313 failed: {exc}")
        return []


def source_radikal(cfg):
    """0xRadikal/Free-Telegram-Proxy - lists verified by a real DC relay every
    15 minutes (tg:// links)."""
    base = ("https://raw.githubusercontent.com/0xRadikal/Free-Telegram-Proxy/"
            "HEAD/")
    files = ["top100.txt", "verified/tg.txt", "fast/tg.txt", "resilient/tg.txt"]
    found = []
    for name in files:
        try:
            text = _get(base + name).text
            found.extend(_proxies_from_links(text, f"radikal:{name.split('/')[0]}"))
        except Exception as exc:
            print(f"[source] radikal {name} failed: {exc}")
    return found


def source_github_code_search(cfg):
    """Search GitHub code for tg://proxy links (needs a token in Actions)."""
    token = cfg.github_token
    if not token:
        print("[source] github code search skipped (no token)")
        return []
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.text-match+json",
    }
    found = []
    for query in ('"tg://proxy?server=" in:file', '"t.me/proxy?server=" in:file'):
        for page in (1, 2, 3):
            url = ("https://api.github.com/search/code?q=" +
                   requests.utils.quote(query) + f"&per_page=100&page={page}")
            try:
                resp = _get(url, headers=headers)
                if resp.status_code != 200:
                    print(f"[source] code search {resp.status_code} for page {page}")
                    break
                for item in resp.json().get("items", []):
                    for match in item.get("text_matches", []):
                        fragment = match.get("fragment", "")
                        for server, port, secret in _CODE_RE.findall(fragment):
                            try:
                                found.append(Proxy(server, int(port),
                                                   Secret.from_link(secret),
                                                   "github-code"))
                            except (SecretError, ValueError):
                                continue
            except Exception as exc:
                print(f"[source] code search failed: {exc}")
                break
    return found


def source_tme_channels(cfg):
    """Scrape public t.me/s/<channel> preview pages for proxy links."""
    channels = [c.strip() for c in cfg.tme_channels if c.strip()]
    found = []
    for channel in channels:
        try:
            text = _get(f"https://t.me/s/{channel}").text
            found.extend(_proxies_from_links(text, f"tme:{channel}"))
        except Exception as exc:
            print(f"[source] t.me/{channel} failed: {exc}")
    return found


SOURCES = (
    source_mtpro_xyz,
    source_radikal,
    source_solispirit,
    source_grim1313,
    source_github_code_search,
    source_tme_channels,
)


def collect_proxies(cfg) -> list:
    """Run all sources, validate and de-duplicate the result."""
    all_proxies = []
    for source in SOURCES:
        try:
            items = source(cfg)
        except Exception as exc:  # extra safety net
            print(f"[source] {source.__name__} crashed: {exc}")
            items = []
        print(f"[source] {source.__name__}: {len(items)} proxies")
        all_proxies.extend(items)

    unique, seen = [], set()
    for proxy in all_proxies:
        if proxy.dedupe_key in seen:
            continue
        seen.add(proxy.dedupe_key)
        unique.append(proxy)

    # Pre-verified sources first, then shuffle the long tail so the candidate
    # cap does not systematically drop one particular list.
    pre_verified = [p for p in unique if p.source.startswith(("radikal", "tme"))]
    others = [p for p in unique if not p.source.startswith(("radikal", "tme"))]
    random.shuffle(others)
    ordered = pre_verified + others

    cap = cfg.max_candidates
    if len(ordered) > cap:
        print(f"[collect] capped {len(ordered)} candidates -> {cap}")
        ordered = ordered[:cap]
    print(f"[collect] {len(unique)} unique proxies collected, "
          f"{len(ordered)} will be tested")
    return ordered
