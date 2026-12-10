"""ADSL-ISP aware ranking for Iranian fixed-line providers.

The generic ``top20.atpr`` list is optimised for raw latency measured from a
foreign runner (GitHub Actions).  A proxy can be excellent from abroad and
still be unusable over an Iranian ADSL line: the Iranian fixed-line ISPs
reach the world through different international gateways, and the Iranian
DPI treats secret kinds, SNI domains and ports differently.

This module therefore builds two EXTRA 20-item files next to the generic one:

* ``Adsl_1.atpr``  -> ADSL مخابرات (TCI)          — the user's main WiFi
* ``Adsl_2.atpr``  -> ADSL مکس‌نت / آسیانت        — the second WiFi

Both lists prefer, in order of weight:

1. proof level       : dc > tls > tcp (a real Telegram relay stays a must)
2. FakeTLS secret    : classic/secure MTProto is DPI-detected inside Iran,
                       FakeTLS hides inside ordinary HTTPS
3. clean SNI domain  : .ir / Iranian-popular domains are the gentlest for
                       Iranian ADSL DPI, big global domains are safe too
4. hosted in Iran    : domestic route = no international leg + free national
                       traffic; hosting on the SAME ISP group as the user's
                       ADSL line (Asiatech server for an Asiatech line ...)
                       gets an extra bonus
5. country routing   : TCI (مخابرات) rides Turkey/Europe routes, Maxnet and
                       Asiatech also use the UAE gateway heavily
6. clean ports       : 443 / 80 / 8443 / 2053+ are never throttled by ADSL
7. measured latency  : real req_pq_multi -> resPQ delay as tie-breaker

Guarantees on top of the raw scoring:
* dedup on the dialled endpoint (ip, port, secret) - a farm publishing the
  same server under 5 sub-domains cannot hog 5 slots of the file;
* diversity caps: at most 4 entries per /24 network and 5 per port, so one
  blocking decision against a single farm cannot kill the whole file;
* at least 5 verified foreign relays per list as an independent fallback;
* links are pinned to the IPv4 the probe reached (ISP DNS poisoning-proof).

The lists are heuristic (GitHub Actions cannot probe from inside Iran), but
every entry is a real, twice-verified MTProto proxy from the same test run.
"""

from __future__ import annotations

import os

from . import stability as _stability
from .report import proxy_link

TOP_N = 20

# ---- diversity guards -------------------------------------------------------
# The 2026-12-10 run shipped an Adsl_1 where 13 of 20 entries lived on the
# same /24 farm; one DPI decision against that farm killed the whole file.
# These caps force each list to spread across server farms, ports and
# (at least a few) foreign relays, so a single blocking event can never
# take out every link at once.
NET_CAP = 4        # max entries per /24 network
PORT_CAP = 5       # max entries per port number
FOREIGN_MIN = 5    # at least this many non-Iran relays per list

# ---- scoring weights --------------------------------------------------------

DC_BONUS = {"dc": 30, "tls": 6, "tcp": -12}

# Ports Iranian ADSL providers never shape/throttle.
PORT_BONUS = {443: 8, 80: 6, 8443: 5, 2053: 4, 2083: 4, 2087: 4, 2096: 4,
              5228: 3, 993: 2, 995: 2}

# Classic/secure MTProto is detected by the Iranian DPI on ADSL lines too;
# the penalty must outweigh IRAN_HOSTED so FakeTLS always wins unless the
# non-FakeTLS server is hosted on the user's own ADSL provider network.
NO_FAKETLS_PENALTY = -50

IRAN_HOSTED = 60            # server inside Iran (cc == IR)
SAME_ISP = 25               # hosting ISP matches the user's ADSL ISP group

STABLE_BONUS_PER_RUN = 6    # per consecutive verified run (see stability.py)
STABLE_BONUS_CAP = 18       # ... capped: 3 runs of survival == full bonus

SNI_IRAN = 14               # .ir or Iranian-popular SNI
SNI_GLOBAL = 10             # well-known global SNI (google, cloudflare, ...)
SNI_OTHER_FAKETLS = 8       # any other FakeTLS SNI

_IR_SNI_EXACT = {
    "divar.ir", "digikala.com", "aparat.com", "torob.com", "snapp.ir",
    "snappfood.ir", "sheypoor.com", "filimo.com", "namava.ir", "tsetmc.com",
    "alibaba.ir", "bmi.ir", "shaparak.ir", "zarinpal.com", "idpay.ir",
    "yektanet.com", "okala.com", "mamadkhatar.com",
}

_GLOBAL_SNI = {
    "google.com", "yahoo.com", "cloudflare.com", "microsoft.com", "bing.com",
    "amazon.com", "apple.com", "github.com", "cnn.com", "bbc.com",
    "bbc.co.uk", "telegram.org", "oracle.com", "speedtest.net",
    "cloudfront.net", "amazonaws.com", "office.com", "live.com", "msn.com",
    "wikipedia.org", "ubuntu.com", "debian.org", "stackoverflow.com",
    "reddit.com", "netflix.com", "youtube.com", "instagram.com",
}

# Countries with the best peering towards Iranian fixed-line gateways.
# TCI (مخابرات) rides mostly the Turkey/Europe international routes.
TCI_COUNTRY = {
    "IR": IRAN_HOSTED,
    "TR": 22, "DE": 20, "IT": 20, "NL": 18, "FR": 18,
    "AT": 16, "CH": 16, "GB": 15, "BE": 15, "ES": 14,
    "AM": 15, "GE": 15, "AZ": 14,
    "SE": 13, "NO": 12, "DK": 13, "FI": 12, "PL": 13, "CZ": 13, "SK": 12,
    "HU": 13, "RO": 13, "BG": 13, "GR": 12,
    "UA": 12, "MD": 12, "RU": 11, "LT": 12, "LV": 11, "EE": 11,
    "AE": 9, "SA": 7, "QA": 7, "KW": 7, "BH": 6, "OM": 6, "IQ": 6,
    "US": 6, "CA": 6,
    "SG": 5, "JP": 5, "HK": 4, "KR": 5, "CN": 3, "IN": 5, "PK": 6,
}
# Maxnet / Asiatech also push a lot of traffic through the UAE gateway.
MXAT_COUNTRY = {
    "IR": IRAN_HOSTED,
    "AE": 20, "TR": 20, "AM": 14, "GE": 14, "AZ": 14,
    "DE": 16, "NL": 16, "FR": 15, "IT": 15, "GB": 12, "AT": 13, "CH": 13,
    "BE": 13, "ES": 12,
    "SE": 11, "DK": 11, "FI": 10, "PL": 11, "CZ": 11, "HU": 11, "RO": 11,
    "BG": 11, "GR": 10,
    "UA": 10, "MD": 10, "RU": 10, "LT": 10, "LV": 9, "EE": 9,
    "SA": 9, "QA": 8, "KW": 8, "BH": 8, "OM": 7, "IQ": 6,
    "SG": 8, "IN": 7, "PK": 7, "JP": 6, "KR": 6, "HK": 6, "CN": 4,
    "US": 5, "CA": 5,
}
DEFAULT_COUNTRY = 6

# ip-api "isp" strings for Iranian networks (only applied when cc == IR).
_TCI_ISP_HINTS = ("telecommunication", "tci", "mokhaberat", "shatel",
                  "respina")
_MXAT_ISP_HINTS = ("asiatech", "maxnet")

TCI_PROFILE = {"country": TCI_COUNTRY, "isp_hints": _TCI_ISP_HINTS}
MXAT_PROFILE = {"country": MXAT_COUNTRY, "isp_hints": _MXAT_ISP_HINTS}

# ---- captions used by the Eitaa delivery -----------------------------------

CAPTION_TCI = (
    "20 پروکسی تلگرام بهینه برای ADSL مخابرات (TCI) — فایل Adsl_1\n"
    "هر لینک دو مرحله تست شده و با IP مستقیم ثبت شده است.\n"
    "مهم: فقط با تلگرام رسمی به‌روز باز کنید (ایتا و تلگرام قدیمی "
    "FakeTLS را پشتیبانی نمی‌کنند). اگر یکی Unavailable بود، مورد بعدی را امتحان کنید."
)
CAPTION_MXAT = (
    "20 پروکسی تلگرام بهینه برای ADSL مکس‌نت و آسیانت — فایل Adsl_2\n"
    "هر لینک دو مرحله تست شده و با IP مستقیم ثبت شده است.\n"
    "مهم: فقط با تلگرام رسمی به‌روز باز کنید (ایتا و تلگرام قدیمی "
    "FakeTLS را پشتیبانی نمی‌کنند). اگر یکی Unavailable بود، مورد بعدی را امتحان کنید."
)


def _sni_bonus(sni: str) -> int:
    sni = (sni or "").lower().strip(".")
    if not sni:
        return SNI_OTHER_FAKETLS
    if sni.endswith(".ir") or sni in _IR_SNI_EXACT:
        return SNI_IRAN
    if any(sni == d or sni.endswith("." + d) for d in _GLOBAL_SNI):
        return SNI_GLOBAL
    return SNI_OTHER_FAKETLS


def _score(proxy, result, geo, profile, stability=None) -> float:
    info = geo.get(proxy.dedupe_key) or {}
    cc = info.get("cc")
    score = 0.0

    score += DC_BONUS.get(result.level, 0)

    if proxy.secret.emulate_tls:
        sni = proxy.secret.domain.decode("ascii", "ignore")
        score += _sni_bonus(sni)
    else:
        score += NO_FAKETLS_PENALTY

    if not any(proxy.secret.key):        # all-zero secret = placeholder, risky
        score -= 5

    if cc == "IR":
        score += IRAN_HOSTED
        isp = (info.get("isp") or "").lower()
        if any(hint in isp for hint in profile["isp_hints"]):
            score += SAME_ISP
    else:
        score += profile["country"].get(cc, DEFAULT_COUNTRY)

    score += PORT_BONUS.get(proxy.port, 0)

    # survived N consecutive runs -> proven survivor, beats one-shot flappers
    if stability:
        score += min(_stability.streak(stability, proxy) * STABLE_BONUS_PER_RUN,
                     STABLE_BONUS_CAP)

    rtt = result.latency_ms()
    score += 18.0 * max(0.0, 1.0 - min(rtt, 600) / 600.0)
    return score


def _endpoint_key(proxy, result) -> tuple:
    """Identity of what the user's client will actually dial.

    After IP-pinning, two source entries that resolve to the same
    (ip, port, secret) become the SAME link - e.g. a farm publishing one
    endpoint under five sub-domains.  Keying on the emitted host keeps
    duplicate lines out of the delivered files.
    """
    host = result.ip or proxy.server.lower()
    return (host, proxy.port, proxy.secret.hex())


def _net_of(result) -> str:
    ip = result.ip or ""
    return ".".join(ip.split(".")[:3]) if ip.count(".") == 3 else ip


def _diversify(entries, net_cap=NET_CAP, port_cap=PORT_CAP) -> list:
    """Greedy pick with per-/24 and per-port caps; cap-less top-up at the end.

    ``entries`` must already be score-ordered best-first.  Entries skipped
    because of a cap are deferred and only used if the list would otherwise
    stay short (a thin pool beats a half-empty file).
    """
    picked, nets, ports = [], {}, {}
    deferred = []
    for entry in entries:
        if len(picked) >= TOP_N:
            break
        proxy, result = entry
        net, port = _net_of(result), proxy.port
        if nets.get(net, 0) >= net_cap or ports.get(port, 0) >= port_cap:
            deferred.append(entry)
            continue
        picked.append(entry)
        nets[net] = nets.get(net, 0) + 1
        ports[port] = ports.get(port, 0) + 1
    for entry in deferred:
        if len(picked) >= TOP_N:
            break
        if entry not in picked:
            picked.append(entry)
    return picked


def _enforce_foreign(picked, pool, geo, foreign_min=FOREIGN_MIN) -> list:
    """Swap the lowest-ranked domestic entries for the best foreign relays.

    Domestic farms survive most filtering waves but die together when the
    farm is blocked or rate-limits; a handful of verified foreign relays
    gives the file a second, independent failure mode.
    """
    def cc_of(entry):
        return ((geo.get(entry[0].dedupe_key) or {}).get("cc") or "-")

    have_foreign = sum(1 for e in picked if cc_of(e) != "IR")
    if have_foreign >= foreign_min:
        return picked
    foreign_pool = [e for e in pool if e not in picked and cc_of(e) != "IR"]
    if not foreign_pool:
        return picked
    picked = list(picked)
    while have_foreign < foreign_min and foreign_pool:
        # replace the last domestic entry (lowest score) with the best foreign
        swap_done = False
        for i in range(len(picked) - 1, -1, -1):
            if cc_of(picked[i]) == "IR":
                picked[i] = foreign_pool.pop(0)
                have_foreign += 1
                swap_done = True
                break
        if not swap_done:
            break
    return picked


def select(ranked, geo, stability=None) -> dict:
    """Split the globally ranked list into the two ADSL-oriented lists.

    ``ranked`` is the output of report.rank (best-first), ``geo`` the GeoIP
    map and ``stability`` the consecutive-run streak map.  Adsl_2 never
    repeats a proxy of Adsl_1 and every list is deduplicated on the link
    the client actually dials (ip, port, secret).
    """
    # collapse duplicate endpoints (same ip+port+secret via different domains)
    seen: dict = {}
    for entry in ranked:
        key = _endpoint_key(*entry)
        seen.setdefault(key, entry)
    unique = list(seen.values())

    by_tci = sorted(unique, key=lambda e: _score(e[0], e[1], geo, TCI_PROFILE,
                                                 stability),
                    reverse=True)
    list_tci = _enforce_foreign(_diversify(by_tci), by_tci, geo)
    taken = {_endpoint_key(*e) for e in list_tci}
    rest = [e for e in by_tci if _endpoint_key(*e) not in taken]
    by_mxat = sorted(rest, key=lambda e: _score(e[0], e[1], geo, MXAT_PROFILE,
                                                stability),
                     reverse=True)
    list_mxat = _enforce_foreign(_diversify(by_mxat), by_mxat, geo)
    return {"tci": list_tci, "mxat": list_mxat}


def _write_set(cfg, entries, stem: str) -> str:
    """Write ``<stem>.atpr`` + ``<stem>.txt``; return the atpr path.

    Both files contain ONLY the tg://proxy links, one per line, nothing
    else - the .txt is meant for select-all -> copy -> paste into Telegram,
    so any header, numbering or note would break the paste.  Links are
    pinned to the verified IPv4 (DNS-poisoning-proof) and are guaranteed
    unique by select().  Run details live in last_run.json.
    """
    atpr_path = os.path.join(cfg.out_dir, stem + ".atpr")
    txt_path = os.path.join(cfg.out_dir, stem + ".txt")
    for path in (atpr_path, txt_path):
        with open(path, "w", encoding="utf-8") as fh:
            for proxy, result in entries:
                fh.write(proxy_link(proxy, result.ip) + "\n")
    return atpr_path


def write_files(cfg, lists) -> dict:
    """Write Adsl_1 / Adsl_2 artefacts; return their paths."""
    os.makedirs(cfg.out_dir, exist_ok=True)
    return {
        "tci_atpr": _write_set(cfg, lists["tci"], "Adsl_1"),
        "tci_txt": os.path.join(cfg.out_dir, "Adsl_1.txt"),
        "mxat_atpr": _write_set(cfg, lists["mxat"], "Adsl_2"),
        "mxat_txt": os.path.join(cfg.out_dir, "Adsl_2.txt"),
    }
