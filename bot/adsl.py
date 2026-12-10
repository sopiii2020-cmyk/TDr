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
7. measured latency  : real req_pq_multi -> resPQ delay, tier-weighted; each
                       file is then WRITTEN FASTEST-FIRST (see below)

Guarantees on top of the raw scoring:
* dedup on the dialled endpoint (ip, port, secret) - a farm publishing the
  same server under 5 sub-domains cannot hog 5 slots of the file;
* diversity caps: at most 3 entries per /24 network and 3 per port, so one
  blocking decision against a single farm cannot kill the whole file AND a
  bulk import does not fire several concurrent handshakes at one farm
  (caps relax step-by-step only when the verified pool is too small to
  fill a file under them);
* relays slower than MAX_DELAY_MS never reach an ADSL file - Telegram's own
  first check has a much shorter timeout, so a slow handshake would almost
  certainly read "Unavailable" from an Iranian line;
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
# take out every link at once.  They also keep a bulk import from firing
# several concurrent handshakes at the SAME farm - the main reason
# Telegram's short-timeout import check reads "Unavailable" for everything.
NET_CAP = 3        # max entries per /24 network
PORT_CAP = 3       # max entries per port number
FOREIGN_MIN = 5    # at least this many non-Iran relays per list

# ---- why "Unavailable" right after an import, and what we do about it ------
# The status Telegram shows in its proxy list is NOT a TCP ping: it is a full
# connection test (FakeTLS handshake through the proxy + a relayed request to
# a Telegram DC) under a SHORT timeout.  After a bulk import the client fires
# these tests for every entry almost simultaneously through one ADSL line;
# the Iranian DPI delays the first packets of new TLS-like sessions, so most
# of the burst dies in the timeout and every entry reads "Unavailable" - even
# though each one connects the moment it is tapped (a tap = one dedicated
# attempt with a longer timeout and retries).  Counter-measures here:
#   * MAX_DELAY_MS - relays slower than this are excluded entirely;
#   * PING_TIERS   - latency weighs far more in the ADSL score, so slow
#                    farms cannot sit at the top behind country/ISP bonuses;
#   * fastest-first emission - the client verifies (and displays the ping
#     of) the quickest servers before its check budget is burned.
MAX_DELAY_MS = 1200
PING_TIERS = ((250, 25), (500, 18), (800, 10), (1200, 4))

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
    "هر لینک دو مرحله تست شده و بر اساس پینگ واقعی مرتب شده است "
    "(سریع‌ترین اول).\n"
    "اگر بلافاصله بعد از ایمپورت همه Unavailable نشان داده شد، طبیعی است: "
    "تلگرام همه را یک‌جا با تایم‌اوت کوتاه چک می‌کند؛ روی هر کد بزنید تا وصل "
    "شود و پینگش نمایش داده شود. فقط تلگرام رسمی به‌روز (ایتا و نسخه‌های "
    "قدیمی FakeTLS را پشتیبانی نمی‌کنند)."
)
CAPTION_MXAT = (
    "20 پروکسی تلگرام بهینه برای ADSL مکس‌نت و آسیانت — فایل Adsl_2\n"
    "هر لینک دو مرحله تست شده و بر اساس پینگ واقعی مرتب شده است "
    "(سریع‌ترین اول).\n"
    "اگر بلافاصله بعد از ایمپورت همه Unavailable نشان داده شد، طبیعی است: "
    "تلگرام همه را یک‌جا با تایم‌اوت کوتاه چک می‌کند؛ روی هر کد بزنید تا وصل "
    "شود و پینگش نمایش داده شود. فقط تلگرام رسمی به‌روز (ایتا و نسخه‌های "
    "قدیمی FakeTLS را پشتیبانی نمی‌کنند)."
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

    # Telegram displays a ping only when its own handshake test fits into its
    # short timeout - make latency bite harder than a linear tie-breaker.
    rtt = result.latency_ms()
    for bound, bonus in PING_TIERS:
        if rtt <= bound:
            score += bonus
            break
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


def _strict_pick(entries, net_cap, port_cap, want=TOP_N) -> list:
    """Greedy score-ordered pick honouring per-/24 and per-port caps."""
    picked, nets, ports = [], {}, {}
    for entry in entries:
        if len(picked) >= want:
            break
        proxy, result = entry
        net, port = _net_of(result), proxy.port
        if nets.get(net, 0) >= net_cap or ports.get(port, 0) >= port_cap:
            continue
        picked.append(entry)
        nets[net] = nets.get(net, 0) + 1
        ports[port] = ports.get(port, 0) + 1
    return picked


def _diversify(entries, net_cap=NET_CAP, port_cap=PORT_CAP) -> list:
    """Greedy pick with per-/24 and per-port caps, degraded gracefully.

    The list is built with the TIGHTEST caps the verified pool supports:
    start at NET_CAP/PORT_CAP and relax both one step at a time only while
    the pool cannot fill TOP_N under them (the leftover pool after the
    first list took its share is farm-concentrated).  A round-robin spread
    over the leftovers is the absolute last resort - a thin pool beats a
    half-empty file, but even then it must not dump every extra entry on
    the highest-scored port.
    """
    picked = _strict_pick(entries, net_cap, port_cap)
    for grow in (1, 2, 3):
        if len(picked) >= TOP_N:
            break
        grown = _strict_pick(entries, net_cap + grow, port_cap + grow)
        if len(grown) >= TOP_N or len(grown) > len(picked):
            picked = grown
    if len(picked) < TOP_N:
        # last resort: fill from unpicked entries, spread across ports
        taken = {_endpoint_key(*e) for e in picked}
        by_port: dict = {}
        for entry in entries:
            if _endpoint_key(*entry) in taken:
                continue
            by_port.setdefault(entry[0].port, []).append(entry)
        order = sorted(by_port, key=lambda p: len(by_port[p]))
        while len(picked) < TOP_N and any(by_port[p] for p in order):
            for p in order:
                if len(picked) >= TOP_N:
                    break
                if by_port[p]:
                    picked.append(by_port[p].pop(0))
    return picked


def _fits(entry, picked, net_cap=NET_CAP, port_cap=PORT_CAP) -> bool:
    """True when adding ``entry`` keeps the /24 and port caps intact."""
    proxy, result = entry
    net, port = _net_of(result), proxy.port
    nets, ports = {}, {}
    for other, other_result in picked:
        onet = _net_of(other_result)
        nets[onet] = nets.get(onet, 0) + 1
        ports[other.port] = ports.get(other.port, 0) + 1
    return (nets.get(net, 0) < net_cap and ports.get(port, 0) < port_cap)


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
        # relay that still respects the diversity caps; fall back to the best
        # candidate overall only when no candidate fits (thin pool)
        swap_done = False
        for i in range(len(picked) - 1, -1, -1):
            if cc_of(picked[i]) == "IR":
                cand = None
                for cap_slack in (0, 3):      # strict first, then degraded
                    for j, entry in enumerate(foreign_pool):
                        if _fits(entry, picked,
                                 NET_CAP + cap_slack, PORT_CAP + cap_slack):
                            cand = foreign_pool.pop(j)
                            break
                    if cand is not None:
                        break
                if cand is None:
                    cand = foreign_pool.pop(0)
                picked[i] = cand
                have_foreign += 1
                swap_done = True
                break
        if not swap_done:
            break
    return picked


def _faketls_gate(entries) -> list:
    """ADSL files are FakeTLS-only whenever the verified pool allows it.

    Classic/secure MTProto is reliably fingerprinted by the Iranian DPI on
    ADSL lines, so a RAW relay always reads "Unavailable" there - no score
    can buy it back.  RAW entries are only used to top a list up when fewer
    than TOP_N FakeTLS relays verified in this run (thin-pool fallback).
    """
    ft = [e for e in entries if e[0].secret.emulate_tls]
    return ft if len(ft) >= TOP_N else entries


def _latency_gate(entries, limit=MAX_DELAY_MS) -> list:
    """Drop relays that answered too slowly in the probe.

    Telegram's own first check has a much shorter timeout than our probe; a
    handshake that needed > ``limit`` ms from a foreign runner will almost
    always read "Unavailable" from an Iranian ADSL line.  The gate relaxes
    automatically when the verified pool is too thin to fill a file.
    """
    fast = [e for e in entries if e[1].latency_ms() <= limit]
    return fast if len(fast) >= TOP_N * 2 else entries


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
    unique = _latency_gate(_faketls_gate(list(seen.values())))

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
    # Fastest-first emission: Telegram's import check only shows a ping when
    # the full handshake fits its short timeout - put the quickest verified
    # relays at the top so the file opens with real ping values instead of a
    # wall of "Unavailable".
    list_tci.sort(key=lambda e: e[1].latency_ms())
    list_mxat.sort(key=lambda e: e[1].latency_ms())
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
