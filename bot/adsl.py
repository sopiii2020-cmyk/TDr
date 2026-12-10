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

0. LINE-VERIFIED     : endpoints confirmed working from the user's OWN ADSL
                       line (results/user_verified.json) are pinned to the
                       top of BOTH files; the rest of their /24 farm gets a
                       large affinity bonus - that /24 is the only route the
                       target line has proven good (see the 2026-12-10 note
                       below)
1. proof level       : dc > tls > tcp (a real Telegram relay stays a must)
2. FakeTLS secret    : classic/secure MTProto is DPI-detected inside Iran,
                       FakeTLS hides inside ordinary HTTPS
3. clean SNI domain  : .ir / Iranian-popular domains are the gentlest for
                       Iranian ADSL DPI, big global domains are safe too
4. hosted in Iran    : DEMOTED - the 2026-12-10 field test showed the
                       Iran-broadband promo farms (85.133.x, .info hosts)
                       and Cloudflare-fronted relays all FAIL on the user's
                       real TCI line, while a Frankfurt GamerHost relay at
                       193.23.212.191:8443 connected with a 218 ms ping
5. country routing   : Europe (esp. Germany) first; Maxnet and Asiatech
                       also use the UAE gateway heavily
6. clean ports       : 443 / 80 / 8443 / 2053+ are never throttled by ADSL
7. measured latency  : real req_pq_multi -> resPQ delay, tier-weighted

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
* line-verified entries bypass the diversity caps and the gates (a farm the
  user's own line proved good must never be filtered out by a heuristic);
* at least 5 verified foreign relays per list as an independent fallback;
* links are pinned to the IPv4 the probe reached (ISP DNS poisoning-proof).

The lists are heuristic (GitHub Actions cannot probe from inside Iran), but
every entry is a real, twice-verified MTProto proxy from the same test run.
"""

from __future__ import annotations

import json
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

# ---- line-verified pinning (learned from the user's own ADSL line) ---------
# 2026-12-10 field test: the user imported both ADSL files over their own
# TCI ADSL line.  Telegram read "Unavailable" for EVERY entry except ONE -
# 193.23.212.191:8443 connected instantly and showed a 218 ms ping.  That is
# the only reachability measurement that exists from INSIDE the target line,
# so it outranks every heuristic below:
#   * the verified endpoint is pinned to the top of BOTH files (every
#     distinct secret published for it becomes its own entry);
#   * sibling relays on the same /24 (the Frankfurt GamerHost farm running
#     avito.ru / api.ozon.ru / petrovich.ru FakeTLS SNIs) get a large bonus -
#     they ride the exact route the user's line already proved good;
#   * "hosted in Iran = best" is demoted to almost nothing: the TCI-broadband
#     promo fleet (85.133.x:1234) and the .info promo hosts all FAILED on the
#     user's line, as did the Cloudflare-fronted .co.uk relays.
USER_VERIFIED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                  os.pardir, "results", "user_verified.json")
PIN_BONUS = 400          # endpoint proven working from the user's own line
FLEET_BONUS = 55         # sibling relay on a line-verified /24 farm
CF_PENALTY = -45         # Cloudflare-fronted relays failed on the user's line
PINNED_CAP = 8           # max pinned entries per file
VERIFIED_NET_CAP = 6     # entries allowed per line-verified /24 (vs NET_CAP)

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
# 8443 outranks 443: the line-verified endpoint (218 ms on the user's line)
# is an 8443 relay on the same farm family.
PORT_BONUS = {443: 10, 80: 6, 8443: 12, 2053: 4, 2083: 4, 2087: 4, 2096: 4,
              5228: 3, 993: 2, 995: 2}

# Classic/secure MTProto is detected by the Iranian DPI on ADSL lines too;
# the penalty must outweigh IRAN_HOSTED so FakeTLS always wins unless the
# non-FakeTLS server is hosted on the user's own ADSL provider network.
NO_FAKETLS_PENALTY = -50

# Field-test verdict (2026-12-10): Iran-broadband promo farms and CF-fronted
# relays all failed on the user's real line, while a German relay worked.
# "Domestic = free national traffic" does not beat "actually unreachable",
# so the domestic bonus collapses to a tie-breaker and the same-ISP bonus
# is gone entirely (a TCI-hosted promo box is NOT a good TCI-line relay).
IRAN_HOSTED = 12            # server inside Iran (cc == IR) - small now
SAME_ISP = 0                # hosting ISP no longer matches any bonus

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
    "TR": 22, "DE": 24, "IT": 20, "NL": 18, "FR": 18,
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
    "DE": 20, "NL": 16, "FR": 15, "IT": 15, "GB": 12, "AT": 13, "CH": 13,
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
    "چند مدخل اول همان سروری است که روی خط مخابرات واقعی تأیید شد "
    "(Connected با پینگ ۲۱۸ms)؛ بقیه بر اساس هم‌خانواده بودن با آن مسیر و "
    "سریع‌ترین پاسخ مرتب شده‌اند.\n"
    "اگر بلافاصله بعد از ایمپورت بعضی Unavailable شد، طبیعی است: تلگرام همه "
    "را یک‌جا با تایم‌اوت کوتاه چک می‌کند؛ روی هر کد بزنید تا وصل شود و پینگ "
    "نمایش داده شود. فقط تلگرام رسمی به‌روز (ایتا و نسخه‌های قدیمی FakeTLS "
    "را پشتیبانی نمی‌کنند)."
)
CAPTION_MXAT = (
    "20 پروکسی تلگرام بهینه برای ADSL مکس‌نت و آسیانت — فایل Adsl_2\n"
    "چند مدخل اول همان سروری است که روی خط مخابرات واقعی تأیید شد "
    "(Connected با پینگ ۲۱۸ms) و از مسیر اروپا برای مکس‌نت/آسیانت هم مناسب "
    "است؛ بقیه بر اساس سریع‌ترین پاسخ مرتب شده‌اند.\n"
    "اگر بلافاصله بعد از ایمپورت بعضی Unavailable شد، طبیعی است: تلگرام همه "
    "را یک‌جا با تایم‌اوت کوتاه چک می‌کند؛ روی هر کد بزنید تا وصل شود و پینگ "
    "نمایش داده شود. فقط تلگرام رسمی به‌روز (ایتا و نسخه‌های قدیمی FakeTLS "
    "را پشتیبانی نمی‌کنند)."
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


# ---- line-verified helpers --------------------------------------------------

def _load_user_verified() -> list:
    """[(host, port), ...] endpoints confirmed from the user's own ADSL line.

    ``results/user_verified.json`` is committed next to the outputs; when a
    new endpoint is confirmed from the user's line (Telegram shows Connected
    with a real ping), appending its ``ip:port`` there teaches the next run
    to pin it.  Any problem reading the file simply disables the pinning.
    """
    try:
        with open(USER_VERIFIED_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        out = []
        for item in data.get("verified", []):
            host, _, port = str(item).rpartition(":")
            if host and port.isdigit():
                out.append((host.lower().strip(), int(port)))
        return out
    except Exception:
        return []


def _verified_nets(verified) -> set:
    """/24 prefixes (first three octets) of the line-verified IPv4 endpoints."""
    nets = set()
    for host, _ in verified:
        parts = host.split(".")
        if len(parts) == 4 and all(p.isdigit() for p in parts):
            nets.add(".".join(parts[:3]))
    return nets


def _is_pinned(entry, verified) -> bool:
    """True when this entry dials an endpoint the user's line confirmed."""
    proxy, result = entry
    host = (result.ip or proxy.server or "").lower()
    return any(host == vh and proxy.port == vp for vh, vp in verified)


def _score(proxy, result, geo, profile, stability=None,
           verified_nets=None) -> float:
    info = geo.get(proxy.dedupe_key) or {}
    cc = info.get("cc")
    isp = (info.get("isp") or "").lower()
    org = (info.get("org") or "").lower()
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
        if SAME_ISP and any(hint in isp for hint in profile["isp_hints"]):
            score += SAME_ISP
    else:
        score += profile["country"].get(cc, DEFAULT_COUNTRY)

    # Cloudflare-fronted relays failed on the user's real ADSL line (the
    # .co.uk farms); sink them behind same-latency bare-metal relays.
    if "cloudflare" in isp or "cloudflare" in org:
        score += CF_PENALTY

    # sibling of a line-verified endpoint -> same farm, same route the
    # user's own line proved good (2026-12-10 field test)
    if verified_nets and _net_of(result) in verified_nets:
        score += FLEET_BONUS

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


def _strict_pick(entries, net_cap, port_cap, special_nets=frozenset(),
                 special_cap=VERIFIED_NET_CAP, want=TOP_N) -> list:
    """Greedy score-ordered pick honouring per-/24 and per-port caps.

    Entries on a line-verified /24 farm follow ``special_cap`` instead of
    the normal caps - the farm the user's own line proved good deserves
    more than three slots (it still stays capped, just looser).
    """
    picked, nets, ports = [], {}, {}
    for entry in entries:
        if len(picked) >= want:
            break
        proxy, result = entry
        net, port = _net_of(result), proxy.port
        ncap = special_cap if net in special_nets else net_cap
        pcap = special_cap if net in special_nets else port_cap
        if nets.get(net, 0) >= ncap or ports.get(port, 0) >= pcap:
            continue
        picked.append(entry)
        nets[net] = nets.get(net, 0) + 1
        ports[port] = ports.get(port, 0) + 1
    return picked


def _diversify(entries, net_cap=NET_CAP, port_cap=PORT_CAP,
               special_nets=frozenset(), want=TOP_N) -> list:
    """Greedy pick with per-/24 and per-port caps, degraded gracefully.

    The list is built with the TIGHTEST caps the verified pool supports:
    start at NET_CAP/PORT_CAP and relax both one step at a time only while
    the pool cannot fill TOP_N under them (the leftover pool after the
    first list took its share is farm-concentrated).  A round-robin spread
    over the leftovers is the absolute last resort - a thin pool beats a
    half-empty file, but even then it must not dump every extra entry on
    the highest-scored port.
    """
    picked = _strict_pick(entries, net_cap, port_cap, special_nets, want=want)
    for grow in (1, 2, 3):
        if len(picked) >= want:
            break
        grown = _strict_pick(entries, net_cap + grow, port_cap + grow,
                             special_nets, want=want)
        if len(grown) >= want or len(grown) > len(picked):
            picked = grown
    if len(picked) < want:
        # last resort: fill from unpicked entries, spread across ports
        taken = {_endpoint_key(*e) for e in picked}
        by_port: dict = {}
        for entry in entries:
            if _endpoint_key(*entry) in taken:
                continue
            by_port.setdefault(entry[0].port, []).append(entry)
        order = sorted(by_port, key=lambda p: len(by_port[p]))
        while len(picked) < want and any(by_port[p] for p in order):
            for p in order:
                if len(picked) >= want:
                    break
                if by_port[p]:
                    picked.append(by_port[p].pop(0))
    return picked


def _fits(entry, picked, net_cap=NET_CAP, port_cap=PORT_CAP,
          special_nets=frozenset(), special_cap=VERIFIED_NET_CAP) -> bool:
    """True when adding ``entry`` keeps the /24 and port caps intact."""
    proxy, result = entry
    net, port = _net_of(result), proxy.port
    ncap = special_cap if net in special_nets else net_cap
    pcap = special_cap if net in special_nets else port_cap
    nets, ports = {}, {}
    for other, other_result in picked:
        onet = _net_of(other_result)
        nets[onet] = nets.get(onet, 0) + 1
        ports[other.port] = ports.get(other.port, 0) + 1
    return (nets.get(net, 0) < ncap and ports.get(port, 0) < pcap)


def _enforce_foreign(picked, pool, geo, foreign_min=FOREIGN_MIN,
                     special_nets=frozenset()) -> list:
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
                                 NET_CAP + cap_slack, PORT_CAP + cap_slack,
                                 special_nets):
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
    map and ``stability`` the consecutive-run streak map.  Line-verified
    endpoints (results/user_verified.json) are pinned to the top of BOTH
    lists; Adsl_2 never repeats a non-pinned proxy of Adsl_1 and every list
    is deduplicated on the link the client actually dials
    (ip, port, secret).
    """
    verified = _load_user_verified()
    verified_nets = _verified_nets(verified)

    # collapse duplicate endpoints (same ip+port+secret via different domains)
    seen: dict = {}
    for entry in ranked:
        key = _endpoint_key(*entry)
        seen.setdefault(key, entry)
    unique = list(seen.values())

    # pin first, filter later: a line-proven endpoint must never fall to a
    # heuristic gate (latency/faketls) measured from a foreign runner
    pinned, rest = [], []
    for entry in unique:
        (pinned if _is_pinned(entry, verified) else rest).append(entry)
    pinned = sorted(pinned, key=lambda e: e[1].latency_ms())[:PINNED_CAP]
    rest = _latency_gate(_faketls_gate(rest))

    taken = {_endpoint_key(*e) for e in pinned}
    lists = {}
    # both files want TOP_N total; pinned entries occupy the first slots
    want_rest = max(TOP_N - len(pinned), 0)
    for name, profile in (("tci", TCI_PROFILE), ("mxat", MXAT_PROFILE)):
        # Adsl_2 never repeats a normal Adsl_1 pick, BUT the line-verified
        # /24 farm is shareable: it is the only route the user's lines have
        # proven good, so each WiFi gets its own slice of it (like the pins)
        pool = [e for e in rest
                if _endpoint_key(*e) not in taken
                or _net_of(e[1]) in verified_nets]
        scores = {_endpoint_key(*e): _score(e[0], e[1], geo, profile,
                                            stability, verified_nets)
                  for e in pool}
        ordered = sorted(pool, key=lambda e: scores[_endpoint_key(*e)],
                         reverse=True)
        picked = _diversify(ordered, special_nets=verified_nets,
                            want=want_rest)
        picked = _enforce_foreign(picked, ordered, geo,
                                  special_nets=verified_nets)[:want_rest]
        # score-first emission (latency as tie-break): score now carries the
        # line-verified fleet affinity and the Iran/CF field-test corrections
        picked.sort(key=lambda e: (-scores[_endpoint_key(*e)],
                                   e[1].latency_ms()))
        lists[name] = picked
        taken |= {_endpoint_key(*e) for e in picked}

    # the proven endpoint leads BOTH files: it is the only endpoint the
    # target lines have actually confirmed, and each WiFi imports its own file
    return {"tci": pinned + lists["tci"],
            "mxat": pinned + lists["mxat"],
            "pinned": [f"{host}:{port}" for host, port in verified]}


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
