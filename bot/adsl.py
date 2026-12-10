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

The lists are heuristic (GitHub Actions cannot probe from inside Iran), but
every entry is still a real, verified MTProto proxy from the same test run.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone

from .report import _class_tag, _country, proxy_link

TOP_N = 20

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
    "اولویت: FakeTLS + سرور داخل ایران + مسیر ترکیه/اروپا + پورت 443.\n"
    "اگر یکی Unavailable بود، مورد بعدی را امتحان کنید."
)
CAPTION_MXAT = (
    "20 پروکسی تلگرام بهینه برای ADSL مکس‌نت و آسیانت — فایل Adsl_2\n"
    "اولویت: FakeTLS + سرور داخل ایران + مسیر امارات/ترکیه/اروپا + پورت 443.\n"
    "اگر یکی Unavailable بود، مورد بعدی را امتحان کنید."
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


def _score(proxy, result, geo, profile) -> float:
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

    rtt = result.latency_ms()
    score += 18.0 * max(0.0, 1.0 - min(rtt, 600) / 600.0)
    return score


def select(ranked, geo) -> dict:
    """Split the globally ranked list into the two ADSL-oriented lists.

    ``ranked`` is the output of report.rank (best-first) and ``geo`` the
    GeoIP map from geoip.enrich.  Adsl_2 never repeats a proxy of Adsl_1.
    """
    by_tci = sorted(ranked, key=lambda e: _score(e[0], e[1], geo, TCI_PROFILE),
                    reverse=True)
    list_tci = by_tci[:TOP_N]
    taken = {p.dedupe_key for p, _ in list_tci}
    rest = [e for e in by_tci if e[0].dedupe_key not in taken]
    by_mxat = sorted(rest, key=lambda e: _score(e[0], e[1], geo, MXAT_PROFILE),
                     reverse=True)
    list_mxat = by_mxat[:TOP_N]
    return {"tci": list_tci, "mxat": list_mxat}


def _write_set(cfg, entries, geo, stem: str, title: str, now: str, stats) -> str:
    """Write ``<stem>.atpr`` + ``<stem>.txt``; return the atpr path."""
    atpr_path = os.path.join(cfg.out_dir, stem + ".atpr")
    with open(atpr_path, "w", encoding="utf-8") as fh:
        for proxy, _ in entries:
            fh.write(proxy_link(proxy) + "\n")

    tls = sum(1 for p, _ in entries if p.secret.emulate_tls)
    iran = sum(1 for p, _ in entries if _country(p, geo) == "IR")
    lines = [
        f"{title} — فایل {stem}.atpr",
        f"زمان گزارش: {now}",
        f"تعداد: {len(entries)} | FakeTLS: {tls} | سرور داخل ایران: {iran}",
        f"تست این اجرا: {stats['tested']} پروکسی | تأیید دیتاسنتر: {stats['dc']}",
        "",
    ]
    for index, (proxy, result) in enumerate(entries, 1):
        ping = result.tcp_ms if result.tcp_ms is not None else "-"
        delay = result.rtt_ms if result.rtt_ms is not None else "-"
        lines.append(f"{index}. ping={ping}ms delay={delay}ms "
                     f"class={_class_tag(proxy)} country={_country(proxy, geo)}")
        lines.append(f"   {proxy_link(proxy)}")
    lines.append("")
    lines.append("نکته: اگر یکی در تلگرام Unavailable بود، مورد بعدی را امتحان "
                 "کنید؛ موارد FakeTLS و داخل ایران بیشترین شانس اتصال روی ADSL "
                 "را دارند.")
    txt_path = os.path.join(cfg.out_dir, stem + ".txt")
    with open(txt_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return atpr_path


def write_files(cfg, lists, geo, stats) -> dict:
    """Write Adsl_1 / Adsl_2 artefacts; return their paths."""
    os.makedirs(cfg.out_dir, exist_ok=True)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    tci, mxat = lists["tci"], lists["mxat"]
    return {
        "tci_atpr": _write_set(cfg, tci, geo, "Adsl_1",
                               f"{len(tci)} پروکسی بهینه برای ADSL مخابرات (TCI)",
                               now, stats),
        "tci_txt": os.path.join(cfg.out_dir, "Adsl_1.txt"),
        "mxat_atpr": _write_set(cfg, mxat, geo, "Adsl_2",
                                f"{len(mxat)} پروکسی بهینه برای ADSL مکس‌نت و آسیانت",
                                now, stats),
        "mxat_txt": os.path.join(cfg.out_dir, "Adsl_2.txt"),
    }
