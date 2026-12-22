"""App + Version CVE lookup against NVD API 2.0. Read-only: results live in a RAM cache (TTL 1 h) and reach the
`cves` table only through save(), when the user picks them for an assessment. KEV sync and Trivy are untouched.

Strategy (verified against the live API):
- Known product -> `cpeName=cpe:2.3:a:<vendor>:<product>:<version>:*...` + `isVulnerable`: NVD itself evaluates the
  versionStart/End ranges. (`virtualMatchString` does NOT evaluate ranges, so it is not used.)
- Unknown product -> `keywordSearch` (description text only), then the version is checked here by cve_affects().
Either way every result is re-verified locally and carries a human-readable `match` reason.
"""
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import cve_sync
from .config import settings
from .models import Cve
from .versions import accept_exact, accept_name, cve_affects, norm_product, parse_query

TTL = 3600  # seconds
MAX_CACHE = 200
PER_PAGE = 200
MAX_PAGES = 2  # each page costs one throttled NVD request (6.5 s without an API key)
TIMEOUT = 20
_SAFE_CPE_VERSION = re.compile(r"^[A-Za-z0-9._-]+$")

# Common products -> (cpe vendor, cpe product). Each pair below returned results from the live NVD API.
CPE_MAP: dict[str, list[tuple[str, str]]] = {}


def _reg(names, *cpes):
    for n in names:
        CPE_MAP[norm_product(n)] = list(cpes)


_reg(["nginx"], ("f5", "nginx_open_source"), ("f5", "nginx"))  # nginx moved to nginx_open_source; keep the legacy CPE too
_reg(["openssl"], ("openssl", "openssl"))
_reg(["httpd", "apache", "apache2", "apache httpd", "apache http server"], ("apache", "http_server"))
_reg(["tomcat", "apache tomcat"], ("apache", "tomcat"))
_reg(["log4j", "apache log4j"], ("apache", "log4j"))
_reg(["openssh"], ("openbsd", "openssh"))
_reg(["mysql"], ("oracle", "mysql"))
_reg(["mariadb"], ("mariadb", "mariadb"))
_reg(["postgresql", "postgres"], ("postgresql", "postgresql"))
_reg(["redis"], ("redis", "redis"))
_reg(["php"], ("php", "php"))
_reg(["curl"], ("haxx", "curl"))
_reg(["node", "nodejs", "node.js"], ("nodejs", "node.js"))
_reg(["jenkins"], ("jenkins", "jenkins"))
_reg(["grafana"], ("grafana", "grafana"))
_reg(["bash"], ("gnu", "bash"))


class NvdError(Exception):
    """status: 429 rate limited, 504 timeout, 502 anything else. retry_after is in seconds (429 only)."""

    def __init__(self, status: int, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status, self.message, self.retry_after = status, message, retry_after


# ---------- cache (RAM only; lost on restart, which is fine) ----------
_lock = threading.Lock()
_results: OrderedDict = OrderedDict()  # (kind, text) -> (expires, result)
_cves: dict = {}  # cve id -> (expires, parsed info) for save()


def _now() -> float:
    return time.monotonic()


def _get(key):
    with _lock:
        hit = _results.get(key)
        if hit and hit[0] > _now():
            _results.move_to_end(key)
            return hit[1]
        _results.pop(key, None)
    return None


def _put(key, result, infos: dict) -> None:
    with _lock:
        exp = _now() + TTL
        _results[key] = (exp, result)
        _results.move_to_end(key)
        while len(_results) > MAX_CACHE:
            _results.popitem(last=False)
        for cid, info in infos.items():
            _cves[cid] = (exp, info)
        if len(_cves) > 5000:
            for k in [k for k, (e, _) in _cves.items() if e <= _now()] or list(_cves)[:1000]:
                _cves.pop(k, None)


def cached_info(cve_id: str):
    with _lock:
        hit = _cves.get(cve_id)
        return hit[1] if hit and hit[0] > _now() else None


def clear_cache() -> None:
    with _lock:
        _results.clear()
        _cves.clear()


# ---------- NVD transport ----------
def _fetch(params: dict) -> dict:
    cve_sync.nvd_wait()  # shared with the background enrichment: one global request pace
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    try:
        r = httpx.get(cve_sync.NVD_URL, params=params, headers=headers, timeout=TIMEOUT)
    except httpx.TimeoutException:
        raise NvdError(504, f"NVD did not answer within {TIMEOUT}s. Try again.") from None
    except httpx.HTTPError as e:
        raise NvdError(502, f"Cannot reach NVD: {type(e).__name__}") from None
    if r.status_code in (403, 429):
        try:
            wait = int(r.headers.get("Retry-After", ""))
        except ValueError:
            wait = 35  # NVD's window is 30 s
        raise NvdError(429, f"NVD rate limit reached. Retry in about {wait}s"
                       + ("" if settings.nvd_api_key else " (set NVD_API_KEY in .env for a 10x higher limit)") + ".", wait)
    if r.status_code != 200:
        raise NvdError(502, f"NVD returned HTTP {r.status_code}: {r.headers.get('message', '')[:150]}")
    try:
        return r.json()
    except ValueError:
        raise NvdError(502, "NVD returned an unreadable response.") from None


def _pages(params: dict, max_pages: int = MAX_PAGES) -> tuple[list[dict], int, bool]:
    """-> (cve objects, NVD totalResults, truncated)."""
    out, start, total = [], 0, 0
    for _ in range(max_pages):
        d = _fetch({**params, "resultsPerPage": PER_PAGE, "startIndex": start})
        total = int(d.get("totalResults") or 0)
        vs = d.get("vulnerabilities") or []
        out += [v["cve"] for v in vs if isinstance(v, dict) and v.get("cve")]
        start += len(vs)
        if not vs or start >= total:
            break
    return out, total, start < total


# ---------- lookup ----------
def _item(cve: dict, match: str | None) -> tuple[dict, dict]:
    info = cve_sync.parse_nvd_cve(cve)
    kev = bool(cve.get("cisaExploitAdd"))
    item = {"id": cve["id"], "description": info["description"], "severity": info["severity"], "cvss_score": info["score"],
            "vendor": info["vendor"], "product": info["product"], "published_at": info["published"], "known_exploited": kev,
            "required_action": cve.get("cisaRequiredAction") or "", "source": "nvd", "match": match}
    return item, info


def _cpe_names(product: str, version: str) -> list[tuple[str, str]]:
    return CPE_MAP.get(norm_product(product), [])


def lookup(q: str, limit: int = 50) -> dict:
    """-> {query, kind, items, total_found, truncated, unanalyzed, note, cached}. Raises QueryError / NvdError."""
    qq = parse_query(q)
    key = (qq.kind, qq.text.lower())
    hit = _get(key)
    if hit is not None:
        return {**hit, "items": hit["items"][:limit], "cached": True}

    infos: dict = {}
    items: list[dict] = []
    truncated, unanalyzed, note, found = False, 0, None, 0

    if qq.kind == "cve":
        cves, found, _ = _pages({"cveId": qq.text}, 1)
        for c in cves:
            it, info = _item(c, "exact CVE ID")
            items.append(it)
            infos[it["id"]] = info
    elif qq.kind == "product_version":
        pairs = _cpe_names(qq.product, qq.version)
        seen: dict[str, dict] = {}
        if pairs and _SAFE_CPE_VERSION.match(qq.version):
            note = f"Matched through NVD CPE data for {', '.join(f'{v}:{p}' for v, p in pairs)}."
            accept = accept_exact([p for _, p in pairs])
            for vendor, prod in pairs:
                cpe = f"cpe:2.3:a:{vendor}:{prod}:{qq.version}:*:*:*:*:*:*:*"
                cves, tot, trunc = _pages({"cpeName": cpe, "isVulnerable": ""})
                found, truncated = found + tot, truncated or trunc
                for c in cves:
                    seen.setdefault(c["id"], c)
        else:
            note = (f"'{qq.product}' is not in the built-in CPE table: searched NVD descriptions for the name, then checked "
                    "version ranges here. Results can be incomplete.")
            accept = accept_name(qq.product)
            cves, found, truncated = _pages({"keywordSearch": qq.product})
            for c in cves:
                seen.setdefault(c["id"], c)
        for cid, c in seen.items():  # re-verify every candidate locally; this also produces the `match` reason
            m, analyzed = cve_affects(c, qq.version, accept)
            if m:
                it, info = _item(c, m.reason)
                items.append(it)
                infos[cid] = info
            elif not analyzed:
                unanalyzed += 1
    else:  # keyword: no version, so nothing can be filtered by version
        cves, found, truncated = _pages({"keywordSearch": qq.product})
        note = "No version given: results are NOT filtered by version. Add one, e.g. 'nginx 1.25.5'."
        for c in cves:
            it, info = _item(c, None)
            items.append(it)
            infos[it["id"]] = info

    items.sort(key=lambda i: (i["published_at"] or datetime.min.replace(tzinfo=timezone.utc)), reverse=True)
    result = {"query": qq.text, "kind": qq.kind, "items": items, "total_found": found, "truncated": truncated,
              "unanalyzed": unanalyzed, "note": note, "cached": False}
    _put(key, result, infos)
    return {**result, "items": items[:limit]}


# ---------- save (the only DB write) ----------
class Expired(Exception):
    pass


def save(db: Session, ids: list[str]) -> list[str]:
    """Upsert looked-up CVEs into `cves`. Only IDs currently in the lookup cache are accepted (the client cannot inject data).
    Existing rows keep known_exploited/source/KEV data; description, CVSS and severity are filled only when NVD has them."""
    ids = list(dict.fromkeys(i.strip() for i in ids if i and i.strip()))
    infos = {i: cached_info(i) for i in ids}
    missing = [i for i, v in infos.items() if v is None]
    if missing:
        raise Expired(f"Lookup results expired or unknown for: {', '.join(missing)}. Search again.")
    existing = {c.id: c for c in db.scalars(select(Cve).where(Cve.id.in_(ids)))}
    for cid, info in infos.items():
        row = existing.get(cid)
        new = row is None
        if new:
            row = Cve(id=cid, source="nvd", known_exploited=False, description="", severity="UNKNOWN")
            db.add(row)
        if info["description"] and (new or not row.description or "nvd" not in (row.raw or {})):
            row.description = info["description"]
        if info["score"] is not None and (new or row.severity == "UNKNOWN" or row.cvss_score is None):
            row.cvss_score, row.severity = info["score"], info["severity"]
        if new:
            row.vendor, row.product, row.published_at = info["vendor"], info["product"], info["published"]
        raw = dict(row.raw or {})
        raw["nvd"] = {"affected": info["affected"], "references": info["references"]}
        raw["nvd_checked_at"] = datetime.now(timezone.utc).isoformat()
        row.raw = raw
    db.commit()
    return ids
