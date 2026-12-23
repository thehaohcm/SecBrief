"""NVD API 2.0: parse a CVE, cache lookups in RAM (1 h) and upsert looked-up CVEs into the `cves` table.

lookup(q): a CVE ID -> cveId=. "product version" / "product" -> keywordSearch=, and EVERY candidate is re-verified
locally by versions.cve_affects() so version ranges are evaluated here, not by NVD.
"""
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import refs
from .config import settings
from .models import Cve
from .versions import accept_name, cve_affects, parse_query

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
TTL = 3600  # seconds
MAX_CACHE = 200
PER_PAGE = 200
MAX_PAGES = 2  # each page costs one throttled NVD request (6.5 s without an API key)
TIMEOUT = 20
_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


class NvdError(Exception):
    """status: 429 rate limited, 504 timeout, 502 anything else. retry_after is in seconds (429 only)."""

    def __init__(self, status: int, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status, self.message, self.retry_after = status, message, retry_after


class Expired(Exception):
    """A CVE was never looked up (or its lookup expired): the client cannot inject CVE data."""


# ---------- cache (RAM only; lost on restart, which is fine) ----------
_lock = threading.Lock()
_results: OrderedDict = OrderedDict()  # (kind, text) -> (expires, result)
_cves: dict = {}  # cve id -> (expires, parsed info) for upsert()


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


# ---------- transport ----------
_gate = threading.Lock()
_last_call = 0.0


def nvd_wait() -> None:
    """Call right before EVERY NVD request. Enforces NVD's public limit: 5 requests / 30 s without a key
    (one per 6.5 s), 50 / 30 s with one (one per 0.7 s)."""
    global _last_call
    with _gate:  # held while sleeping on purpose: callers queue up instead of bursting
        gap = 0.7 if settings.nvd_api_key else 6.5
        wait = _last_call + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_call = time.monotonic()


def _fetch(params: dict) -> dict:
    nvd_wait()
    headers = {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}
    try:
        r = httpx.get(NVD_URL, params=params, headers=headers, timeout=TIMEOUT)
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



# ---------- parse one NVD 2.0 `cve` object ----------
def _nvd_dt(s: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _parse_nvd(payload: dict) -> dict | None:
    vulns = payload.get("vulnerabilities") or []
    return parse_nvd_cve(vulns[0]["cve"]) if vulns else None


def parse_nvd_cve(cve: dict, accept=None) -> dict:
    """-> description/score/severity/affected (+ vendor, product, published, references).
    `accept`: product filter of the query - the vendor/product metadata then comes from a CPE of the SAME product
    (a CVE can list several: e.g. f5:dos before f5:nginx for an NGINX flaw)."""
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score = sev = None
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        ms = cve.get("metrics", {}).get(k)
        if ms:
            data = ms[0].get("cvssData", {})
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or ms[0].get("baseSeverity")
            break
    if score is not None and not sev:
        sev = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
    sev = (sev or "").upper()
    affected = []
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                rng = ", ".join(f"{k}={m[k]}" for k in (
                    "versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if m.get(k))
                affected.append(m.get("criteria", "") + (f" [{rng}]" if rng else ""))
    affected.sort(key=lambda a: "[" not in a)  # ranges first: a CVE can list hundreds of single versions that would crowd them out
    vendor = product = ""
    first = ""
    for a in affected:
        if not a.startswith("cpe:2.3:"):
            continue
        parts = re.split(r"(?<!\\):", a)
        if len(parts) > 4 and accept and accept(parts[4]):
            first = a
            break
        first = first or a
    parts = re.split(r"(?<!\\):", first)
    if len(parts) > 4:
        vendor, product = parts[3], parts[4]
    return {
        "description": desc, "score": score, "severity": sev if sev in _SEVERITIES else "UNKNOWN", "affected": affected[:30],
        "vendor": vendor, "product": product, "published": _nvd_dt(cve.get("published")),
        "references": refs.extract(cve),  # http(s) only, max 8; reference links, never fetched
    }



# ---------- lookup ----------
def _item(cve: dict, match: str | None, accept=None) -> tuple[dict, dict]:
    info = parse_nvd_cve(cve, accept)
    item = {"id": cve["id"], "description": info["description"], "severity": info["severity"], "cvss_score": info["score"],
            "vendor": info["vendor"], "product": info["product"], "published_at": info["published"],
            "known_exploited": bool(cve.get("cisaExploitAdd")), "required_action": cve.get("cisaRequiredAction") or "",
            "source": "nvd", "match": match}
    return item, info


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
    else:  # keyword, or product + version
        cves, found, truncated = _pages({"keywordSearch": qq.product})
        accept = accept_name(qq.product)
        if qq.kind == "keyword":
            note = "No version given: results are NOT filtered by version. Add one, e.g. 'nginx 1.25.5'."
            for c in cves:
                it, info = _item(c, None)
                items.append(it)
                infos[it["id"]] = info
        else:
            note = ("Searched NVD descriptions for the product name, then checked the CVE's version ranges here. "
                    "Results can be incomplete: add a version or scan the server with Trivy.")
            for c in cves:  # re-verify every candidate locally; this also produces the `match` reason
                m, analyzed = cve_affects(c, qq.version, accept)
                if m:
                    it, info = _item(c, m.reason, accept)
                    items.append(it)
                    infos[c["id"]] = info
                elif not analyzed:
                    unanalyzed += 1

    items.sort(key=lambda i: (i["published_at"] or datetime.min.replace(tzinfo=timezone.utc)), reverse=True)
    result = {"query": qq.text, "kind": qq.kind, "items": items, "total_found": found, "truncated": truncated,
              "unanalyzed": unanalyzed, "note": note, "cached": False}
    _put(key, result, infos)
    return {**result, "items": items[:limit]}


# ---------- upsert (the only DB write): IDs seen in a recent lookup only ----------
def upsert(db: Session, ids: list[str]) -> list[str]:
    """Insert/refresh looked-up CVEs in `cves`. Existing rows keep their data; missing fields are filled in.
    Raises Expired when an ID was never looked up (the client cannot inject CVE data)."""
    ids = list(dict.fromkeys(i.strip() for i in ids if i and i.strip()))
    infos = {i: cached_info(i) for i in ids}
    missing = [i for i, v in infos.items() if v is None]
    if missing:
        raise Expired(f"Unknown CVE(s): {', '.join(missing)}. Search NVD or scan the server first.")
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
