import re
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import refs
from .config import settings
from .db import SessionLocal
from .models import Cve

KEV_URLS = (  # official feed first; cisagov mirror when CISA 403s the caller's network
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
_enrich_lock = threading.Lock()


def _utc(date_str: str | None) -> datetime | None:
    try:
        return datetime.strptime(date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def sync_kev(db: Session) -> int:
    """Upsert the whole CISA KEV catalog (one request, no key). Returns number of entries processed."""
    entries, err = None, None
    for url in KEV_URLS:
        try:
            r = httpx.get(url, timeout=60, follow_redirects=True)
            r.raise_for_status()
            entries = r.json().get("vulnerabilities", [])
            break
        except (httpx.HTTPError, ValueError) as e:
            err = e
    if entries is None:
        raise httpx.HTTPError(f"all KEV sources failed, last: {err}")
    existing = {c.id: c for c in db.scalars(select(Cve))}
    for e in entries:
        cid = e.get("cveID")
        if not cid:
            continue
        row = existing.get(cid)
        if row is None:
            row = Cve(id=cid)
            db.add(row)
            existing[cid] = row
        raw = dict(row.raw or {})
        raw["kev"] = e
        row.raw = raw
        if "nvd" not in raw:  # keep the richer NVD description once enriched
            row.description = e.get("shortDescription", "")
        row.vendor = e.get("vendorProject", "")
        row.product = e.get("product", "")
        row.published_at = _utc(e.get("dateAdded"))
        row.known_exploited = True
        row.required_action = e.get("requiredAction", "")
        row.synced_at = datetime.now(timezone.utc)
    db.commit()
    return len(entries)


def _nvd_dt(s: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


def _parse_nvd(payload: dict) -> dict | None:
    vulns = payload.get("vulnerabilities") or []
    return parse_nvd_cve(vulns[0]["cve"]) if vulns else None


def parse_nvd_cve(cve: dict) -> dict:
    """One NVD 2.0 `cve` object -> description/score/severity/affected (+ vendor, product, published).
    Shared by the background enrichment and the App + Version lookup."""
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
    first = next((a for a in affected if a.startswith("cpe:2.3:")), "")
    parts = re.split(r"(?<!\\):", first)
    if len(parts) > 4:
        vendor, product = parts[3], parts[4]
    return {
        "description": desc, "score": score, "severity": sev if sev in _SEVERITIES else "UNKNOWN", "affected": affected[:30],
        "vendor": vendor, "product": product, "published": _nvd_dt(cve.get("published")),
        "references": refs.extract(cve),  # http(s) only, max 8; reference links, never fetched
    }


_gate = threading.Lock()
_last_call = 0.0


def nvd_wait() -> None:
    """Call right before EVERY NVD request (enrichment and lookup share it). Enforces NVD's public limit:
    5 requests / 30 s without a key (one per 6.5 s), 50 / 30 s with one (one per 0.7 s)."""
    global _last_call
    with _gate:  # held while sleeping on purpose: callers queue up instead of bursting
        gap = 0.7 if settings.nvd_api_key else 6.5
        wait = _last_call + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        _last_call = time.monotonic()


def enrich_nvd(limit: int | None = None) -> None:
    """Background: fill CVSS/severity/affected versions from NVD for the newest UNKNOWN-severity CVEs.
    NVD allows one CVE per request and 5 req/30s without a key, hence the small default batch."""
    if not _enrich_lock.acquire(blocking=False):
        return
    try:
        key = settings.nvd_api_key
        limit = limit or (50 if key else 10)
        recheck = datetime.now(timezone.utc) - timedelta(days=1)
        with SessionLocal() as db, httpx.Client(timeout=30, headers={"apiKey": key} if key else {}) as http:
            rows = db.scalars(
                select(Cve).where(Cve.severity == "UNKNOWN").order_by(Cve.published_at.desc()).limit(300)
            ).all()
            # NVD often has no CVSS yet for brand-new CVEs: don't let them starve older ones every sync.
            todo = [c for c in rows if not _checked_recently(c, recheck)][:limit]
            for c in todo:
                nvd_wait()
                try:
                    r = http.get(NVD_URL, params={"cveId": c.id})
                except httpx.HTTPError:
                    break
                if r.status_code in (403, 429):
                    break
                if r.status_code == 200:
                    raw = dict(c.raw or {})
                    raw["nvd_checked_at"] = datetime.now(timezone.utc).isoformat()
                    info = _parse_nvd(r.json())
                    if info:
                        raw["nvd"] = {"affected": info["affected"], "references": info["references"]}
                        c.description = info["description"] or c.description
                        c.cvss_score = info["score"]
                        c.severity = info["severity"]
                    c.raw = raw
                    db.commit()
    finally:
        _enrich_lock.release()


def _checked_recently(c: Cve, since: datetime) -> bool:
    ts = (c.raw or {}).get("nvd_checked_at")
    return bool(ts) and datetime.fromisoformat(ts) > since
