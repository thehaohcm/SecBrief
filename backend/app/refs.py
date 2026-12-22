"""Reference links for a CVE. REFERENCE ONLY: nothing here fetches, downloads or runs any linked content.

Every URL that can reach the UI or an export passes safe_url() (http/https only), both when it is extracted from NVD
and again when it is read back from the DB.
"""
import re
from urllib.parse import urlparse

MAX_REFS = 8  # NVD references kept per CVE (the two standard links are extra)
MAX_URL = 500
_ID_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_ID_GHSA = re.compile(r"^GHSA(-[a-z0-9]{4}){3}$")
_BAD_URL_CHARS = re.compile(r"[\s\x00-\x1f\x7f\\<>\"'`]")
_TAG_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 /._-]{0,39}$")
_EXPLOIT_SITES = ("exploit-db.com", "packetstormsecurity.com", "packetstormsecurity.org")
_CODE_SITES = ("github.com", "gist.github.com", "raw.githubusercontent.com", "gist.githubusercontent.com")
_FIX_TAGS = {"patch", "vendor advisory", "release notes"}  # a GitHub link carrying one of these is a fix, not a PoC


def safe_url(u) -> str | None:
    """Return the URL unchanged if it is a plain http(s) URL with a host, else None (javascript:, data:, file:, ftp:,
    userinfo tricks like https://good.com@evil.com, whitespace/control chars, angle brackets and quotes are all rejected)."""
    if not isinstance(u, str):
        return None
    u = u.strip()
    if not u or len(u) > MAX_URL or _BAD_URL_CHARS.search(u):
        return None
    try:
        p = urlparse(u)
        host = p.hostname
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https") or not host or p.username or p.password:
        return None
    return u


def host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def _on(h: str, sites) -> bool:
    return any(h == s or h.endswith("." + s) for s in sites)


def clean_tags(tags) -> list[str]:
    out: list[str] = []
    for t in tags if isinstance(tags, list) else []:
        if isinstance(t, str) and _TAG_OK.match(t.strip()) and t.strip() not in out:
            out.append(t.strip())
    return out[:6]


def is_exploit(url: str, tags: list[str]) -> bool:
    """NVD tag 'Exploit', an exploit archive, or a GitHub/gist link that is not tagged as a patch/advisory."""
    low = {t.lower() for t in tags}
    h = host(url)
    return "exploit" in low or _on(h, _EXPLOIT_SITES) or (_on(h, _CODE_SITES) and not (low & _FIX_TAGS))


def _rank(r: dict) -> int:
    low = {t.lower() for t in r["tags"]}
    if is_exploit(r["url"], r["tags"]):
        return 0
    if low & _FIX_TAGS:
        return 1
    return 2 if low else 3


def extract(cve: dict) -> list[dict]:
    """NVD 2.0 `cve` object -> up to MAX_REFS [{url, tags}], safe URLs only, de-duplicated, exploit/patch links first."""
    out, seen = [], set()
    for r in cve.get("references") or []:
        url = safe_url(r.get("url")) if isinstance(r, dict) else None
        if url and url not in seen:
            seen.add(url)
            out.append({"url": url, "tags": clean_tags(r.get("tags"))})
    out.sort(key=_rank)  # stable: NVD order is kept inside each group
    return out[:MAX_REFS]


def std_links(cve_id: str) -> list[dict]:
    """Always available, even when NVD has no Exploit-tagged reference. IDs are format-checked before building URLs."""
    if _ID_CVE.match(cve_id or ""):
        return [
            {"url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "label": "NVD", "tags": [], "kind": "standard", "exploit": False},
            {"url": f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve_id}", "label": "MITRE CVE", "tags": [], "kind": "standard", "exploit": False},
        ]
    if _ID_GHSA.match(cve_id or ""):
        return [{"url": f"https://github.com/advisories/{cve_id}", "label": "GitHub Advisory", "tags": [], "kind": "standard", "exploit": False}]
    return []


def cve_links(cve_id: str, row=None) -> list[dict]:
    """Standard links + the references stored from NVD for this CVE (re-validated on read)."""
    links = std_links(cve_id)
    seen = {x["url"] for x in links}
    stored = (((getattr(row, "raw", None) or {}).get("nvd") or {}).get("references")) or []
    for r in stored if isinstance(stored, list) else []:
        url = safe_url(r.get("url")) if isinstance(r, dict) else None
        if not url or url in seen:
            continue
        seen.add(url)
        tags = clean_tags(r.get("tags"))
        links.append({"url": url, "label": host(url), "tags": tags, "kind": "nvd", "exploit": is_exploit(url, tags)})
        if len(links) >= len(std_links(cve_id)) + MAX_REFS:
            break
    return links


def for_assessment(db, a) -> list[dict]:
    """[{cve_id, links}] for every CVE of the assessment, in the assessment's order. DB read only."""
    from sqlalchemy import select

    from .models import Cve

    rows = {c.id: c for c in db.scalars(select(Cve).where(Cve.id.in_(a.cve_ids)))}
    return [{"cve_id": cid, "links": cve_links(cid, rows.get(cid))} for cid in a.cve_ids]
