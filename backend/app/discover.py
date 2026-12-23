"""Auto discovery: observed package versions (ServerFact) -> REAL CVE IDs from NVD.

No AI involved: the model only records facts (`pkg.<product>.version`); the CVE IDs and their data always come from
NVD (`nvd.lookup` re-checks every candidate's version range locally). Failures are swallowed: discovery must never
break a triage turn or a live round.
"""
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import nvd
from .models import Assessment, ServerFact

MAX_CVES = 10  # same cap as an explicit CVE selection
MAX_PRODUCTS = 5  # each lookup costs a throttled NVD request (6.5 s without NVD_API_KEY)
_PKG_KEY = re.compile(r"^pkg\.(?P<product>[a-z0-9][a-z0-9._+-]{0,40})\.(?:version|ver)$")
_VERSION = re.compile(r"\d[A-Za-z0-9._+~-]*")


def pkg_versions(facts: list[ServerFact]) -> list[tuple[str, str]]:
    """-> [(product, version)] from facts like `pkg.nginx.version = nginx/1.25.5`."""
    out: list[tuple[str, str]] = []
    for f in facts:
        m = _PKG_KEY.match((f.key or "").strip().lower())
        v = _VERSION.search(f.value or "")
        if m and v:
            pair = (m.group("product"), v.group(0))
            if pair not in out:
                out.append(pair)
    return out


def facts_to_cves(db: Session, server_id: int, limit: int = MAX_CVES, since=None) -> list[str]:
    """Look the observed products up on NVD, keep the worst / known-exploited CVEs and save them in `cves`.
    `since` (= assessment.created_at for a BLACK BOX run) ignores facts from earlier triage/assessments."""
    q = select(ServerFact).where(ServerFact.server_id == server_id)
    if since is not None:
        q = q.where(ServerFact.collected_at >= since)
    facts = db.scalars(q).all()
    found: dict[str, dict] = {}
    for product, version in pkg_versions(facts)[:MAX_PRODUCTS]:
        try:
            res = nvd.lookup(f"{product} {version}", limit=20)
        except (nvd.NvdError, ValueError):  # NVD down / rate limited / unreadable version: try the next product
            continue
        for it in res.get("items") or []:
            found.setdefault(it["id"], it)
    if not found:
        return []
    ranked = sorted(found.values(), key=lambda i: (bool(i.get("known_exploited")), i.get("cvss_score") or 0), reverse=True)
    ids = [i["id"] for i in ranked[:limit]]
    try:
        nvd.upsert(db, ids)
    except nvd.Expired:
        return []
    return ids


def extend(db: Session, a: Assessment, limit: int = MAX_CVES) -> list[str]:
    """AUTO assessments only: append the discovered CVEs to the assessment (never more than `limit`).
    A black box run only uses the facts IT recorded itself (created_at onwards): no grey-box knowledge from triage."""
    if not a.auto:
        return []
    since = a.created_at if (getattr(a, "attack_mode", None) or "whitebox") == "blackbox" else None
    ids = facts_to_cves(db, a.server_id, limit, since=since)
    added = [i for i in ids if i not in (a.cve_ids or [])]
    if added:
        a.cve_ids = list(dict.fromkeys([*(a.cve_ids or []), *added]))[:limit]
    return added
