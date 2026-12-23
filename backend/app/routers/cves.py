from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import nvd
from ..db import get_db
from ..models import Cve
from ..schemas import CveList, CveOut, LookupResult
from ..versions import QueryError

router = APIRouter(prefix="/cves", tags=["cves"])


@router.get("", response_model=CveList)
def list_cves(
    q: str = "",
    severity: str | None = Query(None, pattern="^(?i:critical|high|medium|low|unknown)$"),
    kev: bool | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    """Browse the CVEs saved locally (from NVD lookups and Trivy scans)."""
    stmt = select(Cve)
    q = q.strip()
    if q:
        stmt = stmt.where(or_(*(col.icontains(q, autoescape=True) for col in (Cve.id, Cve.description, Cve.vendor, Cve.product))))
    if severity:
        stmt = stmt.where(Cve.severity == severity.upper())
    if kev is not None:
        stmt = stmt.where(Cve.known_exploited == kev)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(Cve.published_at.desc(), Cve.id.desc()).limit(limit).offset(offset)).all()
    return {"items": items, "total": total}


@router.get("/lookup", response_model=LookupResult)
def lookup(q: str = Query("", max_length=200), limit: int = Query(50, ge=1, le=200)):
    """Search NVD by CVE ID or 'application version'. Read-only: POST /assessments saves the selected IDs."""
    try:
        return nvd.lookup(q, limit)
    except QueryError as e:
        raise HTTPException(400, str(e))
    except nvd.NvdError as e:
        raise HTTPException(e.status, e.message, headers={"Retry-After": str(e.retry_after)} if e.retry_after else None)


@router.get("/{cve_id}", response_model=CveOut)
def get_cve(cve_id: str, db: Session = Depends(get_db)):
    c = db.get(Cve, cve_id) or db.get(Cve, cve_id.upper())
    if not c:
        raise HTTPException(404, "CVE not found")
    return c