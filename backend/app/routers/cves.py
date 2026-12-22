import httpx
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .. import cve_sync
from ..db import get_db
from ..models import Cve
from ..schemas import CveList, CveOut

router = APIRouter(prefix="/cves", tags=["cves"])


@router.post("/sync")
def sync(bg: BackgroundTasks, db: Session = Depends(get_db)):
    try:
        n = cve_sync.sync_kev(db)
    except httpx.HTTPError as e:
        raise HTTPException(502, f"CISA KEV fetch failed: {e}")
    bg.add_task(cve_sync.enrich_nvd)  # CVSS/severity from NVD, rate-limited; runs after the response
    return {"synced": n, "total": db.scalar(select(func.count()).select_from(Cve))}


@router.get("", response_model=CveList)
def list_cves(
    q: str = "",
    severity: str | None = Query(None, pattern="^(?i:critical|high|medium|low|unknown)$"),
    kev: bool | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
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


@router.get("/{cve_id}", response_model=CveOut)
def get_cve(cve_id: str, db: Session = Depends(get_db)):
    c = db.get(Cve, cve_id) or db.get(Cve, cve_id.upper())
    if not c:
        raise HTTPException(404, "CVE not found")
    return c
