from collections import Counter

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import scanner
from ..db import get_db
from ..models import Finding, Server
from ..schemas import ScanResult

router = APIRouter(prefix="/scan", tags=["scan"])


@router.post("/trivy", response_model=ScanResult)
def scan_trivy(  # plain def: FastAPI runs it in a threadpool, so a multi-minute scan never blocks the event loop
    server_id: int = Form(...),
    image: str | None = Form(None),
    file: UploadFile | None = File(None),
    db: Session = Depends(get_db),
):
    if not db.get(Server, server_id):
        raise HTTPException(404, "Server not found")
    has_file = bool(file and file.filename)
    data = file.file.read(scanner.MAX_UPLOAD + 1) if has_file else None
    try:
        kind, target, _ = scanner.scan(
            db, server_id, image=(image or "").strip() or None, filename=file.filename if has_file else None, data=data
        )
    except scanner.ScanError as e:
        raise HTTPException(e.status, e.msg)
    rows = db.scalars(
        select(Finding).where(Finding.server_id == server_id, Finding.target == target).order_by(Finding.cve_id)
    ).all()
    counts = Counter(r.severity for r in rows)
    return ScanResult(target=target, target_kind=kind, total=len(rows), counts_by_severity=dict(counts), findings=rows)

