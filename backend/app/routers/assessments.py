import json
import logging
import os
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import ai, executor, export, investigation, labgen, refs
from ..config import settings
from ..db import get_db
from ..models import Assessment, Cve, Server
from ..schemas import AssessmentCreate, AssessmentOut, AssessmentSummary, ExecResult, LabReproIn, LabReproResponse, LabRunIn
from .servers import _csrf_guard

log = logging.getLogger("uvicorn.error")  # shows up in `docker compose logs backend`

router = APIRouter(prefix="/assessments", tags=["assessments"])

MAX_IMAGE = 8 * 1024 * 1024
# extension -> leading magic bytes (don't trust the client's filename/content-type)
MAGIC = {".png": (b"\x89PNG",), ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",), ".gif": (b"GIF8",), ".webp": (b"RIFF",)}


def _get(db: Session, aid: int) -> Assessment:
    a = db.get(Assessment, aid)
    if not a:
        raise HTTPException(404, "Assessment not found")
    return a


def _out(db: Session, a: Assessment) -> AssessmentOut:
    """Assessment + reference-only links per CVE. Every endpoint that returns an assessment goes through this."""
    out = AssessmentOut.model_validate(a)
    out.references = refs.for_assessment(db, a)
    return out


def _turn(db: Session, a: Assessment, force: bool = False) -> None:
    try:
        investigation.run_turn(db, a, force)
    except ai.AIError as e:
        db.rollback()
        raise HTTPException(502, str(e))


async def _save_image(f: UploadFile) -> str:
    ext = os.path.splitext(f.filename or "")[1].lower()
    if ext not in MAGIC:
        raise HTTPException(400, "Image must be png, jpg, gif or webp")
    data = await f.read(MAX_IMAGE + 1)
    if len(data) > MAX_IMAGE:
        raise HTTPException(413, "Image larger than 8 MB")
    if not data.startswith(MAGIC[ext]):
        raise HTTPException(400, "File content does not match its image extension")
    os.makedirs(settings.upload_dir, exist_ok=True)
    name = f"{uuid.uuid4().hex}{ext}"
    with open(os.path.join(settings.upload_dir, name), "wb") as out:
        out.write(data)
    return name


@router.post("", response_model=AssessmentOut, status_code=201)
def create(body: AssessmentCreate, db: Session = Depends(get_db)):
    if not db.get(Server, body.server_id):
        raise HTTPException(404, "Server not found")
    ids = list(dict.fromkeys(i.strip() for i in body.cve_ids))  # exact: Trivy also stores GHSA-xxxx (lowercase) ids
    found = set(db.scalars(select(Cve.id).where(Cve.id.in_(ids))))
    missing = [i for i in ids if i not in found]
    if missing:
        raise HTTPException(404, f"Unknown CVE(s): {', '.join(missing)}. Run Sync CVEs first.")
    a = Assessment(server_id=body.server_id, cve_ids=ids)
    db.add(a)
    db.commit()
    try:
        investigation.run_turn(db, a)
    except ai.AIError as e:
        # no step exists yet: don't leave an empty assessment behind
        db.rollback()
        db.delete(db.get(Assessment, a.id))
        db.commit()
        raise HTTPException(502, str(e))
    return _out(db, a)


@router.get("", response_model=list[AssessmentSummary])
def list_all(db: Session = Depends(get_db)):
    return db.scalars(select(Assessment).order_by(Assessment.id.desc())).all()


@router.get("/{aid}", response_model=AssessmentOut)
def get_one(aid: int, db: Session = Depends(get_db)):
    return _out(db, _get(db, aid))


@router.post("/{aid}/lab-repro", response_model=LabReproResponse, dependencies=[Depends(_csrf_guard)])
def lab_repro(aid: int, body: LabReproIn | None = None, db: Session = Depends(get_db)):
    """Generate lab docker-compose + bash TEXT for one CVE of this assessment. It is never executed by this app:
    labgen does not use the executor or docker. POST + X-VulnLoop because it costs an LLM call."""
    a = _get(db, aid)
    body = body or LabReproIn()
    try:
        return labgen.generate(db, a, body.cve_id, body.refresh)
    except ValueError as e:
        raise HTTPException(409 if "final report" in str(e) else 404, str(e))
    except ai.AIError as e:
        raise HTTPException(502, str(e))


@router.get("/{aid}/export")
def export_report(aid: int, format: Literal["md", "json"] = "md", db: Session = Depends(get_db)):
    """Download the assessment as Markdown or JSON. DB read only: no AI call, no command execution."""
    a = _get(db, aid)
    data = export.build(db, a)
    if format == "json":
        body, ctype, ext = json.dumps(data, ensure_ascii=False, indent=2), "application/json", "json"
    else:
        body, ctype, ext = export.to_markdown(data), "text/markdown; charset=utf-8", "md"
    return Response(body, media_type=ctype, headers={
        "Content-Disposition": f'attachment; filename="{export.filename(a, ext)}"',  # ASCII [A-Za-z0-9_.-] only
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    })


@router.delete("/{aid}", status_code=204)
def delete(aid: int, db: Session = Depends(get_db)):
    db.delete(_get(db, aid))
    db.commit()


@router.post("/{aid}/steps", response_model=AssessmentOut)
async def submit_step(
    aid: int,
    text: str | None = Form(None),
    image: UploadFile | None = File(None),
    db: Session = Depends(get_db),
):
    a = _get(db, aid)
    if a.status != "running":
        raise HTTPException(409, "Assessment already has a final report")
    last = a.steps[-1]
    text = (text or "").strip()
    has_image = bool(image and image.filename)
    if not text and not has_image and not last.command_blocked:
        raise HTTPException(400, "Provide command output text or a screenshot")
    # ponytail: the answer is stored on the step that asked for it; resubmitting after an AI error overwrites it.
    last.user_text = text or None
    if has_image:
        last.user_image_path = await _save_image(image)
    db.commit()
    _turn(db, a)
    return _out(db, a)


@router.post("/{aid}/steps/{step_id}/run", response_model=ExecResult, dependencies=[Depends(_csrf_guard)])
def run_step_command(aid: int, step_id: int, db: Session = Depends(get_db)):
    """Run the command the AI proposed for this step. No request body: the command always comes from the DB."""
    a = _get(db, aid)
    if a.status != "running":
        raise HTTPException(409, "Assessment already has a final report")
    step = a.steps[-1]
    if step.id != step_id:
        raise HTTPException(409, "Only the latest step's command can be run")
    if not step.command:
        raise HTTPException(400, "This step has no command to run")
    try:
        res = executor.run_readonly_command(a.server, step.command["command"], step_id=step.id)
    except executor.ExecError as e:
        raise HTTPException(e.status, e.message)
    return {**res, "output": executor.format_output(res)}


def _lab_flag() -> None:
    if not settings.enable_active_pentest:
        log.warning("lab_active REFUSED: ENABLE_ACTIVE_PENTEST is off")
        raise HTTPException(403, "Active Lab Mode is disabled. Set ENABLE_ACTIVE_PENTEST=true in .env and restart (only for lab servers).")


@router.post("/{aid}/active-verification/{idx}/run", response_model=ExecResult,
             dependencies=[Depends(_csrf_guard), Depends(_lab_flag)])
def run_lab_active(aid: int, idx: int, body: LabRunIn, db: Session = Depends(get_db)):
    """Option 2 (opt-in): run one report probe on a LAB server. The command comes from the stored report, never the client."""
    a = _get(db, aid)
    s = a.server

    def refuse(code: int, msg: str, why: str):
        log.warning("lab_active REFUSED server=%s name=%r assessment=%s idx=%s code=%s why=%s", s.id, s.name, aid, idx, code, why)
        raise HTTPException(code, msg)

    if s.environment != "lab":
        refuse(403, f"Active Lab Mode only runs on servers whose environment is 'lab' (this one is '{s.environment}').", "env")
    if body.confirm_server_name != s.name:
        refuse(403, "confirm_server_name does not match the server name exactly.", "name")
    items = (a.final_report or {}).get("active_verification") if a.final_report else None
    if a.final_report is None:
        refuse(409, "Assessment has no final report yet.", "no_report")
    if not items or not 0 <= idx < len(items):
        refuse(404, "No such active verification item.", "idx")
    try:
        res = executor.run_readonly_command(s, items[idx]["command"], step_id=None, mode="lab_active")
    except executor.ExecError as e:
        raise HTTPException(e.status, e.message)
    return {**res, "output": executor.format_output(res)}  # output is returned only: never stored


@router.post("/{aid}/force-report", response_model=AssessmentOut)
def force_report(aid: int, db: Session = Depends(get_db)):
    a = _get(db, aid)
    if a.status != "running":
        raise HTTPException(409, "Assessment already has a final report")
    _turn(db, a, force=True)
    return _out(db, a)
