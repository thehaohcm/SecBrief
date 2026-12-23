import json
import logging
import os
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import ai, executor, export, investigation, live, nvd, refs
from ..config import settings
from ..db import get_db
from ..models import Assessment, Cve, Server
from ..schemas import AssessmentCreate, AssessmentOut, AssessmentSummary, ExecResult, LiveExtendIn, LiveOut, LiveProgressOut, LiveStepIn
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
    ids = list(dict.fromkeys(i.strip() for i in body.cve_ids if i and i.strip()))  # exact: Trivy also stores GHSA-xxxx (lowercase) ids
    if ids:
        known = set(db.scalars(select(Cve.id).where(Cve.id.in_(ids))))
        unknown = [i for i in ids if i not in known]
        if unknown:  # CVEs picked from a recent NVD lookup are saved here, in one step
            try:
                nvd.upsert(db, unknown)
            except nvd.Expired as e:
                raise HTTPException(404, str(e))
    # No CVE picked = AUTO: the AI maps the target, CVEs are discovered from the observed facts (NVD).
    a = Assessment(server_id=body.server_id, cve_ids=ids, auto=bool(body.auto or not ids), attack_mode=body.attack_mode)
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



@router.get("/{aid}/export")
def export_report(aid: int, format: Literal["md", "json", "doc", "docx"] = "md", lang: Literal["en", "vi"] = "en",
                  db: Session = Depends(get_db)):
    """Download the assessment as Markdown, JSON, HTML (.doc) or a real Word document (.docx); lang=vi = Vietnamese
    headings/labels (AI text, CVE descriptions and facts stay verbatim). DB read only: no AI call."""
    a = _get(db, aid)
    data = export.build(db, a)
    if format == "json":
        body, ctype, ext = json.dumps(data, ensure_ascii=False, indent=2), "application/json", "json"
    elif format == "doc":
        body, ctype, ext = export.to_html(data, lang), "application/msword; charset=utf-8", "doc"
    elif format == "docx":
        body, ctype, ext = (export.to_docx(data, lang),
                            "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx")
    else:
        body, ctype, ext = export.to_markdown(data, lang), "text/markdown; charset=utf-8", "md"
    return Response(body, media_type=ctype, headers={
        "Content-Disposition": f'attachment; filename="{export.filename(a, ext, lang)}"',  # ASCII [A-Za-z0-9_.-] only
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
        res = executor.run_command(a.server, step.command["command"], step_id=step.id)
    except executor.ExecError as e:
        raise HTTPException(e.status, e.message)
    return {**res, "output": executor.format_output(res)}


@router.post("/{aid}/force-report", response_model=AssessmentOut)
def force_report(aid: int, db: Session = Depends(get_db)):
    a = _get(db, aid)
    if a.status != "running":
        raise HTTPException(409, "Assessment already has a final report")
    _turn(db, a, force=True)
    return _out(db, a)


# ---------- Live mode (ENABLE_LIVE_EXEC, uncensored AI model only): the AI really runs commands ----------

def _live_flag() -> None:
    if not settings.enable_live_exec:
        log.warning("live REFUSED: ENABLE_LIVE_EXEC is off")
        raise HTTPException(403, "Live mode is disabled. Set ENABLE_LIVE_EXEC=true in .env and restart "
                                 "(uncensored AI model only: it changes the target and there is no rollback).")


@router.get("/{aid}/live", response_model=LiveOut)
def get_live(aid: int, db: Session = Depends(get_db)):
    """State of the live run (steps + report). Reading is always allowed; the flag gates execution."""
    return live.state(_get(db, aid))


@router.get("/{aid}/live/progress", response_model=LiveProgressOut)
def live_progress(aid: int, db: Session = Depends(get_db)):
    """What the in-flight round is doing right now (the panel polls this every second while POST /live/step blocks)."""
    return live.progress(_get(db, aid).id)


@router.post("/{aid}/live/step", response_model=LiveOut, dependencies=[Depends(_csrf_guard), Depends(_live_flag)])
def live_step(aid: int, body: LiveStepIn | None = None, db: Session = Depends(get_db)):
    """Run ONE live round: the AI picks a command, the backend executes it on the target (SSH / local docker) and
    feeds the output back. Call it until status == "done"; force=true demands the live report right now."""
    a = _get(db, aid)
    if a.server.connection_type == "manual":
        raise HTTPException(400, "Live mode needs SSH or local Docker execution (this server is in manual mode).")
    if a.live_status == "done":
        raise HTTPException(409, "The live run already finished. Reset it first to run it again.")
    try:
        live.run_round(db, a, force=bool(body and body.force))
    except ai.AIError as e:
        db.rollback()
        raise HTTPException(502, str(e))
    return live.state(a)


@router.post("/{aid}/live/extend", response_model=LiveOut, dependencies=[Depends(_csrf_guard), Depends(_live_flag)])
def live_extend(aid: int, body: LiveExtendIn | None = None, db: Session = Depends(get_db)):
    """Continue (+N rounds): the round limit is reached but the AI still wants to attack. Raise the cap of THIS run and
    immediately run ONE extra live round (the AI is told to attack, not to write the report). Costs another AI call."""
    a = _get(db, aid)
    if a.server.connection_type == "manual":
        raise HTTPException(400, "Live mode needs SSH or local Docker execution (this server is in manual mode).")
    if a.live_status == "done":
        raise HTTPException(409, "The live run already finished. Reset it first to run it again.")
    n = int(body.rounds) if body else 1
    a.live_max_rounds = live.max_rounds(a) + n
    db.commit()
    try:
        stopped = live.run_round(db, a, force=False, extra=True) is None
    except ai.AIError as e:
        db.rollback()
        raise HTTPException(502, str(e))
    if stopped:
        # Stop was pressed while the AI was choosing: nothing ran, so undo the extension (limit stays as it was)
        a.live_max_rounds = max(1, live.max_rounds(a) - n)
        db.commit()
    return live.state(a)


@router.post("/{aid}/live/stop", dependencies=[Depends(_csrf_guard), Depends(_live_flag)])
def live_stop(aid: int, db: Session = Depends(get_db)):
    """Stop ASAP: the frontend stops its loop and the round in flight will not execute the command the AI is
    choosing right now (if it is already executing, that round finishes and is kept)."""
    live.request_stop(_get(db, aid).id)
    return {"stopping": True}


@router.delete("/{aid}/live", status_code=204, dependencies=[Depends(_csrf_guard), Depends(_live_flag)])
def reset_live(aid: int, db: Session = Depends(get_db)):
    """Forget this assessment's live run (steps + report) so it can be launched again. Triage is untouched."""
    live.reset(db, _get(db, aid))
    return Response(status_code=204)
