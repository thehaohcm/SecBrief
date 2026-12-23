import base64
import os
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import ai, discover, guardrail, prompts
from .config import settings
from .models import Assessment, AssessmentStep, Cve, Finding, ServerFact
from .schemas import AIResponse

MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".gif": "image/gif"}
MAX_USER_TEXT = 12000  # chars of pasted output sent per step



def _fmt_dt(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "?"


def _cve_block(c: Cve) -> str:
    affected = (c.raw or {}).get("nvd", {}).get("affected") or []
    lines = [
        f"{c.id} | severity={c.severity} cvss={c.cvss_score} | vendor={c.vendor} product={c.product}"
        f" | known_exploited={c.known_exploited}",
        f"description: {c.description}",
    ]
    if c.required_action:
        lines.append(f"CISA required action: {c.required_action}")
    if affected:
        lines.append("NVD affected configs: " + "; ".join(affected[:15]))
    return "\n".join(lines)


def _findings_block(db: Session, server_id: int, cve_ids: list[str]) -> str:
    rows = db.scalars(
        select(Finding).where(Finding.server_id == server_id, Finding.cve_id.in_(cve_ids))
        .order_by(Finding.cve_id, Finding.pkg_name)
    ).all()
    if not rows:
        return "TRIVY FINDINGS (deterministic): none for these CVEs on this server (no scan linked); versions must come from the user's command output."
    lines = [
        f"- {f.cve_id} | pkg={f.pkg_name} installed={f.installed_version or '?'} fixed={f.fixed_version or '(none)'} "
        f"| severity={f.severity} | target={f.target} ({f.target_kind}) scanned {_fmt_dt(f.scanned_at)}"
        for f in rows[:60]
    ]
    more = f"\n(+{len(rows) - 60} more omitted)" if len(rows) > 60 else ""
    return "TRIVY FINDINGS (deterministic, trust these versions):\n" + "\n".join(lines) + more


def _load_image(name: str | None) -> dict | None:
    if not name:
        return None
    path = os.path.join(settings.upload_dir, os.path.basename(name))
    mime = MIME.get(os.path.splitext(path)[1].lower())
    if not mime or not os.path.isfile(path):
        return None
    with open(path, "rb") as f:
        b64 = base64.b64encode(f.read()).decode()
    return {"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}}


def rounds(a: Assessment) -> int:
    return sum(1 for s in a.steps if s.ai_status == "need_more_info")


def _build(db: Session, a: Assessment, must_report: bool) -> list[dict]:
    server = a.server
    cves = [c for c in (db.get(Cve, i) for i in a.cve_ids) if c]
    facts = db.scalars(select(ServerFact).where(ServerFact.server_id == server.id).order_by(ServerFact.key)).all()

    parts = [
        ("<untrusted_cve_data>\n" + "\n\n".join(_cve_block(c) for c in cves) + "\n</untrusted_cve_data>") if cves else
        "NO CVE WAS PICKED for this target (AUTO discovery run): map the target and record concrete facts; the CVEs "
        "are matched from your `pkg.<product>.version` facts once this phase is finished.",
        f"SERVER: name={server.name} os={server.os or 'unknown'} environment={server.environment} "
        f"tags={','.join(server.tags or []) or '-'} connection={server.connection_type} "
        f"container={server.container_name or '-'}\nnotes: {server.notes or '-'}",
        _findings_block(db, server.id, a.cve_ids),
        "SERVER FACTS (previously collected, reuse them):\n"
        + ("\n".join(f"- {f.key} = {f.value}  (collected {_fmt_dt(f.collected_at)})" for f in facts) or "(none yet)"),
    ]
    hist = []
    for s in a.steps:
        h = [f"### Step {s.step_no}", f"AI reasoning: {s.reasoning}"]
        if s.command:
            h.append(f"Command requested: {s.command['command']}  (purpose: {s.command['purpose']})")
        elif s.command_blocked:
            h.append("Command requested: (blocked by safety guardrail)")
        if s.user_text:
            h.append(f"User output:\n<untrusted_user_output>\n{s.user_text[:MAX_USER_TEXT]}\n</untrusted_user_output>")
        if s.user_image_path:
            h.append("User attached a screenshot" + (" (attached below)." if s is a.steps[-1] else " (omitted; see facts)."))
        if s.ai_status == "need_more_info" and not s.user_text and not s.user_image_path:
            h.append("User output: (not provided)")
        hist.append("\n".join(h))
    parts.append("INVESTIGATION SO FAR:\n" + ("\n\n".join(hist) if hist else "(first turn)"))

    if must_report:
        parts.append("NOW: return status=ready_for_report with the best possible final_report from the evidence available. "
                     "If evidence is insufficient use verdict Inconclusive and say what is missing.")
    else:
        left = settings.max_turns - rounds(a)
        parts.append(f"NOW: decide the next step. Investigation rounds left including this one: {left}. "
                     "Return need_more_info with ONE read-only command, or ready_for_report if evidence suffices.")

    content: list[dict] = [{"type": "text", "text": "\n\n".join(parts)}]
    if a.steps:
        img = _load_image(a.steps[-1].user_image_path)
        if img:
            content.append(img)  # only the latest screenshot is re-sent; older ones live on as extracted facts
    return [{"role": "system", "content": prompts.TRIAGE if cves else prompts.DISCOVER}, {"role": "user", "content": content}]


def _problem(resp: AIResponse, must_report: bool) -> tuple[str, str] | None:
    if must_report and resp.status != "ready_for_report":
        return "format", "You must now return status=ready_for_report with final_report."
    if resp.status == "need_more_info":
        if not resp.next_command:
            return "format", "status=need_more_info requires next_command."
        why = guardrail.check(resp.next_command.command)
        if why:
            return "blocked", (f"Command rejected by safety guardrail ({why}). Propose a different strictly "
                               "read-only single command (no redirects, chaining, sudo, substitution), or return ready_for_report.")
    return None


def _save_facts(db: Session, server_id: int, resp: AIResponse, step: AssessmentStep, user_text: str | None) -> None:
    for f in resp.extracted_facts:
        key, value = f.key.strip().lower()[:128], f.value.strip()[:2000]
        if not key or not value:
            continue
        row = db.scalar(select(ServerFact).where(ServerFact.server_id == server_id, ServerFact.key == key))
        if row is None:
            row = ServerFact(server_id=server_id, key=key)
            db.add(row)
        row.value, row.source_step_id = value, step.id
        row.raw_output = user_text[:4000] if user_text else row.raw_output
        row.collected_at = datetime.now(timezone.utc)


def run_turn(db: Session, a: Assessment, force: bool = False) -> AssessmentStep:
    """One AI turn: build context -> call -> guardrail (one corrective retry) -> persist step + facts."""
    must_report = force or rounds(a) >= settings.max_turns
    msgs = _build(db, a, must_report)
    prev = a.steps[-1] if a.steps else None

    prob = None
    for attempt in (1, 2):
        resp, raw = ai.call(msgs)
        prob = _problem(resp, must_report)
        if not prob:
            break
        if attempt == 1:
            msgs = msgs + [{"role": "assistant", "content": raw}, {"role": "user", "content": prob[1]}]
    if prob and prob[0] == "format":
        raise ai.AIError(f"AI did not follow the required format: {prob[1]}")
    blocked = bool(prob)  # still unsafe after the corrective retry: drop the command, never return it

    step = AssessmentStep(
        assessment_id=a.id,
        step_no=len(a.steps) + 1,
        ai_status=resp.status,
        reasoning=resp.reasoning,
        command=None if blocked or not resp.next_command else resp.next_command.model_dump(),
        command_blocked=blocked,
        extracted_facts=[f.model_dump() for f in resp.extracted_facts],
    )
    db.add(step)
    db.flush()
    _save_facts(db, a.server_id, resp, step, prev.user_text if prev else None)
    a.steps.append(step)
    a.turn_count = rounds(a)
    if resp.status == "ready_for_report":
        a.status = "reported"
        a.final_report = resp.final_report.model_dump()
        a.verdict = resp.final_report.verdict
        a.finished_at = datetime.now(timezone.utc)
        if a.auto:  # no CVE was picked: turn the observed package versions into real CVEs (NVD) for the live attack
            discover.extend(db, a)
    db.commit()
    return step
