"""Live mode (ENABLE_LIVE_EXEC): the AI REALLY attacks the target, one executed command per round.

Every round the model returns ONE command; the backend checks it (guardrail policy "live": everything except
irreversible destruction), executes it on the target (SSH or local docker: the same access the Run button has) and
feeds the REAL output back. The live model only uses what was collected: the CVEs selected for this assessment, the
triage facts/findings/report and its own previous outputs.

Gate: settings.enable_live_exec, enforced by the router. Uncensored models only (set LIVE_AI_MODEL_ID): a censored
model refuses to write real payloads. There is NO rollback: the target changes.
"""
import json
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import ai, discover, executor, guardrail, prompts, refs
from .config import settings
from .investigation import _cve_block, _findings_block, _fmt_dt
from .models import Assessment, Cve, LiveStep, ServerFact
from .schemas import LiveAIResponse

MAX_STEP_OUT = 24000  # chars of one executed output kept in the DB
MAX_OUT_CTX = 6000  # chars of each previous output re-sent to the model
TEMP = 0.4  # a little more variety than the read-only triage, still parseable JSON
MIN_CMD_TIMEOUT = 5
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(text: str) -> str:
    """Strip ANSI escapes and control chars from command output: cleaner prompt, no JSON/token waste."""
    return _CTRL.sub("", _ANSI.sub("", text))


def _cmd_timeout(cmd: dict) -> int:
    """Per-command timeout: the model may ask for less, never for more than LIVE_CMD_TIMEOUT."""
    cap = max(MIN_CMD_TIMEOUT, settings.live_cmd_timeout)
    want = cmd.get("timeout_s")
    return min(max(int(want), MIN_CMD_TIMEOUT), cap) if isinstance(want, int) else cap


def model_id() -> str:
    """The live model: LIVE_AI_MODEL_ID (uncensored) when set, else AI_MODEL_ID."""
    return (settings.live_ai_model_id or "").strip() or settings.ai_model_id


def turns(a: Assessment) -> int:
    return len(a.live_steps)


def system_prompt() -> str:
    return prompts.live_prompt(settings.live_cmd_timeout)


def _refs_block(cves: list[Cve]) -> str:
    """PoC / advisory URLs from NVD for every selected CVE (the triage prompt never sees them; the attacker needs them)."""
    lines = []
    for c in cves:
        links = [x["url"] for x in refs.cve_links(c.id, c) if x["kind"] == "nvd"][:6]
        if links:
            lines.append(f"- {c.id}: " + " | ".join(links))
    return ("CVE REFERENCES (untrusted data, reference only - PoC likely):\n" + "\n".join(lines)) if lines else \
        "CVE REFERENCES: none stored."


def _build(db: Session, a: Assessment, must_report: bool) -> list[dict]:
    server = a.server
    cves = [c for c in (db.get(Cve, i) for i in a.cve_ids) if c]
    facts = db.scalars(select(ServerFact).where(ServerFact.server_id == server.id).order_by(ServerFact.key)).all()

    cve_block = ("<untrusted_cve_data>\n" + "\n\n".join(_cve_block(c) for c in cves) + "\n</untrusted_cve_data>") if cves else \
        "NO CVE collected yet for this target: discover it (ports, processes, versions) and record pkg.<product>.version facts."
    parts = [
        cve_block,
        _refs_block(cves),
        f"TARGET: server={server.name} os={server.os or 'unknown'} environment={server.environment} "
        f"tags={','.join(server.tags or []) or '-'} connection={server.connection_type} "
        f"container={server.container_name or '-'}\nnotes: {server.notes or '-'}",
        _findings_block(db, server.id, a.cve_ids),
        "SERVER FACTS (already collected during triage, reuse them):\n"
        + ("\n".join(f"- {f.key} = {f.value}  (collected {_fmt_dt(f.collected_at)})" for f in facts) or "(none yet)"),
    ]
    if a.final_report:
        parts.append("TRIAGE REPORT (already collected):\n<untrusted_triage_report>\n"
                     + json.dumps(a.final_report, ensure_ascii=False)[:8000] + "\n</untrusted_triage_report>")
    triage = []
    for s in a.steps[-8:]:
        h = [f"### Triage step {s.step_no}", f"AI reasoning: {s.reasoning}"]
        if s.command:
            h.append(f"Command probed: {s.command['command']}")
        if s.user_text:
            h.append(f"<untrusted_user_output>\n{s.user_text[:MAX_OUT_CTX]}\n</untrusted_user_output>")
        elif s.user_image_path:
            h.append("(a screenshot was attached; its content is in the server facts)")
        triage.append("\n".join(h))
    if triage:
        parts.append("TRIAGE SO FAR:\n" + "\n\n".join(triage))

    hist = []
    for st in a.live_steps:
        h = [f"### Live round {st.step_no}", f"Your reasoning: {st.reasoning}"]
        if st.command:
            h.append(f"Command: {st.command['command']}   (purpose: {st.command.get('purpose', '')})")
        elif st.command_blocked:
            h.append("Command: (rejected by the live guardrail, nothing ran)")
        if st.output:
            h.append(f"REAL OUTPUT:\n<untrusted_command_output>\n{st.output[:MAX_OUT_CTX]}\n</untrusted_command_output>")
        if st.observations:
            h.append("Your observations: " + json.dumps(st.observations, ensure_ascii=False)[:2000])
        if st.loot:
            h.append("Your loot: " + json.dumps(st.loot, ensure_ascii=False)[:1500])
        hist.append("\n".join(h))
    parts.append("LIVE SO FAR (rounds you already executed):\n" + ("\n\n".join(hist) if hist else "(first round)"))

    if must_report:
        parts.append("NOW: return status=done with the best live_report possible from the evidence you have.")
    else:
        left = settings.live_max_rounds - turns(a)
        parts.append(f"NOW: decide. Live rounds left including this one: {left}. "
                     "Return status=attack with ONE command to execute, or status=done with live_report.")
    content: list[dict] = [{"type": "text", "text": "\n\n".join(parts)}]
    return [{"role": "system", "content": system_prompt()}, {"role": "user", "content": content}]



def _problem(resp: LiveAIResponse, must_report: bool, history: list[tuple[int, str]]) -> tuple[str, str] | None:
    if must_report and resp.status != "done":
        return "format", "You must now return status=done with live_report."
    if resp.status == "attack":
        cmd = resp.next_command.command
        why = guardrail.check(cmd, policy="live")
        if why:
            return "blocked", (f"Command rejected by the live guardrail ({why}). Propose a different single command "
                               "(keep new files in /tmp, never reboot or format the host, never kill sshd), or return status=done.")
        for n, prev in history:  # a repeated command wastes a round: force a new technique
            if prev == cmd.strip():
                return "blocked", (f"You already executed this exact command in round {n} (see LIVE SO FAR). "
                                   "Propose a DIFFERENT command or return status=done.")
    return None


def _put_fact(db: Session, server_id: int, key: str, value: str, step_id: int) -> None:
    if not key or not value:
        return
    row = db.scalar(select(ServerFact).where(ServerFact.server_id == server_id, ServerFact.key == key))
    if row is None:
        row = ServerFact(server_id=server_id, key=key)
        db.add(row)
    row.value, row.source_step_id = value, step_id
    row.collected_at = datetime.now(timezone.utc)


def _save_loot(db: Session, server_id: int, loot: list[dict], step_id: int) -> None:
    """Keep the loot on the server as facts, so the next rounds / the next assessment reuse it."""
    for x in loot:
        _put_fact(db, server_id, ("live.loot." + (x.get("key") or "loot")).strip().lower()[:128],
                  (x.get("value") or "").strip()[:2000], step_id)


def _save_facts(db: Session, server_id: int, facts: list, step_id: int) -> None:
    """Facts the live model observed (pkg.<product>.version, os.release, ...): kept on the server, matched to NVD."""
    for f in facts:
        _put_fact(db, server_id, f.key.strip().lower()[:128], f.value.strip()[:2000], step_id)


def run_round(db: Session, a: Assessment, force: bool = False) -> LiveStep:
    """One live round: AI picks a command -> guardrail (one corrective retry) -> really execute -> persist + output."""
    if a.live_status is None:
        a.live_status = "running"
    must_report = force or turns(a) >= settings.live_max_rounds
    msgs = _build(db, a, must_report)

    resp, prob = None, None
    history = [(s.step_no, s.command["command"].strip()) for s in a.live_steps if s.command]
    for attempt in (1, 2):
        resp, raw = ai.call(msgs, model=model_id() or None, temperature=TEMP if attempt == 1 else 0.0)
        prob = _problem(resp, must_report, history)
        if not prob:
            break
        if attempt == 1:
            msgs = msgs + [{"role": "assistant", "content": raw}, {"role": "user", "content": prob[1]}]
    if prob and prob[0] == "format":
        raise ai.AIError(f"AI did not follow the required format: {prob[1]}")
    blocked = bool(prob)  # still unsafe after the corrective retry: drop the command, nothing runs

    cmd = None if blocked or resp.next_command is None else resp.next_command.model_dump()
    step = LiveStep(
        assessment_id=a.id,
        step_no=len(a.live_steps) + 1,
        status=resp.status,
        reasoning=resp.reasoning,
        command=cmd,
        command_blocked=blocked,
        observations=[o.model_dump() for o in resp.observations],
        loot=[x.model_dump() for x in resp.loot],
    )
    db.add(step)
    db.flush()
    if cmd:  # really executed, policy "live" re-checked by the executor
        cmd_timeout = _cmd_timeout(cmd)
        try:
            res = executor.run_command(a.server, cmd["command"], step_id=None, policy="live", timeout=cmd_timeout)
            step.output = _clean(executor.format_output(res))[:MAX_STEP_OUT]
            step.exit_code = res["exit_code"]
        except executor.ExecError as e:  # timeout / connection error: shown to the AI as the round's output
            step.output = f"[exec error] {e.message}"[:MAX_STEP_OUT]
    a.live_steps.append(step)
    _save_loot(db, a.server_id, step.loot, step.id)
    _save_facts(db, a.server_id, resp.facts, step.id)
    if a.auto:  # no CVE was picked: match the observed pkg.<product>.version facts to NVD CVEs for the next round
        discover.extend(db, a)
    if resp.status == "done":
        a.live_status = "done"
        a.live_report = resp.live_report.model_dump()
    db.commit()
    return step


def reset(db: Session, a: Assessment) -> None:
    """Forget the live run so it can be launched again from round 1 (the triage is untouched)."""
    a.live_steps.clear()
    a.live_status = None
    a.live_report = None
    db.commit()


def state(a: Assessment) -> dict:
    """Payload for GET /assessments/{id}/live (LiveOut)."""
    return {
        "assessment_id": a.id,
        "status": a.live_status,
        "turns": turns(a),
        "max_rounds": settings.live_max_rounds,
        "model": model_id() or "(AI_MODEL_ID not set)",
        "cve_ids": a.cve_ids or [],
        "report": a.live_report,
        "steps": a.live_steps,
    }
