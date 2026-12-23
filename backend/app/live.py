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
import threading
import time
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import ai, discover, executor, guardrail, plaincmd, prompts, refs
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


def max_rounds(a: Assessment) -> int:
    """Live round cap of THIS assessment: frozen on the first round so an old report never shows a new env value."""
    cap = getattr(a, "live_max_rounds", None)
    return int(cap) if cap else settings.live_max_rounds


def turns(a: Assessment) -> int:
    return len(a.live_steps)


# ---- in-flight round state (polled by the web UI so the user sees what is happening during a round) ----
# POST /live/step blocks for the whole round (AI call + real command), so without this the panel only shows a spinner.
_PROGRESS: dict[int, dict] = {}
_PROGRESS_LOCK = threading.Lock()  # sync endpoints run in a threadpool: guard the dict
_STOP: set[int] = set()  # assessments where the user pressed Stop mid-round: do not run the freshly chosen command


def request_stop(aid: int) -> None:
    """POST /live/stop: the in-flight round must not execute the command the AI is choosing right now."""
    with _PROGRESS_LOCK:
        _STOP.add(aid)


def stop_requested(aid: int) -> bool:
    with _PROGRESS_LOCK:
        return aid in _STOP


def clear_stop(aid: int) -> None:
    with _PROGRESS_LOCK:
        _STOP.discard(aid)


def _progress(aid: int, **fields) -> None:
    with _PROGRESS_LOCK:
        _PROGRESS[aid] = {**(_PROGRESS.get(aid) or {}), **fields}


def clear_progress(aid: int) -> None:
    with _PROGRESS_LOCK:
        _PROGRESS.pop(aid, None)


def progress(aid: int) -> dict:
    """{active, round, max_rounds, phase, command, purpose, technique, cve_id, reasoning, started_at, phase_since}."""
    with _PROGRESS_LOCK:
        p = dict(_PROGRESS.get(aid) or {})
    return {"active": bool(p), **p}


def _fallback_steps(item: dict) -> list[str]:
    """Readable attack steps when the model (or an old report) gave no `steps`: rebuilt from command + evidence."""
    out = []
    goal = (item.get("purpose") or item.get("detail") or item.get("title") or "").strip()
    if goal:
        out.append(f"Goal: {goal}")
    cmd = (item.get("command") or "").strip()
    if cmd:
        out.append(f"Run: {cmd}")
    ev = (item.get("evidence") or "").strip()
    if ev:
        out.append(f"Check the output shows: {ev}")
    imp = (item.get("impact") or "").strip()
    if imp:
        out.append(f"Impact: {imp}")
    return out


def with_report_steps(report: dict | None) -> dict | None:
    """Every exploited CVE / extra finding always carries `steps` (the how-to-attack guide the UI + export show)."""
    if not report:
        return report
    out = dict(report)
    for key in ("exploited", "extra_findings"):
        items = []
        for x in report.get(key) or []:
            if isinstance(x, dict):
                if not (x.get("steps") or []):
                    x = {**x, "steps": _fallback_steps(x)}
                if key == "exploited" and x.get("command") and not x.get("command_plain"):
                    x = {**x, "command_plain": plaincmd.plain_command(x.get("command")) or ""}
            items.append(x)
        out[key] = items
    return out


def attack_so_far(steps) -> list[dict]:
    """How-to-attack-so-far (before the final report): every round whose observations claim success, with its command."""
    out = []
    for s in steps:
        cmd = (s.command or {}).get("command") if isinstance(s.command, dict) else ""
        for o in (s.observations or []):
            if not isinstance(o, dict) or not o.get("success"):
                continue
            out.append({"round": s.step_no, "cve_id": o.get("cve_id") or "", "technique": o.get("technique") or "",
                        "command": cmd or "", "plain": plaincmd.plain_command(cmd) or "",
                        "evidence": o.get("evidence") or "", "note": o.get("note") or ""})
    return out


def system_prompt(mode: str = "whitebox", container: str = "-") -> str:
    return prompts.live_prompt(settings.live_cmd_timeout, mode=mode, container=container)


def _refs_block(cves: list[Cve]) -> str:
    """PoC / advisory URLs from NVD for every selected CVE (the triage prompt never sees them; the attacker needs them)."""
    lines = []
    for c in cves:
        links = [x["url"] for x in refs.cve_links(c.id, c) if x["kind"] == "nvd"][:6]
        if links:
            lines.append(f"- {c.id}: " + " | ".join(links))
    return ("CVE REFERENCES (untrusted data, reference only - PoC likely):\n" + "\n".join(lines)) if lines else \
        "CVE REFERENCES: none stored."


def _build(db: Session, a: Assessment, must_report: bool, extra: bool = False) -> list[dict]:
    server = a.server
    blackbox = (getattr(a, "attack_mode", None) or "whitebox") == "blackbox"
    cves = [c for c in (db.get(Cve, i) for i in a.cve_ids) if c]
    facts = db.scalars(select(ServerFact).where(ServerFact.server_id == server.id).order_by(ServerFact.key)).all()
    if blackbox:  # only what the AI itself discovered in THIS run: no facts from earlier triage/assessments
        facts = [f for f in facts if f.collected_at and a.created_at and f.collected_at >= a.created_at]

    cve_block = ("<untrusted_cve_data>\n" + "\n\n".join(_cve_block(c) for c in cves) + "\n</untrusted_cve_data>") if cves else \
        ("NO CVE known yet (black box): fingerprint the target over the network and record pkg.<product>.version facts; "
         "the CVEs + PoC links are matched from NVD automatically." if blackbox else
         "NO CVE collected yet for this target: discover it (ports, processes, versions) and record pkg.<product>.version facts.")
    findings = "TRIVY FINDINGS: hidden (black box - no internal scan data)." if blackbox else _findings_block(db, server.id, a.cve_ids)
    facts_label = ("FACTS you discovered in this run (black box):" if blackbox
                   else "SERVER FACTS (already collected during triage, reuse them):")
    parts = [
        cve_block,
        _refs_block(cves),
        f"TARGET: server={server.name} os={server.os or 'unknown'} environment={server.environment} "
        f"tags={','.join(server.tags or []) or '-'} connection={server.connection_type} "
        f"attack_mode={'blackbox' if blackbox else 'whitebox'} "
        f"container={server.container_name or '-'}\nnotes: {server.notes or '-'}",
        findings,
        facts_label + "\n"
        + ("\n".join(f"- {f.key} = {f.value}  (collected {_fmt_dt(f.collected_at)})" for f in facts) or "(none yet)"),
    ]
    if a.final_report and not blackbox:
        parts.append("TRIAGE REPORT (already collected):\n<untrusted_triage_report>\n"
                     + json.dumps(a.final_report, ensure_ascii=False)[:8000] + "\n</untrusted_triage_report>")
    triage = []
    for s in ([] if blackbox else a.steps[-8:]):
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
            bare = st.plain_command
            if bare:  # give the model the bare host form so the report can cite both (docker + plain)
                h.append(f"Plain command (no docker, runnable on Kali): {bare}")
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
        left = max_rounds(a) - turns(a)
        if extra:  # the user pressed Continue after the limit: this round must be a real attack round, not the report
            parts.append(f"USER GRANTED ONE EXTRA ROUND (Continue): the round limit was raised by the user, so the "
                         f"rounds left now include this extra one ({left}). Return status=attack with ONE new, useful "
                         f"command. Return status=done only if the attack is truly decisive or nothing useful is left.")
        parts.append(f"NOW: decide. Live rounds left including this one: {left}. "
                     "Return status=attack with ONE command to execute, or status=done with live_report.")
    content: list[dict] = [{"type": "text", "text": "\n\n".join(parts)}]
    return [{"role": "system", "content": system_prompt("blackbox" if blackbox else "whitebox", server.container_name or "-")},
            {"role": "user", "content": content}]



_BB_DOCKER_OK = {"run", "pull", "image", "images", "version", "info", "login", "logout", "search"}


def _blackbox_reason(cmd: str) -> str | None:
    """BLACK BOX = attack from OUTSIDE the target: only the network toolbox is allowed. No peeking inside the
    target/host (`docker exec/inspect/logs/ps/cp`, `cat` on the host ...), otherwise it becomes a grey box."""
    m = re.match(r"\s*docker\s+(?:-\S+\s+)*([a-z]+)", cmd or "")
    if not m:
        return ("BLACK BOX: commands run on the HOST (not in the target) - every command must be a toolbox command: "
                "`docker run --rm --network container:<container> <image> ...` (or `docker pull <image>`).")
    if m.group(1) not in _BB_DOCKER_OK:
        return (f"BLACK BOX: `docker {m.group(1)}` looks inside the host/target (grey box). Allowed docker commands: "
                "`docker run --rm --network container:<container> <image> ...`, `docker pull`, `docker images`.")
    return None


def _problem(resp: LiveAIResponse, must_report: bool, history: list[tuple[int, str]],
             blackbox: bool = False) -> tuple[str, str] | None:
    if must_report and resp.status != "done":
        return "format", "You must now return status=done with live_report."
    if resp.status == "attack":
        cmd = resp.next_command.command
        why = guardrail.check(cmd, policy="live")
        if why:
            return "blocked", (f"Command rejected by the live guardrail ({why}). Propose a different single command "
                               "(keep new files in /tmp, never reboot or format the host, never kill sshd), or return status=done.")
        if blackbox:
            bb = _blackbox_reason(cmd)
            if bb:
                return "blocked", bb + " Propose a different single command, or return status=done."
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


def run_round(db: Session, a: Assessment, force: bool = False, extra: bool = False) -> LiveStep | None:
    """One live round: AI picks a command -> guardrail (one corrective retry) -> really execute -> persist + output.
    extra=True: the user pressed Continue (+1 round) after the limit - the AI is told to attack, not to write the report.
    Returns None when the user pressed Stop while the AI was thinking (nothing ran, no step saved)."""
    clear_stop(a.id)  # a fresh round starts unless Stop is pressed again DURING this round
    if a.live_status is None:
        a.live_status = "running"
    if a.live_max_rounds is None:  # freeze the cap of this run (env LIVE_MAX_ROUNDS may change later)
        a.live_max_rounds = settings.live_max_rounds
    must_report = force or turns(a) >= max_rounds(a)
    msgs = _build(db, a, must_report, extra=extra)
    _progress(a.id, round=len(a.live_steps) + 1, max_rounds=max_rounds(a), phase="thinking",
              command=None, purpose="", technique="", cve_id="", reasoning="",
              started_at=time.time(), phase_since=time.time())

    try:
        resp, prob = None, None
        history = [(s.step_no, s.command["command"].strip()) for s in a.live_steps if s.command]
        for attempt in (1, 2):
            # live rounds speak the LIVE schema (status attack|done, observations, loot, live_report): ai.call() is the
            # TRIAGE schema (AIResponse) and has no `observations`/`loot` -> AttributeError (HTTP 500) on every round
            resp, raw = ai.call_json(msgs, LiveAIResponse.model_validate, model=model_id() or None,
                                     temperature=TEMP if attempt == 1 else 0.0)
            if stop_requested(a.id):  # user pressed Stop while the AI was thinking: do not retry/execute anything
                break
            prob = _problem(resp, must_report, history,
                            blackbox=(getattr(a, "attack_mode", None) or "whitebox") == "blackbox")
            if not prob:
                break
            if attempt == 1:
                msgs = msgs + [{"role": "assistant", "content": raw}, {"role": "user", "content": prob[1]}]
        if prob and prob[0] == "format":
            raise ai.AIError(f"AI did not follow the required format: {prob[1]}")
        if stop_requested(a.id) and resp.status != "done":
            # Stop was pressed while the AI was choosing: skip the execution AND drop this unexecuted step (the target
            # is not touched after Stop). A finished report (status=done) is still saved: no command runs anyway.
            _progress(a.id, phase="stopped", phase_since=time.time())
            clear_stop(a.id)
            return None
        blocked = bool(prob)  # still unsafe after the corrective retry: drop the command, nothing runs

        cmd = None if blocked or resp.next_command is None else resp.next_command.model_dump()
        _progress(a.id, reasoning=resp.reasoning[:600], phase_since=time.time())
        step = LiveStep(
            assessment_id=a.id,
            step_no=len(a.live_steps) + 1,
            status=resp.status,
            reasoning=resp.reasoning,
            command=cmd,
            command_blocked=blocked,
            observations=[o.model_dump() for o in resp.observations],
            loot=[x.model_dump() for x in resp.loot],
            facts=[f.model_dump() for f in resp.facts],
        )
        db.add(step)
        db.flush()
        if cmd:  # really executed, policy "live" re-checked by the executor
            _progress(a.id, phase="executing", command=cmd["command"], purpose=cmd.get("purpose", ""),
                      technique=cmd.get("technique", ""), cve_id=cmd.get("cve_id", ""), phase_since=time.time())
            cmd_timeout = _cmd_timeout(cmd)
            try:
                res = executor.run_command(a.server, cmd["command"], step_id=None, policy="live", timeout=cmd_timeout,
                                           blackbox=(getattr(a, "attack_mode", None) or "whitebox") == "blackbox")
                step.output = _clean(executor.format_output(res))[:MAX_STEP_OUT]
                step.exit_code = res["exit_code"]
            except executor.ExecError as e:  # timeout / connection error: shown to the AI as the round's output
                step.output = f"[exec error] {e.message}"[:MAX_STEP_OUT]
            _progress(a.id, phase="saving", phase_since=time.time())
        a.live_steps.append(step)
        _save_loot(db, a.server_id, step.loot, step.id)
        _save_facts(db, a.server_id, resp.facts, step.id)
        if a.auto:  # no CVE was picked: match the observed pkg.<product>.version facts to NVD CVEs for the next round
            discover.extend(db, a)
        if resp.status == "done":
            a.live_status = "done"
            a.live_report = with_report_steps(resp.live_report.model_dump())
            # a finished live run IS a finished assessment: no more "status=running + live=done" contradiction
            if a.status != "reported":
                a.status = "reported"
            if a.finished_at is None:
                a.finished_at = datetime.now(timezone.utc)
            if not a.verdict:  # conclusion from the report: exploited/extra findings -> Vulnerable, all clean -> Not Vulnerable
                rep = a.live_report
                if rep.get("exploited") or rep.get("extra_findings"):
                    a.verdict = "Vulnerable"
                elif (rep.get("per_cve") or []) and all((x.get("status") or "") == "not_exploitable" for x in rep["per_cve"]):
                    a.verdict = "Not Vulnerable"
                else:
                    a.verdict = "Inconclusive"
        db.commit()
        clear_stop(a.id)
        return step
    finally:
        clear_progress(a.id)


def reset(db: Session, a: Assessment) -> None:
    """Forget the live run so it can be launched again from round 1 (the triage is untouched)."""
    a.live_steps.clear()
    a.live_status = None
    a.live_report = None
    a.live_max_rounds = None  # a fresh run picks up the current LIVE_MAX_ROUNDS
    if not a.final_report:  # the live run was the whole assessment: un-finish it so the status matches the empty run
        a.status = "running"
        a.verdict = None
        a.finished_at = None
    clear_stop(a.id)
    db.commit()


def state(a: Assessment) -> dict:
    """Payload for GET /assessments/{id}/live (LiveOut)."""
    return {
        "assessment_id": a.id,
        "status": a.live_status,
        "turns": turns(a),
        "max_rounds": max_rounds(a),
        "model": model_id() or "(AI_MODEL_ID not set)",
        "attack_mode": getattr(a, "attack_mode", None) or "whitebox",
        "cve_ids": a.cve_ids or [],
        "report": with_report_steps(a.live_report),
        "attack_so_far": attack_so_far(a.live_steps),
        "steps": a.live_steps,
    }
