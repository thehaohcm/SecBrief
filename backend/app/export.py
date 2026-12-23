"""Assessment export (Markdown / JSON). Reads the DB only: never calls the AI, never executes anything.

Security: every field is copied from an explicit WHITELIST. Server secrets (ssh_secret_encrypted, ssh_host_key,
has_secret, ssh_host, ssh_user) and notes are never read here. Do not replace build() with a model dump.
"""
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import refs
from .config import settings
from .models import Assessment, Cve, Finding, ServerFact

MAX_OUTPUT = 4000  # chars of output kept per step
MAX_DESC = 1500
REF_WARNING = "Reference only: VulnLoop did not download or run anything from these links. Unverified external PoC - inspect the source code manually before running it."
LIVE_WARNING = "REAL ATTACK: VulnLoop really executed these commands on the target. State changed and there is no rollback."
SHARE_WARNING = "Contains output you pasted from your servers and AI-generated text. Review and redact before sharing."


def safe_name(name: str) -> str:
    """ASCII [A-Za-z0-9_.-] only, so the Content-Disposition filename can never carry quotes, CR/LF or path parts."""
    s = re.sub(r"[^A-Za-z0-9_.-]", "_", name or "").lstrip(".")[:50]
    return s or "server"


def filename(a: Assessment, ext: str) -> str:
    return f"vulnloop-assessment-{int(a.id)}-{safe_name(a.server.name)}.{ext}"


def _iso(dt: datetime | None) -> str | None:
    return dt.astimezone(timezone.utc).isoformat() if dt else None


def _trunc(text: str | None, limit: int = MAX_OUTPUT) -> tuple[str | None, int]:
    """-> (text, chars_removed). The marker line is part of the text so both formats show it."""
    if not text:
        return None, 0
    if len(text) <= limit:
        return text, 0
    cut = len(text) - limit
    return f"{text[:limit]}\n[truncated {cut} chars]", cut


def build(db: Session, a: Assessment) -> dict:
    s = a.server
    server = {  # whitelist: nothing else from Server may be added without a security review
        "name": s.name, "environment": s.environment, "os": s.os or None,
        "connection_type": s.connection_type, "container_name": s.container_name or None,
    }
    cves = []
    for cid in a.cve_ids:
        c = db.get(Cve, cid)
        if not c:
            cves.append({"id": cid, "severity": "UNKNOWN"})
            continue
        desc, _ = _trunc(c.description, MAX_DESC)
        cves.append({"id": c.id, "severity": c.severity, "cvss_score": c.cvss_score, "known_exploited": c.known_exploited,
                     "vendor": c.vendor or None, "product": c.product or None, "description": desc})
    findings = [
        {"cve_id": f.cve_id, "pkg_name": f.pkg_name, "installed_version": f.installed_version or None,
         "fixed_version": f.fixed_version or None, "severity": f.severity, "target": f.target, "target_kind": f.target_kind}
        for f in db.scalars(select(Finding).where(Finding.server_id == a.server_id, Finding.cve_id.in_(a.cve_ids))
                            .order_by(Finding.cve_id, Finding.pkg_name))
    ]
    facts = [  # raw_output is deliberately not exported
        {"key": f.key, "value": f.value, "collected_at": _iso(f.collected_at)}
        for f in db.scalars(select(ServerFact).where(ServerFact.server_id == a.server_id).order_by(ServerFact.key))
    ]
    report = None
    if a.final_report:
        r = a.final_report
        report = {"verdict": r.get("verdict"), "per_cve": r.get("per_cve") or [], "risk_summary": r.get("risk_summary"),
                  "remediation_steps": r.get("remediation_steps") or []}
    references = [  # re-validated http(s)-only links; reference only, never fetched
        {"cve_id": r["cve_id"], "links": [{"url": x["url"], "label": x["label"], "tags": x["tags"], "kind": x["kind"], "exploit": x["exploit"]}
                                          for x in r["links"]]}
        for r in refs.for_assessment(db, a)
    ]
    steps = []
    for st in a.steps:
        out, cut = _trunc(st.user_text)
        steps.append({
            "step": st.step_no, "ai_status": st.ai_status, "reasoning": st.reasoning,
            "command": ({"purpose": st.command.get("purpose"), "command": st.command.get("command")} if st.command else None),
            "command_blocked": st.command_blocked, "user_output": out, "user_output_truncated_chars": cut,
            "screenshot_file": st.user_image_path, "extracted_facts": [{"key": f["key"], "value": f["value"]} for f in st.extracted_facts or []],
            "created_at": _iso(st.created_at),
        })



    live = None
    if a.live_status:  # only present once ENABLE_LIVE_EXEC really ran on this assessment
        lr = a.live_report or {}
        live_steps = []
        for st in a.live_steps:
            out, cut = _trunc(st.output)
            live_steps.append({
                "step": st.step_no, "status": st.status, "reasoning": st.reasoning,
                "command": ({k: st.command.get(k) for k in ("cve_id", "technique", "purpose", "command", "timeout_s")} if st.command else None),
                "command_blocked": st.command_blocked, "exit_code": st.exit_code,
                "output": out, "output_truncated_chars": cut,
                "observations": [{k: o.get(k) for k in ("cve_id", "technique", "evidence", "success", "note")}
                                 for o in (st.observations or []) if isinstance(o, dict)],
                "loot": [{k: x.get(k) for k in ("key", "value")} for x in (st.loot or []) if isinstance(x, dict)],
                "created_at": _iso(st.created_at),
            })
        live = {
            "status": a.live_status, "rounds": len(live_steps), "max_rounds": settings.live_max_rounds,
            "warning": LIVE_WARNING,
            "report": {
                "summary": lr.get("summary"), "risk": lr.get("risk"), "foothold": lr.get("foothold"),
                "privilege": lr.get("privilege"),
                "per_cve": [{k: x.get(k) for k in ("cve_id", "status", "note")}
                            for x in (lr.get("per_cve") or []) if isinstance(x, dict)],
                "exploited": [{k: x.get(k) for k in ("cve_id", "technique", "command", "evidence", "impact")}
                              for x in (lr.get("exploited") or []) if isinstance(x, dict)],
                "extra_findings": [{k: x.get(k) for k in ("title", "severity", "detail", "evidence")}
                                   for x in (lr.get("extra_findings") or []) if isinstance(x, dict)],
                "loot": [x for x in (lr.get("loot") or []) if isinstance(x, str)],
                "next_steps": [x for x in (lr.get("next_steps") or []) if isinstance(x, str)],
            } if a.live_report else None,
            "steps": live_steps,
        }
    return {
        "assessment": {
            "id": a.id, "status": "finished" if a.status == "reported" else "running", "verdict": a.verdict,
            "auto": bool(a.auto),
            "rounds": a.turn_count, "max_rounds": settings.max_turns, "created_at": _iso(a.created_at),
            "finished_at": _iso(a.finished_at), "exported_at": _iso(datetime.now(timezone.utc)),
            "note": None if a.final_report else "Assessment still running: no final report yet.",
            "warning": SHARE_WARNING,
        },
        "server": server, "cves": cves, "findings": findings, "final_report": report, "references": references,
        "references_note": REF_WARNING, "server_facts": facts, "steps": steps, "live": live,
    }


# ---------- Markdown ----------

def _fence(text: str, lang: str = "") -> str:
    """Code block whose fence is longer than any backtick run inside, so content can never close it early."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    f = "`" * max(3, longest + 1)
    return f"{f}{lang}\n{text}\n{f}"


def _txt(v) -> str:
    """Inline text outside a fence: one line, '<' escaped so no HTML/tag injection, markdown-significant start chars neutralised."""
    s = " ".join(str(v if v is not None else "").split()).replace("<", "&lt;")
    return re.sub(r"^([#>*+\-|=~`])", r"\\\1", s)


def _cell(v) -> str:
    s = str(v if v is not None else "").replace("\r", " ").replace("\n", " ").replace("<", "&lt;").replace("|", "\\|")
    return s.replace("`", "'")  # keep table cells free of code spans that could swallow a pipe


def _table(headers: list[str], rows: list[list]) -> str:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join(["---"] * len(headers)) + "|"]
    out += ["| " + " | ".join(_cell(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def _numbered(items: list) -> str:
    return "\n".join(f"{i}. {_txt(x)}" for i, x in enumerate(items, 1)) or "_none_"



def to_markdown(d: dict) -> str:
    a, s = d["assessment"], d["server"]
    o = [f"# VulnLoop assessment #{a['id']}", "", f"> {SHARE_WARNING}", "", "## Metadata", ""]
    o.append(_table(["Field", "Value"], [
        ["Assessment ID", a["id"]], ["Status", a["status"]], ["Verdict", a["verdict"] or "-"],
        ["Rounds", f"{a['rounds']}/{a['max_rounds']}"], ["Created", a["created_at"]], ["Finished", a["finished_at"] or "-"],
        ["Exported", a["exported_at"]],
    ]))
    if a["note"]:
        o += ["", f"**{a['note']}**"]
    o += ["", "## Server", "", _table(["Field", "Value"], [
        ["Name", s["name"]], ["Environment", s["environment"]], ["OS", s["os"] or "-"], ["Connection type", s["connection_type"]],
        *([["Container", s["container_name"]]] if s["container_name"] else []),
    ])]

    o += ["", "## CVEs", ""]
    for c in d["cves"]:
        head = f"### {_txt(c['id'])} - {c['severity']}" + (f" (CVSS {c['cvss_score']})" if c.get("cvss_score") is not None else "")
        o.append(head + (" - known exploited" if c.get("known_exploited") else ""))
        meta = " ".join(x for x in (c.get("vendor"), c.get("product")) if x)
        if meta:
            o.append(_txt(meta))
        if c.get("description"):
            o += ["", _fence(c["description"], "text")]
        o.append("")
    o += ["## Findings (Trivy)", ""]
    o.append(_table(["CVE", "Package", "Installed", "Fixed", "Severity", "Target", "Kind"], [
        [f["cve_id"], f["pkg_name"], f["installed_version"] or "?", f["fixed_version"] or "no fix", f["severity"], f["target"], f["target_kind"]]
        for f in d["findings"]]) if d["findings"] else "_No Trivy findings linked to these CVEs on this server._")

    o += ["", "## Final report", ""]
    r = d["final_report"]
    if not r:
        o.append("_No final report yet (assessment is still running)._")
    else:
        o += [f"**Verdict: {r['verdict']}**", ""]
        if r["per_cve"]:
            o += [_table(["CVE", "Verdict", "Note"], [[p.get("cve_id"), p.get("verdict"), p.get("note")] for p in r["per_cve"]]), ""]
        o += ["### Risk summary", "", _fence(r["risk_summary"] or "", "text"), "", "### Remediation", "", _numbered(r["remediation_steps"]), ""]



    lv = d.get("live")
    if lv:
        o += ["", "## Live attack (real commands)", "", f"> **{lv['warning']}**", "",
              f"**{_txt(lv['status'])}** - {lv['rounds']}/{lv['max_rounds']} rounds executed", ""]
        lr = lv["report"]
        if lr:
            o += [f"**Risk: {_txt(lr['risk'])}**", "", _fence(lr["summary"] or "", "text"), ""]
            if lr.get("per_cve"):
                o += [_table(["CVE", "Status", "Note"], [[x.get("cve_id"), x.get("status"), x.get("note")] for x in lr["per_cve"]]), ""]
            if lr["exploited"]:
                o += [_table(["CVE", "Technique", "Command", "Evidence", "Impact"],
                             [[x.get("cve_id"), x.get("technique"), x.get("command"), x.get("evidence"), x.get("impact")]
                              for x in lr["exploited"]]), ""]
            if lr.get("extra_findings"):
                o += ["### Other findings (not CVE)", "",
                      _table(["Severity", "Finding", "Detail", "Evidence"],
                             [[x.get("severity"), x.get("title"), x.get("detail"), x.get("evidence")]
                              for x in lr["extra_findings"]]), ""]
            if lr["foothold"]:
                o += [f"**Foothold:** {_txt(lr['foothold'])}", ""]
            if lr["privilege"]:
                o += [f"**Privilege:** {_txt(lr['privilege'])}", ""]
            if lr["loot"]:
                o += ["### Loot", "", _numbered(lr["loot"]), ""]
            if lr["next_steps"]:
                o += ["### Live next steps", "", _numbered(lr["next_steps"]), ""]
        else:
            o += ["_Live run still running: no report yet._", ""]
        for st in lv["steps"]:
            o += [f"### Live round {st['step']} - {st['status']}", "", _fence(st["reasoning"] or "", "text"), ""]
            if st["command"]:
                o += [f"**Executed** - {_txt(st['command']['technique'])}: {_txt(st['command']['purpose'])}", "",
                      _fence(st["command"]["command"] or "", "sh"), ""]
            elif st["command_blocked"]:
                o += ["_Command was blocked by the live guardrail (nothing ran)._", ""]
            if st["output"]:
                o += ["**Real output**", "", _fence(st["output"], "text"), ""]
            if st["observations"]:
                o += ["Observations: " + "; ".join(
                    _txt(f"{o_.get('cve_id')} {o_.get('technique')}: {o_.get('evidence')}".strip()) for o_ in st["observations"]), ""]
            if st["loot"]:
                o += ["Loot: " + ", ".join(_txt(f"{x.get('key')}={x.get('value')}") for x in st["loot"]), ""]

    o += ["", "## References & PoC Links (reference only)", "", f"> {d['references_note']}", ""]
    for r in d["references"]:
        o.append(f"### {_txt(r['cve_id'])}")
        for x in r["links"]:
            tags = f" [{', '.join(_txt(t) for t in x['tags'])}]" if x["tags"] else ""
            flag = " - **EXPLOIT / PoC: unverified, inspect manually**" if x["exploit"] else ""
            o.append(f"- {_txt(x['label'] or x['url'])}{tags}{flag}")
            o += ["", _fence(x["url"], "text"), ""]  # plain code block, not a clickable link: a report must not become a one-click launcher
    if not d["references"]:
        o.append("_none_")

    o += ["", "## Server facts", ""]
    o.append(_table(["Key", "Value", "Collected"], [[f["key"], f["value"], f["collected_at"]] for f in d["server_facts"]])
             if d["server_facts"] else "_No facts recorded._")

    o += ["", "## Investigation timeline", ""]
    for st in d["steps"]:
        o += [f"### Step {st['step']} - {st['ai_status']}", "", "**AI reasoning**", "", _fence(st["reasoning"] or "", "text"), ""]
        if st["command"]:
            o += [f"**Command requested** - {_txt(st['command']['purpose'])}", "", _fence(st["command"]["command"] or "", "sh"), ""]
        elif st["command_blocked"]:
            o += ["_Command was blocked by the safety guardrail._", ""]
        if st["user_output"]:
            o += ["**User output**", "", _fence(st["user_output"], "text"), ""]
        if st["screenshot_file"]:
            o += [f"Screenshot attached: {_txt(st['screenshot_file'])} (not embedded)", ""]
        if st["extracted_facts"]:
            o += ["Facts saved: " + ", ".join(_txt(f["key"]) for f in st["extracted_facts"]), ""]
    if not d["steps"]:
        o.append("_No steps._")
    return "\n".join(o).rstrip() + "\n"
