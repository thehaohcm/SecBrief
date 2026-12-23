"""Assessment export (Markdown / JSON). Reads the DB only: never calls the AI, never executes anything.

Security: every field is copied from an explicit WHITELIST. Server secrets (ssh_secret_encrypted, ssh_host_key,
has_secret, ssh_host, ssh_user) and notes are never read here. Do not replace build() with a model dump.
"""
import html
import io
import re
import zipfile
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import plaincmd, refs
from .config import settings
from .live import attack_so_far, with_report_steps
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


def filename(a: Assessment, ext: str, lang: str = "en") -> str:
    """`vulnloop-assessment-<id>-<server>[-vi]-<yyyy-mm-dd>.<ext>` (date = UTC assessment date; `-vi` for Vietnamese)."""
    dt = getattr(a, "created_at", None)
    if dt is None:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    day = dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
    tag = "-vi" if lang == "vi" else ""
    return f"vulnloop-assessment-{int(a.id)}-{safe_name(a.server.name)}{tag}-{day}.{ext}"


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


def _kev(c: Cve | None) -> str:
    """Known exploited: Yes / No / Unknown (Unknown = this CVE was never checked against a KEV source)."""
    if c is None:
        return "Unknown"
    if c.known_exploited:
        return "Yes"
    if (c.raw or {}).get("nvd") or (c.source == "cisa" and c.raw):
        return "No"
    return "Unknown"


_RES_STATUS = {
    "exploited": "confirmed", "confirmed": "confirmed",
    "not_exploitable": "not affected", "not_affected": "not affected", "not affected": "not affected",
    "not_reached": "insufficient evidence", "insufficient_evidence": "insufficient evidence",
}
VERDICTS = ("Vulnerable", "Not Vulnerable", "Inconclusive")


def _res_status(raw: str | None) -> str:
    return _RES_STATUS.get((raw or "").strip().lower().replace("-", " ").replace(" ", "_"), "not assessed")


def _triage_status(v: str | None) -> str:
    s = (v or "").strip().lower().replace("-", " ")
    if not s:
        return "not assessed"
    if "not" in s and "vuln" in s:
        return "not affected"
    if "vuln" in s or s == "confirmed":
        return "confirmed"
    return "insufficient evidence"


def _target_url(a: Assessment) -> str | None:
    """The `target URL: ...` line Real Attack writes into the server notes (only that line is read: notes stay private)."""
    for ln in (getattr(a.server, "notes", None) or "").splitlines():
        if ln.strip().lower().startswith("target url:"):
            return ln.split(":", 1)[1].strip().split(" ")[0][:300] or None
    return None


def _services(rows: list[tuple[str, str, datetime | None]], live_since: datetime | None) -> list[dict]:
    """Target profile from the recorded facts (services / ports / versions / OS) + how trustworthy each one is."""
    out = []
    for key, value, dt in rows:
        if not (key or "").lower().startswith(("svc.", "port.", "pkg.", "os.", "service.", "host.")):
            continue
        observed = bool(live_since and dt and dt >= live_since)
        out.append({"key": key, "value": value,
                    "confidence": "observed in the live run" if observed else "reported / collected earlier (not re-verified)",
                    "collected_at": _iso(dt)})
    return out


_KEV_TEXT = {"Yes": "Yes (in KEV)", "No": "No (not in KEV/NVD data at export)", "Unknown": "Unknown (not checked)"}


def _kev_text(k: str | None) -> str:
    return _KEV_TEXT.get(k or "Unknown", _KEV_TEXT["Unknown"])


def _blank(cid: str) -> dict:
    return {"cve_id": cid, "severity": None, "cvss_score": None, "kev": "Unknown", "product": None,
            "status": "not assessed", "reachable": "unknown", "basis": "", "reason": "", "source": ""}


_STATUS_ORDER = {"confirmed": 0, "insufficient evidence": 1, "not affected": 2, "not assessed": 3}


def _reachable(status: str) -> str:
    """Sortable/filterable reachability: a proven exploit is reachable, not affected means the path cannot be reached."""
    return {"confirmed": "yes", "not affected": "no"}.get(status, "unknown")


def _results(cves: list[dict], final_report: dict | None, live_report: dict | None) -> list[dict]:
    """One row per CVE in scope with an explicit status: confirmed / not affected / insufficient evidence / not assessed.
    Sorted by reachability: confirmed -> insufficient evidence -> not affected -> not assessed (worst CVSS first)."""
    rows: dict[str, dict] = {c["id"]: {**_blank(c["id"]), "severity": c.get("severity"), "cvss_score": c.get("cvss_score"),
                                       "kev": c.get("kev"),
                                       "product": " ".join(x for x in (c.get("vendor"), c.get("product")) if x) or None}
                             for c in cves}
    if final_report:  # triage verdicts first (live evidence can upgrade them below)
        for p in final_report.get("per_cve") or []:
            cid = p.get("cve_id") or ""
            r = rows.setdefault(cid, _blank(cid))
            r.update(status=_triage_status(p.get("verdict")), reason=p.get("note") or "", source="triage", basis="triage verdict")
    if live_report:
        for p in live_report.get("per_cve") or []:
            cid = p.get("cve_id") or ""
            raw = (p.get("status") or "").strip().lower()
            r = rows.setdefault(cid, _blank(cid))
            r.update(status=_res_status(p.get("status")), reason=p.get("note") or "", source="live attack",
                     basis="config-derived (not a black-box absence proof)" if raw == "not_exploitable" else
                           "live proof" if raw == "exploited" else
                           "attempted / planned, no proof" if raw == "not_reached" else "live attack")
        for x in live_report.get("exploited") or []:
            cid = x.get("cve_id") or ""
            if not cid:
                continue
            r = rows.setdefault(cid, _blank(cid))
            r.update(status="confirmed", reason=x.get("impact") or x.get("evidence") or r["reason"], source="live attack",
                     basis="live proof")
    for r in rows.values():
        if r["status"] == "not assessed" and not r["reason"]:
            r["reason"] = "no verdict recorded (not reached / not tested)" if (final_report or live_report) else "not tested yet"
        r["reachable"] = _reachable(r["status"])
    return sorted(rows.values(), key=lambda r: (_STATUS_ORDER.get(r["status"], 9), -(r.get("cvss_score") or 0), r["cve_id"]))


def _verdict(a: Assessment, results: list[dict], final_report: dict | None, live_report: dict | None) -> str | None:
    if a.verdict:
        return a.verdict
    if live_report and (live_report.get("exploited") or live_report.get("extra_findings")):
        return "Vulnerable"
    sts = [r["status"] for r in results]
    if live_report:
        if any(s == "confirmed" for s in sts):
            return "Vulnerable"
        if sts and all(s == "not affected" for s in sts):
            return "Not Vulnerable"
        return "Inconclusive"
    if final_report:
        return final_report.get("verdict")
    return None


def _remediation(findings: list[dict], final_report: dict | None, live_report: dict | None) -> list[str]:
    out: list[str] = []
    if final_report and final_report.get("remediation_steps"):
        out += [str(x) for x in final_report["remediation_steps"]]
    else:
        for f in findings:
            fixed = f.get("fixed_version")
            out.append(f"Upgrade {f['pkg_name']} from {f.get('installed_version') or '?'} to {fixed} (fixes {f['cve_id']})" if fixed
                       else f"No fixed version published for {f['pkg_name']} ({f.get('installed_version') or '?'}) - see {f['cve_id']}")
        for x in (live_report or {}).get("exploited") or []:
            cid = x.get("cve_id") or x.get("technique") or "the finding"
            if not any(cid in y for y in out):
                out.append(f"Patch/upgrade the affected component for {cid} or apply the mitigation in its advisory (see References)")
        for x in (live_report or {}).get("extra_findings") or []:
            out.append(f"Fix '{x.get('title') or 'finding'}' ({x.get('severity') or '?'}): {str(x.get('detail') or '')[:160]}")
        for x in (live_report or {}).get("next_steps") or []:
            out.append(str(x))
    return list(dict.fromkeys(x.strip() for x in out if x and x.strip()))[:15]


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
            cves.append({"id": cid, "severity": "UNKNOWN", "kev": "Unknown", "known_exploited": False})
            continue
        desc, _ = _trunc(c.description, MAX_DESC)
        cves.append({"id": c.id, "severity": c.severity, "cvss_score": c.cvss_score, "known_exploited": c.known_exploited,
                     "kev": _kev(c), "vendor": c.vendor or None, "product": c.product or None, "description": desc})
    findings = [  # every Trivy finding recorded for this server (Trivy runs on demand / at Real Attack start)
        {"cve_id": f.cve_id, "pkg_name": f.pkg_name, "installed_version": f.installed_version or None,
         "fixed_version": f.fixed_version or None, "severity": f.severity, "target": f.target, "target_kind": f.target_kind}
        for f in db.scalars(select(Finding).where(Finding.server_id == a.server_id)
                            .order_by(Finding.cve_id, Finding.pkg_name))
    ]
    blackbox = (getattr(a, "attack_mode", None) or "whitebox") == "blackbox"
    fq = select(ServerFact).where(ServerFact.server_id == a.server_id)
    if blackbox:  # black box report: only the facts the attack itself observed (no triage knowledge from the past)
        fq = fq.where(ServerFact.collected_at >= a.created_at)
    facts = [  # raw_output is deliberately not exported
        {"key": f.key, "value": f.value, "collected_at": _iso(f.collected_at)}
        for f in db.scalars(fq.order_by(ServerFact.key))
    ]
    fact_rows = [(r.key, r.value, r.collected_at) for r in db.scalars(fq.order_by(ServerFact.key))]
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
        lr = with_report_steps(a.live_report or {})
        live_steps = []
        for st in a.live_steps:
            out, cut = _trunc(st.output)
            live_steps.append({
                "step": st.step_no, "status": st.status, "reasoning": st.reasoning,
                "command": ({k: st.command.get(k) for k in ("cve_id", "technique", "purpose", "command", "timeout_s")} if st.command else None),
                "plain": plaincmd.plain_command(st.command.get("command")) if st.command else None,
                "command_blocked": st.command_blocked, "exit_code": st.exit_code,
                "output": out, "output_truncated_chars": cut,
                "observations": [{k: o.get(k) for k in ("cve_id", "technique", "evidence", "success", "note")}
                                 for o in (st.observations or []) if isinstance(o, dict)],
                "loot": [{k: x.get(k) for k in ("key", "value")} for x in (st.loot or []) if isinstance(x, dict)],
                "facts": [{k: x.get(k) for k in ("key", "value")} for x in (st.facts or []) if isinstance(x, dict)],
                "created_at": _iso(st.created_at),
            })
        live = {
            "status": a.live_status, "rounds": len(live_steps),
            # old rows have no frozen cap: never show fewer rounds than really happened (25/10 looks broken)
            "max_rounds": max(getattr(a, "live_max_rounds", None) or settings.live_max_rounds, len(live_steps)),
            "warning": LIVE_WARNING,
            "report": {
                "summary": lr.get("summary"), "risk": lr.get("risk"), "foothold": lr.get("foothold"),
                "privilege": lr.get("privilege"),
                "per_cve": [{k: x.get(k) for k in ("cve_id", "status", "note")}
                            for x in (lr.get("per_cve") or []) if isinstance(x, dict)],
                "exploited": [{k: x.get(k) for k in ("cve_id", "technique", "command", "command_plain", "evidence", "impact", "steps")}
                              for x in (lr.get("exploited") or []) if isinstance(x, dict)],
                "extra_findings": [{k: x.get(k) for k in ("title", "severity", "detail", "evidence", "cwe", "cvss", "steps")}
                                   for x in (lr.get("extra_findings") or []) if isinstance(x, dict)],
                "loot": [x for x in (lr.get("loot") or []) if isinstance(x, str)],
                "next_steps": [x for x in (lr.get("next_steps") or []) if isinstance(x, str)],
            } if a.live_report else None,
            "attack_so_far": attack_so_far(a.live_steps),
            "steps": live_steps,
        }
    lrep = live.get("report") if live else None
    results = _results(cves, report, lrep)
    counts = {k: sum(1 for r in results if r["status"] == k)
              for k in ("confirmed", "not affected", "insufficient evidence", "not assessed")}
    verdict = _verdict(a, results, report, lrep)
    remediation = _remediation(findings, report, lrep)
    live_done = a.live_status == "done"
    finished = a.status == "reported" or live_done  # a finished live attack IS a finished assessment
    draft = (not finished) or a.live_status == "running"
    if report:
        triage = {"status": "done", "note": None}
    elif live and a.turn_count == 0:
        triage = {"status": "skipped", "note": "Triage skipped (Real Attack: live-only run - the live attack did all rounds)."}
    elif a.turn_count > 0:
        triage = {"status": "in progress", "note": "Triage started but no triage report yet."}
    else:
        triage = {"status": "not started", "note": "Triage not started: no rounds yet."}
    os_text = server["os"] or next((f["value"] for f in facts if f["key"].lower().startswith("os.")), None)
    key_findings = ([f"{x.get('cve_id') or x.get('technique')}: {x.get('impact') or x.get('evidence') or ''}"[:240]
                     for x in (lrep or {}).get("exploited") or []]
                    + [f"{x.get('title')} ({x.get('severity')})" for x in (lrep or {}).get("extra_findings") or []])
    risk = (lrep or {}).get("risk")
    n_exploited = sum(1 for r in results if r["status"] == "confirmed")
    extra = (lrep or {}).get("extra_findings") or []
    extra_worst = next((s for s in ("Critical", "High", "Medium", "Low")
                        if any((x.get("severity") or "").lower() == s.lower() for x in extra)), None)
    # explicit conclusion + why the run stopped (a report must never look like it just stopped halfway)
    if live:
        if lrep and (lrep.get("exploited") or extra):
            conclusion = "EXPLOITED" if lrep.get("exploited") else "MISCONFIG_CONFIRMED"
        elif lrep:
            conclusion = "NO_PROOF"
        else:
            conclusion = "INCONCLUSIVE"
        rounds_done = len(live.get("steps") or [])
        if a.live_status == "running":
            stop_reason = "in_progress"
        elif lrep and (lrep.get("exploited") or extra) and rounds_done < live["max_rounds"]:
            stop_reason = "decisive_proof"
        elif rounds_done >= live["max_rounds"]:
            stop_reason = "budget_reached"
        else:
            stop_reason = "no_proof"
    else:
        conclusion = {"Vulnerable": "EXPLOITED", "Not Vulnerable": "NO_PROOF"}.get(verdict or "", "INCONCLUSIVE")
        stop_reason = "triage_report" if report else ("in_progress" if a.status == "running" else "not_started")
    summary = {"verdict": verdict, "conclusion": conclusion, "stop_reason": stop_reason, "risk": risk, "draft": draft,
               "counts": counts, "cve_exploited": {"exploited": n_exploited, "in_scope": len(results)},
               "extra_findings": {"count": len(extra), "worst": extra_worst},
               "text": (lrep or {}).get("summary") or (report or {}).get("risk_summary") or None,
               "key_findings": key_findings, "top_remediation": remediation[:3]}
    return {
        "schema_version": 1,
        "assessment": {
            "id": a.id, "status": "finished" if finished else "running", "verdict": verdict,
            "conclusion": conclusion, "stop_reason": stop_reason,
            "auto": bool(a.auto), "attack_mode": "blackbox" if blackbox else "whitebox",
            "rounds": a.turn_count, "max_rounds": settings.max_turns, "created_at": _iso(a.created_at),
            "finished_at": _iso(a.finished_at), "exported_at": _iso(datetime.now(timezone.utc)),
            "draft": draft, "triage": triage, "risk": risk,
            "note": (None if a.final_report else
                     "Live attack finished (real attack): no triage report - see the live report." if live_done else
                     "Assessment still running: no final report yet."),
            "warning": SHARE_WARNING,
        },
        "server": server, "cves": cves, "findings": findings, "final_report": report, "references": references,
        "references_note": REF_WARNING, "server_facts": facts, "steps": steps, "live": live,
        "summary": summary, "results": results, "remediation": remediation,
        "services": _services(fact_rows, a.created_at if live else None),
        "target": {"url": _target_url(a), "os": os_text},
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


# ---------- Word (.doc = HTML that Word/WPS/LibreOffice open natively) ----------

def _h(v) -> str:
    """HTML-escaped text: every value goes through this (AI/command output is untrusted)."""
    return html.escape(str(v if v is not None else ""), quote=True)


def _htable(headers: list[str], rows: list[list]) -> str:
    th = "".join(f"<th align='left'>{_h(x)}</th>" for x in headers)
    trs = "".join("<tr>" + "".join(f"<td>{_h(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table border='1' cellspacing='0' cellpadding='4'><tr>{th}</tr>{trs}</table>"


def _hlist(items: list) -> str:
    return "<ol>" + "".join(f"<li>{_h(x)}</li>" for x in items) + "</ol>" if items else "<p><i>none</i></p>"


# ---------- one report model -> Markdown / HTML (.doc) / DOCX ----------

def _blocks_head(d: dict) -> list[tuple]:
    """Report layout: executive summary -> scope -> results -> evidence -> remediation -> CVE details -> appendix."""
    a, srv, sm = d["assessment"], d["server"], d.get("summary") or {}
    lv, r, tri = d.get("live"), d.get("final_report"), a.get("triage") or {}
    b: list[tuple] = []
    title = f"VulnLoop assessment #{a['id']} on {srv['name']}" + (" — DRAFT" if a.get("draft") else "")
    b += [("h1", title), ("quote", a["warning"])]

    # 1) Executive summary (half page first)
    cnt = sm.get("counts") or {}
    rounds = f"triage {a['rounds']}/{a['max_rounds']}" + \
        (f"; live {lv['rounds']}/{lv['max_rounds']} ({lv.get('status')})" if lv else "")
    ce, ex = sm.get("cve_exploited") or {}, sm.get("extra_findings") or {}
    b += [("h2", "Executive summary"),
          ("table", ["Field", "Value"], [
              ["Verdict", sm.get("verdict") or a.get("verdict") or "in progress — no conclusion yet"],
              ["Conclusion", sm.get("conclusion") or a.get("conclusion") or "—"],
              ["Stop reason", sm.get("stop_reason") or a.get("stop_reason") or "—"],
              ["Draft", "YES — the run is not finished" if a.get("draft") else "no (final report)"],
              ["Status", a["status"]],
              ["Risk", sm.get("risk") or "—"],
              ["Attack mode", a.get("attack_mode") or "whitebox"],
              ["Triage", tri.get("status") or "—"],
              ["Rounds", rounds],
              ["CVEs exploited / in scope", f"{ce.get('exploited', 0)}/{ce.get('in_scope', 0)}"],
              ["Non-CVE findings", f"{ex.get('count', 0)}" + (f" (worst: {ex.get('worst')})" if ex.get("worst") else "")],
              ["CVEs: confirmed / not affected / insufficient evidence / not assessed",
               f"{cnt.get('confirmed', 0)} / {cnt.get('not affected', 0)} / {cnt.get('insufficient evidence', 0)} / {cnt.get('not assessed', 0)}"],
          ])]
    if tri.get("note"):
        b.append(("p", f"Note: {tri['note']}"))
    if sm.get("text"):
        b.append(("pre", sm["text"]))
    if sm.get("key_findings"):
        b += [("bold", "Key findings"), ("ul", sm["key_findings"])]
    if sm.get("top_remediation"):
        b += [("bold", "Top actions"), ("ol", sm["top_remediation"])]

    # 2) Metadata
    meta = [["Assessment ID", a["id"]], ["Status", a["status"]], ["Verdict", a.get("verdict") or "—"],
            ["Attack mode", a.get("attack_mode") or "whitebox"], ["Draft", "yes" if a.get("draft") else "no"],
            ["Triage rounds", f"{a['rounds']}/{a['max_rounds']} ({tri.get('status') or '—'})"],
            ["Created", a["created_at"]], ["Finished", a["finished_at"] or "—"], ["Exported", a["exported_at"]]]
    if lv:
        meta.insert(5, ["Live attack", f"{lv.get('status')} — {lv['rounds']}/{lv['max_rounds']} rounds"])
    b += [("h2", "Metadata"), ("table", ["Field", "Value"], meta)]
    if a.get("note"):
        b.append(("bold", a["note"]))

    # 3) Scope, target & services
    tgt = d.get("target") or {}
    conn = srv["connection_type"] + (f" | container: {srv['container_name']}" if srv.get("container_name") else "")
    b += [("h2", "Scope & target"),
          ("table", ["Field", "Value"], [
              ["Target URL", tgt.get("url") or "not recorded (black box URL only in the live commands)"],
              ["OS", tgt.get("os") or "not determined (not observed in this run)"],
              ["Connection / container", conn],
              ["Triage", (tri.get("status") or "—") + (f" — {tri['note']}" if tri.get("note") else "")],
              ["Attack mode", "black box (from outside, URL only)" if a.get("attack_mode") == "blackbox"
               else "white box (shell inside the target)"],
          ]),
          ("h2", "Server"),
          ("table", ["Field", "Value"], [["Name", srv["name"]], ["Environment", srv["environment"]],
                                          ["OS", srv["os"] or "—"], ["Connection type", srv["connection_type"]],
                                          *([["Container", srv["container_name"]]] if srv.get("container_name") else [])]),
          ("h3", "Services, ports & versions (from recorded facts)")]
    svc = d.get("services") or []
    if svc:
        b.append(("table", ["Fact", "Value", "Confidence", "Collected"],
                  [[x["key"], x["value"], x.get("confidence") or "", x.get("collected_at") or ""] for x in svc]))
    else:
        b.append(("p", "No service / port / version facts recorded."))

    # 4) Results table (one explicit status per CVE)
    res = d.get("results") or []
    b.append(("h2", "Results (per CVE)"))
    if res:
        b += [("table", ["CVE", "Severity", "CVSS", "Known exploited", "Reachable", "Product", "Status", "Basis", "Reason", "Source"],
               [[x["cve_id"], x.get("severity") or "?", "—" if x.get("cvss_score") is None else x["cvss_score"],
                 _kev_text(x.get("kev")), x.get("reachable") or "unknown", x.get("product") or "—",
                 x.get("status") or "not assessed", x.get("basis") or "—", x.get("reason") or "", x.get("source") or ""]
                for x in res]),
              ("quote", "Status legend: confirmed = proven on the target (exploited); not affected = the vulnerable "
                        "version/code path does not apply (config-derived when it comes from the observed config: not a "
                        "black-box absence proof); insufficient evidence = tested/planned without proof; "
                        "not assessed = no verdict recorded. Reachable: yes = exploit proven, no = path unreachable, "
                        "unknown = not tested. Known exploited: Yes (in KEV) / No (not in KEV/NVD data) / Unknown (never checked).")]
    else:
        b.append(("p", "No CVE in scope."))
    return b

def _hpre(text) -> str:
    return f"<pre style='background:#f3f4f6;padding:6px;white-space:pre-wrap'>{_h(text)}</pre>"


def _blocks_body(d: dict) -> list[tuple]:
    lv, r = d.get("live"), d.get("final_report")
    b: list[tuple] = []

    # 5) Evidence (triage + live + Trivy findings)
    b.append(("h2", "Evidence"))
    if r:
        b.append(("bold", f"Triage verdict: {r['verdict']}"))
        if r.get("per_cve"):
            b.append(("table", ["CVE", "Verdict", "Note"],
                      [[p.get("cve_id"), p.get("verdict"), p.get("note")] for p in r["per_cve"]]))
        if r.get("risk_summary"):
            b += [("h3", "Triage risk summary"), ("pre", r["risk_summary"])]
    if lv:
        b += [("h3", "Live attack (real commands)"), ("quote", lv["warning"]),
              ("bold", f"Live status: {lv.get('status')} — {lv['rounds']}/{lv['max_rounds']} rounds executed")]
        lr = lv.get("report")
        if lr:
            b.append(("bold", f"Live risk: {lr.get('risk') or '—'}"))
            if lr.get("summary"):
                b.append(("pre", lr["summary"]))
            if lr.get("per_cve"):
                b += [("h4", "Per-CVE result"), ("table", ["CVE", "Status", "Note"],
                      [[x.get("cve_id"), x.get("status"), x.get("note")] for x in lr["per_cve"]]),
                      ("quote", "Live status legend: exploited = proven on the target; not_exploitable = the vulnerable "
                                "code path cannot be reached (e.g. the directive is absent) - config-derived: based on the "
                                "config observed, not a black-box absence proof; not_reached = attempted/planned without proof.")]
            if lr.get("exploited"):
                b += [("h4", "Exploited"),
                      ("table", ["CVE", "Technique", "Command", "Plain (Kali)", "Evidence", "Impact"],
                       [[x.get("cve_id"), x.get("technique"), x.get("command"), x.get("command_plain"),
                         x.get("evidence"), x.get("impact")] for x in lr["exploited"]])]
            if lr.get("extra_findings"):
                b += [("h4", "Other findings (not CVE)"),
                      ("table", ["Severity", "Finding", "CWE", "CVSS 3.1", "Detail", "Evidence"],
                       [[x.get("severity"), x.get("title"), x.get("cwe") or "—", x.get("cvss") or "—",
                         x.get("detail"), x.get("evidence")] for x in lr["extra_findings"]])]
            guides = [(x.get("cve_id") or x.get("technique") or "the exploit", x.get("steps") or []) for x in lr["exploited"]]
            guides += [(x.get("title") or "finding", x.get("steps") or []) for x in lr.get("extra_findings") or []]
            guides = [(t, st) for t, st in guides if st]
            if guides:
                b.append(("h3", "How to attack (step-by-step)"))
                for title, steps in guides:
                    b += [("h4", title), ("ol", steps)]
            if lr.get("foothold"):
                b.append(("p", f"Foothold: {lr['foothold']}"))
            if lr.get("privilege"):
                b.append(("p", f"Privilege: {lr['privilege']}"))
            if lr.get("loot"):
                b += [("h4", "Loot"), ("ol", lr["loot"])]
            if lr.get("next_steps"):
                b += [("h4", "Live next steps"), ("ol", lr["next_steps"])]
        else:
            b.append(("p", "Live run still running: no live report yet."))
            if lv.get("attack_so_far"):
                b.append(("h4", "How to attack so far"))
                for x in lv["attack_so_far"]:
                    b.append(("bold", f"Round {x.get('round')} - {x.get('cve_id') or x.get('technique') or 'step'}: "
                                      f"{x.get('evidence') or ''}"))
                    if x.get("command"):
                        b.append(("sh", x["command"]))
                    if x.get("plain"):
                        b.append(("p", "Plain (Kali / no docker):"))
                        b.append(("sh", x["plain"]))
    b.append(("h2", "Findings (Trivy)"))
    if d["findings"]:
        b.append(("table", ["CVE", "Package", "Installed", "Fixed", "Severity", "Target", "Kind"],
                  [[f["cve_id"], f["pkg_name"], f.get("installed_version") or "?", f.get("fixed_version") or "no fix",
                    f["severity"], f["target"], f["target_kind"]] for f in d["findings"]]))
    else:
        b.append(("p", "No Trivy scan recorded for this server (findings appear only after a Trivy scan)."))

    # 6) Final report (triage) + Remediation
    b.append(("h2", "Final report"))
    if not r:
        b.append(("p", "_No triage report (real attack: see Live attack above)." if lv else
                  "_No final report yet (assessment is still running)._" if d["assessment"]["status"] == "running" else
                  "_No triage report._"))
    else:
        b.append(("bold", f"Verdict: {r['verdict']}"))
        if r.get("per_cve"):
            b.append(("table", ["CVE", "Verdict", "Note"],
                      [[p.get("cve_id"), p.get("verdict"), p.get("note")] for p in r["per_cve"]]))
    b.append(("h2", "Remediation"))
    triage_rem = [str(x) for x in (r or {}).get("remediation_steps") or []]
    rem = [x for x in d.get("remediation") or [] if x not in triage_rem]
    if triage_rem:
        b += [("h3", "Remediation"), ("ol", triage_rem)]
        if rem:
            b += [("h3", "Additional actions (live / Trivy)"), ("ol", rem)]
    elif rem:
        b += [("h3", "Remediation"), ("ol", rem)]
    else:
        b.append(("p", "No remediation recorded."))
    return b



def _blocks_appendix(d: dict) -> list[tuple]:
    lv = d.get("live")
    b: list[tuple] = []

    # 7) Appendix A: full CVE descriptions
    b.append(("h2", "CVEs (full descriptions)"))
    if not d["cves"]:
        b.append(("p", "No CVEs in scope."))
    for c in d["cves"]:
        head = f"{c['id']} - {c.get('severity') or 'UNKNOWN'}" + (f" (CVSS {c['cvss_score']})" if c.get("cvss_score") is not None else "")
        b.append(("h3", head))
        meta = " ".join(x for x in (c.get("vendor"), c.get("product")) if x)
        b.append(("p", f"Known exploited: {_kev_text(c.get('kev'))}" + (f" | {meta}" if meta else "")))
        if c.get("description"):
            b.append(("pre", c["description"]))

    # 8) Appendix B: full live rounds log
    if lv:
        b.append(("h2", "Appendix B - Live attack rounds (full log)"))
        for st in lv["steps"]:
            b.append(("h3", f"Live round {st['step']} - {st['status']}"))
            if st.get("reasoning"):
                b.append(("pre", st["reasoning"]))
            if st.get("command"):
                b.append(("bold", f"Executed - {st['command'].get('technique')}: {st['command'].get('purpose')}"))
                b.append(("sh", st["command"].get("command") or ""))
                if st.get("plain"):
                    b.append(("p", "Plain (Kali / no docker):"))
                    b.append(("sh", st["plain"]))
            elif st.get("command_blocked"):
                b.append(("p", "Command was blocked by the live guardrail (nothing ran)."))
            if st.get("output"):
                b.append(("pre", st["output"]))
            if st.get("observations"):
                b.append(("p", "Observations: " + "; ".join(
                    f"{o_.get('cve_id')} {o_.get('technique')}: {o_.get('evidence')}".strip() for o_ in st["observations"])))
            if st.get("loot"):
                b.append(("p", "Loot: " + ", ".join(f"{x.get('key')}={x.get('value')}" for x in st["loot"])))
            if st.get("facts"):
                b.append(("p", "Facts recorded: " + ", ".join(f"{x.get('key')}={x.get('value')}" for x in st["facts"])))

    # 9) References (reference only)
    b += [("h2", "References & PoC Links (reference only)"), ("quote", d.get("references_note") or "")]
    if d.get("references"):
        for rc in d["references"]:
            b.append(("h3", rc["cve_id"]))
            items = []
            for x in rc["links"]:
                tags = f" [{', '.join(str(t) for t in x.get('tags') or [])}]" if x.get("tags") else ""
                flag = " - EXPLOIT / PoC: unverified, inspect manually" if x.get("exploit") else ""
                items.append(f"{x.get('label') or x['url']}{tags}{flag} -> {x['url']}")
            b.append(("ul", items))
    else:
        b.append(("p", "None."))

    # 10) Server facts + triage timeline
    b.append(("h2", "Server facts"))
    if d["server_facts"]:
        b.append(("table", ["Key", "Value", "Collected"],
                  [[f["key"], f["value"], f["collected_at"]] for f in d["server_facts"]]))
    else:
        b.append(("p", "No facts recorded."))
    b.append(("h2", "Investigation timeline"))
    for st in d["steps"]:
        b.append(("h3", f"Step {st['step']} - {st['ai_status']}"))
        b += [("bold", "AI reasoning"), ("pre", st["reasoning"] or "")]
        if st.get("command"):
            b += [("bold", f"Command requested - {st['command'].get('purpose')}"), ("sh", st["command"].get("command") or "")]
        elif st.get("command_blocked"):
            b.append(("p", "Command was blocked by the safety guardrail."))
        if st.get("user_output"):
            b += [("bold", "User output"), ("pre", st["user_output"])]
        if st.get("screenshot_file"):
            b.append(("p", f"Screenshot attached: {st['screenshot_file']} (not embedded)"))
        if st.get("extracted_facts"):
            b.append(("p", "Facts saved: " + ", ".join(f["key"] for f in st["extracted_facts"])))
    if not d["steps"]:
        b.append(("p", "No triage steps (skipped or not started)."))
    return b


def _blocks(d: dict) -> list[tuple]:
    return _blocks_head(d) + _blocks_body(d) + _blocks_appendix(d)



# ---------- Vietnamese report (option): localized headings/labels/legends; AI text, CVE text, facts stay verbatim ----------

_VI = {
    # section headings
    "Executive summary": "Tóm tắt điều hành", "Metadata": "Thông tin báo cáo", "Scope & target": "Phạm vi & mục tiêu",
    "Risk": "Rủi ro",
    "Server": "Máy chủ", "Services, ports & versions (from recorded facts)": "Dịch vụ, cổng & phiên bản (từ facts đã ghi)",
    "Results (per CVE)": "Kết quả (theo từng CVE)", "Evidence": "Bằng chứng", "Triage risk summary": "Tóm tắt rủi ro (triage)",
    "Live attack (real commands)": "Tấn công thật (lệnh thực thi)", "Per-CVE result": "Kết quả từng CVE",
    "Exploited": "Đã khai thác", "Other findings (not CVE)": "Phát hiện khác (không phải CVE)",
    "How to attack (step-by-step)": "Cách tấn công (từng bước)", "How to attack so far": "Cách tấn công đến hiện tại",
    "Loot": "Loot (thu được)", "Live next steps": "Bước tiếp theo (live)", "Findings (Trivy)": "Phát hiện (Trivy)",
    "Final report": "Báo cáo cuối", "Remediation": "Khắc phục", "Additional actions (live / Trivy)": "Hành động bổ sung (live / Trivy)",
    "CVEs (full descriptions)": "CVE (mô tả đầy đủ)",
    "Appendix B - Live attack rounds (full log)": "Phụ lục B - Các vòng tấn công thật (log đầy đủ)",
    "References & PoC Links (reference only)": "Tham chiếu & link PoC (chỉ để tham khảo)",
    "Server facts": "Facts của máy chủ", "Investigation timeline": "Dòng thời gian điều tra",
    "Key findings": "Phát hiện chính", "Top actions": "Hành động ưu tiên", "AI reasoning": "Lập luận AI",
    "User output": "Output người dùng",
    # table headers
    "Field": "Trường", "Value": "Giá trị", "Confidence": "Độ tin cậy", "Collected": "Thời điểm", "Severity": "Mức độ",
    "Known exploited": "Đã bị khai thác thực tế", "Product": "Sản phẩm", "Status": "Trạng thái", "Reason": "Lý do",
    "Source": "Nguồn", "Verdict": "Kết luận", "Note": "Ghi chú", "Technique": "Kỹ thuật", "Command": "Lệnh",
    "Plain (Kali)": "Lệnh thuần (Kali)", "Evidence": "Bằng chứng", "Impact": "Tác động", "Package": "Gói",
    "Installed": "Đã cài", "Fixed": "Bản vá", "Target": "Target", "Kind": "Loại",
    # metadata / summary row labels
    "Assessment ID": "Mã assessment", "Attack mode": "Chế độ tấn công", "Draft": "Bản nháp", "Triage": "Triage",
    "Triage rounds": "Vòng triage", "Created": "Tạo lúc", "Finished": "Hoàn tất", "Exported": "Xuất lúc",
    "Live attack": "Tấn công thật", "Target URL": "URL mục tiêu", "OS": "Hệ điều hành",
    "Connection / container": "Kết nối / container", "Rounds": "Số vòng",
    "CVEs: confirmed / not affected / insufficient evidence / not assessed":
        "CVE: đã xác nhận / không bị ảnh hưởng / chưa đủ bằng chứng / chưa đánh giá",
    # status / verdict / boolean values
    "confirmed": "đã xác nhận", "not affected": "không bị ảnh hưởng", "insufficient evidence": "chưa đủ bằng chứng",
    "not assessed": "chưa đánh giá", "Yes": "Có", "No": "Không", "Unknown": "Chưa rõ",
    "exploited": "đã khai thác", "not_exploitable": "không thể khai thác", "not_reached": "chưa chạm tới",
    "Vulnerable": "Có lỗ hổng (Vulnerable)", "Not Vulnerable": "Không bị ảnh hưởng (Not Vulnerable)",
    "Inconclusive": "Chưa kết luận (Inconclusive)",
    "skipped": "bỏ qua", "done": "xong", "in progress": "đang chạy", "not started": "chưa bắt đầu",
    "finished": "đã xong", "running": "đang chạy",
    "in progress — no conclusion yet": "đang chạy — chưa có kết luận",
    "YES — the run is not finished": "CÓ — lần chạy chưa kết thúc", "no (final report)": "không (báo cáo cuối)",
    "yes": "có", "no": "không",
    "black box (from outside, URL only)": "black box (từ ngoài, chỉ dùng URL)",
    "white box (shell inside the target)": "white box (shell bên trong target)",
    "not recorded (black box URL only in the live commands)": "chưa ghi nhận (black box chỉ có URL trong lệnh live)",
    "not determined (not observed in this run)": "chưa xác định (không quan sát được trong lần chạy này)",
    "observed in the live run": "quan sát trong lần chạy live",
    "reported / collected earlier (not re-verified)": "đã báo cáo / thu thập trước đó (chưa kiểm chứng lại)",
    "not tested yet": "chưa kiểm thử",
    "no verdict recorded (not reached / not tested)": "chưa có kết luận (chưa tới / chưa kiểm thử)",
}


_VI.update({  # notes / legends / sentences (exact strings built by _blocks)
    "Live attack finished (real attack): no triage report - see the live report.":
        "Tấn công thật đã kết thúc (real attack): không có báo cáo triage - xem báo cáo tấn công thật.",
    "Assessment still running: no final report yet.": "Assessment đang chạy: chưa có báo cáo cuối.",
    "Triage skipped (Real Attack: live-only run - the live attack did all rounds).":
        "Bỏ qua triage (Real Attack: chỉ chạy live - tấn công thật đã thực hiện toàn bộ các vòng).",
    "Triage started but no triage report yet.": "Triage đã bắt đầu nhưng chưa có báo cáo triage.",
    "Triage not started: no rounds yet.": "Triage chưa bắt đầu: chưa có vòng nào.",
    "No service / port / version facts recorded.": "Chưa ghi nhận fact nào về dịch vụ / cổng / phiên bản.",
    "No CVE in scope.": "Không có CVE nào trong phạm vi.",
    "No Trivy scan recorded for this server (findings appear only after a Trivy scan).":
        "Chưa có kết quả quét Trivy cho máy chủ này (findings chỉ xuất hiện sau khi quét Trivy).",
    "No remediation recorded.": "Chưa có khuyến nghị khắc phục.",
    "No triage steps (skipped or not started).": "Không có bước triage nào (đã bỏ qua hoặc chưa bắt đầu).",
    "None.": "Không có.", "No facts recorded.": "Chưa có fact nào.", "No triage report.": "Không có báo cáo triage.",
    "Live run still running: no live report yet.": "Tấn công thật đang chạy: chưa có báo cáo live.",
    "Plain (Kali / no docker):": "Lệnh thuần (Kali / không cần docker):",
    "Contains output you pasted from your servers and AI-generated text. Review and redact before sharing.":
        "Chứa output bạn dán từ server và text do AI tạo. Hãy kiểm tra và che thông tin nhạy cảm trước khi chia sẻ.",
    "REAL ATTACK: VulnLoop really executed these commands on the target. State changed and there is no rollback.":
        "TẤN CÔNG THẬT: VulnLoop đã thực sự chạy các lệnh này trên target. Trạng thái đã thay đổi, không thể hoàn tác.",
    "Reference only: VulnLoop did not download or run anything from these links. Unverified external PoC - inspect the source code manually before running it.":
        "Chỉ để tham khảo: VulnLoop không tải/chạy gì từ các link này. PoC bên ngoài chưa được kiểm chứng - đọc mã nguồn trước khi chạy.",
    "Status legend: confirmed = proven on the target (exploited); not affected = the vulnerable version/code path does not apply; insufficient evidence = tested/planned without proof; not assessed = no verdict recorded. Known exploited: Yes / No (checked against KEV data) / Unknown (never checked).":
        "Chú giải trạng thái: đã xác nhận = đã chứng minh trên target (khai thác được); không bị ảnh hưởng = phiên bản/đường mã dễ tổn thương không áp dụng; chưa đủ bằng chứng = đã thử/dự định nhưng chưa chứng minh; chưa đánh giá = chưa có kết luận. Đã bị khai thác thực tế: Có / Không (đã tra dữ liệu KEV) / Chưa rõ (chưa tra).",
    "Live status legend: exploited = proven on the target; not_exploitable = the vulnerable code path cannot be reached (e.g. the directive is absent); not_reached = attempted/planned without proof.":
        "Chú giải (live): exploited = đã chứng minh trên target; not_exploitable = không thể chạm tới đường mã dễ tổn thương (vd thiếu directive); not_reached = đã thử/dự định nhưng chưa chứng minh.",
})


_VI.update({  # batch B: conclusion/stop_reason, reachability, basis, KEV wording, new legends
    "Conclusion": "Kết luận (conclusion)", "Stop reason": "Lý do dừng",
    "CVEs exploited / in scope": "CVE đã khai thác / trong phạm vi", "Non-CVE findings": "Phát hiện ngoài CVE",
    "Reachable": "Có thể chạm tới", "Basis": "Cơ sở", "CWE": "CWE",
    "EXPLOITED": "ĐÃ KHAI THÁC (EXPLOITED)", "MISCONFIG_CONFIRMED": "XÁC NHẬN LỖI CẤU HÌNH (MISCONFIG_CONFIRMED)",
    "NO_PROOF": "KHÔNG CÓ BẰNG CHỨNG (NO_PROOF)", "INCONCLUSIVE": "CHƯA KẾT LUẬN (INCONCLUSIVE)",
    "decisive_proof": "đủ bằng chứng quyết định (decisive_proof)", "budget_reached": "hết ngân sách vòng (budget_reached)",
    "no_proof": "không còn bằng chứng mới (no_proof)", "in_progress": "đang chạy (in_progress)",
    "triage_report": "báo cáo triage (triage_report)", "not_started": "chưa bắt đầu (not_started)",
    "Yes (in KEV)": "Có (trong KEV)",
    "No (not in KEV/NVD data at export)": "Không (không có trong KEV/NVD tại thời điểm xuất)",
    "Unknown (not checked)": "Chưa rõ (chưa tra)",
    "unknown": "chưa rõ",
    "live proof": "bằng chứng live",
    "config-derived (not a black-box absence proof)": "suy từ cấu hình (không phải chứng minh vắng mặt black-box)",
    "attempted / planned, no proof": "đã thử / dự định, chưa có bằng chứng",
    "triage verdict": "kết luận triage", "live attack": "tấn công thật", "—": "—",
    "Status legend: confirmed = proven on the target (exploited); not affected = the vulnerable version/code path does not apply (config-derived when it comes from the observed config: not a black-box absence proof); insufficient evidence = tested/planned without proof; not assessed = no verdict recorded. Reachable: yes = exploit proven, no = path unreachable, unknown = not tested. Known exploited: Yes (in KEV) / No (not in KEV/NVD data) / Unknown (never checked).":
        "Chú giải trạng thái: đã xác nhận = đã chứng minh trên target (khai thác được); không bị ảnh hưởng = phiên bản/đường mã dễ tổn thương không áp dụng (khi dựa trên cấu hình quan sát được thì ghi rõ: không phải chứng minh vắng mặt black-box); chưa đủ bằng chứng = đã thử/dự định nhưng chưa chứng minh; chưa đánh giá = chưa có kết luận. Có thể chạm tới: có = đã khai thác được, không = đường mã không tới được, chưa rõ = chưa kiểm thử. Đã bị khai thác thực tế: Có (trong KEV) / Không (không có trong KEV/NVD) / Chưa rõ (chưa tra).",
    "Live status legend: exploited = proven on the target; not_exploitable = the vulnerable code path cannot be reached (e.g. the directive is absent) - config-derived: based on the config observed, not a black-box absence proof; not_reached = attempted/planned without proof.":
        "Chú giải (live): exploited = đã chứng minh trên target; not_exploitable = không thể chạm tới đường mã dễ tổn thương (vd thiếu directive) - suy từ cấu hình quan sát được, không phải chứng minh vắng mặt black-box; not_reached = đã thử/dự định nhưng chưa chứng minh.",
})


def _localize(blocks: list[tuple], lang: str = "en") -> list[tuple]:
    """-> blocks with the static report text in Vietnamese (AI text, CVE descriptions, facts, evidence stay verbatim)."""
    if lang != "vi":
        return blocks

    def vi_text(s: str) -> str:
        if s in _VI:
            return _VI[s]
        if s.startswith("Note: "):
            rest = s[len("Note: "):]
            return "Ghi chú: " + _VI.get(rest, rest)
        out = s
        for en, vi in _VI.items():  # whole sentences inside composed strings (notes, legends)
            if len(en) > 30 and en in out:
                out = out.replace(en, vi)
        for pre, rep in (("Verdict: ", "Kết luận: "), ("Triage verdict: ", "Kết luận triage: "),
                         ("Live risk: ", "Rủi ro (live): "), ("Live status: ", "Trạng thái live: "),
                         ("Privilege: ", "Đặc quyền: "), ("Screenshot attached: ", "Ảnh chụp kèm theo: "),
                         (" (not embedded)", " (không nhúng)"), ("Facts saved: ", "Facts đã lưu: "),
                         ("Observations: ", "Quan sát: "), ("Facts recorded: ", "Facts đã ghi: "),
                         ("No triage report (real attack: see Live attack above).",
                          "Không có báo cáo triage (real attack: xem phần Tấn công thật ở trên)."),
                         ("No final report yet (assessment is still running).", "Chưa có báo cáo cuối (assessment đang chạy)."),
                         ("Live round ", "Vòng live "), ("Step ", "Bước "), ("Command was blocked", "Lệnh bị chặn"),
                         ("Round ", "Vòng "), ("Known exploited: ", "Đã bị khai thác thực tế: "),
                         ("skipped — ", "bỏ qua — "), ("done — ", "xong — ")):
            if pre in out:
                out = out.replace(pre, rep)
        return out

    out: list[tuple] = []
    for b in blocks:
        k = b[0]
        if k == "table":
            out.append(("table", [_VI.get(h, h) for h in b[1]],
                        [[vi_text(c) if isinstance(c, str) else c for c in r] for r in b[2]]))
        elif k in ("h1", "h2", "h3", "h4", "bold", "quote", "p"):
            out.append((k, vi_text(b[1])))
        else:
            out.append(b)  # pre / sh / ol / ul: content is data, not our text
    return out


# ---------- renderers ----------

def to_markdown(d: dict, lang: str = "en") -> str:
    out: list[str] = []
    for blk in _localize(_blocks(d), lang):
        kind = blk[0]
        if kind in ("h1", "h2", "h3", "h4"):
            out += ["#" * int(kind[1]) + " " + _txt(blk[1]), ""]
        elif kind == "bold":
            out += [f"**{_txt(blk[1])}**", ""]
        elif kind == "quote":
            out += ["> " + _txt(blk[1]), ""]
        elif kind == "p":
            out += [_txt(blk[1]), ""]
        elif kind == "pre":
            out += [_fence(str(blk[1]), "text"), ""]
        elif kind == "sh":
            out += [_fence(str(blk[1]), "sh"), ""]
        elif kind == "table":
            out += [_table(blk[1], blk[2]), ""]
        elif kind == "ol":
            out += [_numbered(blk[1]), ""]
        elif kind == "ul":
            out += ["\n".join(f"- {_txt(x)}" for x in blk[1]) or "_none_", ""]
    return "\n".join(out).rstrip() + "\n"


def to_html(d: dict, lang: str = "en") -> str:
    """Word-compatible report (.doc): plain HTML + inline styles, every value escaped."""
    o: list[str] = ["<html><head><meta charset='utf-8'><title>VulnLoop report</title></head>",
                    "<body style='font-family:Calibri,Arial,sans-serif;font-size:11pt'>"]
    for blk in _localize(_blocks(d), lang):
        k = blk[0]
        if k in ("h1", "h2", "h3", "h4"):
            txt = blk[1]
            if k == "h1":
                txt = txt.replace("VulnLoop assessment", "VulnLoop report - assessment", 1)
            o.append(f"<{k}>{_h(txt)}</{k}>")
        elif k == "bold":
            o.append(f"<p><b>{_h(blk[1])}</b></p>")
        elif k == "quote":
            o.append(f"<p><i>{_h(blk[1])}</i></p>")
        elif k == "p":
            o.append(f"<p>{_h(blk[1])}</p>")
        elif k in ("pre", "sh"):
            o.append(_hpre(blk[1]))
        elif k == "table":
            o.append(_htable(blk[1], blk[2]))
        elif k == "ol":
            o.append(_hlist(blk[1]))
        elif k == "ul":
            o.append("<ul>" + "".join(f"<li>{_h(x)}</li>" for x in blk[1]) + "</ul>" if blk[1] else "<p><i>none</i></p>")
    o.append("</body></html>")
    return "\n".join(o)



# ---------- real Word document (.docx = OOXML zip, opens in Word/WPS/LibreOffice without a warning) ----------

def _x(v) -> str:
    return html.escape(str(v if v is not None else ""), quote=False)


def _run(text, bold: bool = False, mono: bool = False, size: int | None = None) -> str:
    rpr = ("<w:rPr>" + ("<w:b/>" if bold else "")
           + ('<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>' if mono else "")
           + (f'<w:sz w:val="{size}"/>' if size else "") + "</w:rPr>") if (bold or mono or size) else ""
    parts = []
    for i, line in enumerate(str(text).split("\n")):
        if i:
            parts.append("<w:br/>")
        parts.append(f'<w:t xml:space="preserve">{_x(line)}</w:t>')
    return f"<w:r>{rpr}{''.join(parts)}</w:r>"


def _para(text="", bold: bool = False, mono: bool = False, size: int | None = None, indent: int | None = None) -> str:
    ppr = '<w:pPr><w:spacing w:after="80"/>' + (f'<w:ind w:left="{indent}"/>' if indent else "") + "</w:pPr>"
    return f"<w:p>{ppr}{_run(text, bold, mono, size) if text else ''}</w:p>"


def _dtable(headers: list, rows: list) -> str:
    def cell(v, b: bool = False) -> str:
        return ("<w:tc><w:tcPr><w:tcW w:w='0' w:type='auto'/></w:tcPr>"
                + _para(str(v if v is not None else ""), bold=b, size=18) + "</w:tc>")
    borders = "".join(f"<w:{s} w:val='single' w:sz='4' w:color='999999'/>"
                      for s in ("top", "left", "bottom", "right", "insideH", "insideV"))
    trs = ["<w:tr>" + "".join(cell(h, True) for h in headers) + "</w:tr>"]
    trs += ["<w:tr>" + "".join(cell(c) for c in r) + "</w:tr>" for r in rows]
    return f"<w:tbl><w:tblPr><w:tblBorders>{borders}</w:tblBorders></w:tblPr>{''.join(trs)}</w:tbl>"


def to_docx(d: dict, lang: str = "en") -> bytes:
    """Minimal-valid OOXML document (stdlib zipfile only: no extra dependency)."""
    body: list[str] = []
    for blk in _localize(_blocks(d), lang):
        k = blk[0]
        if k == "h1":
            body.append(_para(blk[1].replace("VulnLoop assessment", "VulnLoop report - assessment", 1), bold=True, size=36))
        elif k == "h2":
            body.append(_para(blk[1], bold=True, size=28))
        elif k == "h3":
            body.append(_para(blk[1], bold=True, size=24))
        elif k == "h4":
            body.append(_para(blk[1], bold=True, size=22))
        elif k == "bold":
            body.append(_para(blk[1], bold=True))
        elif k == "quote":
            body.append(_para(blk[1], size=18))
        elif k == "p":
            body.append(_para(blk[1]))
        elif k in ("pre", "sh"):
            body.append(_para(blk[1], mono=True, size=18))
        elif k == "table":
            body.append(_dtable(blk[1], blk[2]))
        elif k == "ol":
            body += [_para(f"{i}. {x}", indent=360) for i, x in enumerate(blk[1], 1)]
        elif k == "ul":
            body += [_para(f"• {x}", indent=360) for x in blk[1]]
    doc = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
           + "".join(body) + '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr></w:body></w:document>')
    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" '
          'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/></Relationships>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", doc)
    return buf.getvalue()

