"""Export checks: python tests/check_export.py  (from backend/, needs requirements installed)."""
import json
import os
import re
import sys
import tempfile

TMP = tempfile.mkdtemp()
os.environ.update(DATABASE_URL=f"sqlite:///{TMP}/t.db", UPLOAD_DIR=f"{TMP}/up", APP_SECRET_KEY="k")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

import app.ai as ai  # noqa: E402
from app import executor  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Assessment, AssessmentStep, Cve, Finding, Server, ServerFact  # noqa: E402

c = TestClient(app)


def _boom(*a, **k):
    raise AssertionError("export must not call the AI or execute anything")


ai.call = _boom
executor._run_local = _boom
executor._ssh_connect = _boom

# Sentinels: none of these may ever appear in an export.
SECRET_ENC, HOSTKEY = "ENCSENTINEL-gAAAA-77c1", "ssh-ed25519 HOSTKEYSENTINEL+5d2"
NOTES, SSH_HOST, SSH_USER, RAW = "NOTES-SENTINEL-internal-wiki", "ssh-sentinel.corp.internal", "ssh_user_sentinel", "RAWOUT-SENTINEL"
LEAK = [SECRET_ENC, HOSTKEY, "HOSTKEYSENTINEL", NOTES, SSH_HOST, SSH_USER, RAW, "has_secret", "ssh_secret", "ssh_host_key"]
REPORT = {"verdict": "Vulnerable", "per_cve": [{"cve_id": "CVE-2021-0001", "verdict": "Vulnerable", "note": "n|ote"}],
          "risk_summary": "Remote code execution.", "verification_steps": ["check version"],
          "remediation_steps": ["upgrade libfoo to 1.2"], "rollback_steps": ["downgrade"],
          "active_verification": [{"cve_id": "CVE-2021-0001", "tool": "curl", "purpose": "probe", "lab_runnable": True,
                                   "command": "curl -si http://127.0.0.1:8080/x", "note": "LAB ONLY - do not run on production"}]}


def seed(name, report=True, output="uname -a output\nLinux x 5.15", **kw):
    """Server with every secret-ish column populated (the leak sentinels), plus CVE/finding/fact/assessment/step."""
    db = SessionLocal()
    s = Server(name=name, environment="lab", os="Ubuntu 22.04", connection_type="ssh", ssh_host=SSH_HOST, ssh_port=22, ssh_user=SSH_USER,
               ssh_auth_type="password", ssh_secret_encrypted=SECRET_ENC, ssh_host_key=HOSTKEY, notes=NOTES, container_name="web1")
    db.add(s)
    db.flush()
    if not db.get(Cve, "CVE-2021-0001"):
        db.add(Cve(id="CVE-2021-0001", description="Heap overflow in <b>libfoo</b>", severity="CRITICAL", cvss_score=9.8,
                   vendor="Foo", product="libfoo", known_exploited=True))
    db.add(Finding(server_id=s.id, cve_id="CVE-2021-0001", pkg_name="libfoo", installed_version="1.0", fixed_version="1.2",
                   severity="CRITICAL", target="nginx:1.18", target_kind="image"))
    db.add(ServerFact(server_id=s.id, key="pkg.libfoo.version", value="1.0 | old", raw_output=RAW))
    a = Assessment(server_id=s.id, cve_ids=["CVE-2021-0001"], turn_count=1, status="reported" if report else "running")
    if report:
        a.verdict, a.final_report = "Vulnerable", REPORT
    db.add(a)
    db.flush()
    db.add(AssessmentStep(assessment_id=a.id, step_no=1, ai_status="need_more_info", reasoning=kw.get("reasoning", "Need the OS version"),
                          command={"purpose": "os", "command": "uname -a", "safety_level": "read-only"}, user_text=output,
                          user_image_path="shot1.png", extracted_facts=[{"key": "os.kernel", "value": "5.15"}]))
    db.commit()
    aid = a.id
    db.close()
    return aid

# --- 404 / 422 / default ---
assert c.get("/api/assessments/9999/export").status_code == 404
aid = seed("web-prod")
assert c.get(f"/api/assessments/{aid}/export?format=pdf").status_code == 422
r = c.get(f"/api/assessments/{aid}/export")  # default = md
assert r.status_code == 200 and r.headers["content-type"] == "text/markdown; charset=utf-8", r.headers

# --- headers ---
assert r.headers["content-disposition"] == f'attachment; filename="vulnloop-assessment-{aid}-web-prod.md"', r.headers
assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"
rj = c.get(f"/api/assessments/{aid}/export?format=json")
assert rj.headers["content-type"].startswith("application/json")
assert rj.headers["content-disposition"] == f'attachment; filename="vulnloop-assessment-{aid}-web-prod.json"'
assert rj.headers["x-content-type-options"] == "nosniff" and rj.headers["cache-control"] == "no-store"

# --- JSON content ---
d = rj.json()
assert d["assessment"]["id"] == aid and d["assessment"]["status"] == "finished" and d["assessment"]["verdict"] == "Vulnerable"
assert d["server"] == {"name": "web-prod", "environment": "lab", "os": "Ubuntu 22.04", "connection_type": "ssh", "container_name": "web1"}
assert d["cves"][0]["id"] == "CVE-2021-0001" and d["cves"][0]["severity"] == "CRITICAL"
f = d["findings"][0]
assert (f["pkg_name"], f["installed_version"], f["fixed_version"], f["target"]) == ("libfoo", "1.0", "1.2", "nginx:1.18")
assert d["final_report"]["remediation_steps"] == ["upgrade libfoo to 1.2"] and d["final_report"]["rollback_steps"] == ["downgrade"]
av = d["final_report"]["active_verification"]
assert av["label"] == "MANUAL / LAB ONLY" and "Do NOT run on production" in av["warning"] and av["items"][0]["command"].startswith("curl")
assert "lab_runnable" not in av["items"][0]
assert d["server_facts"][0]["key"] == "pkg.libfoo.version" and "raw_output" not in d["server_facts"][0]
st = d["steps"][0]
assert st["command"] == {"purpose": "os", "command": "uname -a"} and st["screenshot_file"] == "shot1.png" and st["user_output"].startswith("uname -a")

# --- Markdown content ---
md = r.text
for needle in ("# VulnLoop assessment #", "## Metadata", "finished", "## Server", "web-prod", "web1", "## CVEs", "CVE-2021-0001", "CRITICAL",
               "## Findings (Trivy)", "libfoo", "nginx:1.18", "## Final report", "**Verdict: Vulnerable**", "### Remediation",
               "upgrade libfoo to 1.2", "### Rollback", "ACTIVE VERIFICATION (MANUAL / LAB ONLY)", "Do NOT run on production",
               "curl -si http://127.0.0.1:8080/x", "## Server facts", "pkg.libfoo.version", "## Investigation timeline", "### Step 1",
               "uname -a", "Linux x 5.15", "shot1.png", "Review and redact"):
    assert needle in md, needle
assert "1.0 \\| old" in md and "n\\|ote" in md, "pipes inside table cells must be escaped"

# --- NO LEAKS (md + json, finished and running) ---
run_id = seed("web-run", report=False)
rr, rrj = c.get(f"/api/assessments/{run_id}/export"), c.get(f"/api/assessments/{run_id}/export?format=json")
for text in (md, rj.text, rr.text, rrj.text):
    for s in LEAK:
        assert s not in text, f"LEAK: {s!r}"

# --- running assessment: exportable, status stated, no final report ---
assert rr.status_code == 200 and "running" in rr.text and "No final report yet" in rr.text and "ACTIVE VERIFICATION" not in rr.text
dj = rrj.json()
assert dj["assessment"]["status"] == "running" and dj["final_report"] is None and "still running" in dj["assessment"]["note"]
print("part 2 ok")

# --- hostile / odd server names never break the Content-Disposition header ---
from app import export  # noqa: E402

NAMES = ['../a"b\r\nX-Evil: 1', "t\u1ee9 \u0111\u1eb7c bi\u1ec7t", "\u30b5\u30fc\u30d0\u30fc\u4e00\u53f7", "\\\\..\\x", "...hidden", "a" * 500,
         "!@#$%^&*()", "\r\n", "na;me=1", "emoji \U0001f600 srv", "x\x00y"]
for i, n in enumerate(NAMES):
    a_id = seed(n, report=False) if n.strip() else None
    if a_id is None:
        continue
    for fmt in ("md", "json"):
        r2 = c.get(f"/api/assessments/{a_id}/export?format={fmt}")
        assert r2.status_code == 200, (n, r2.status_code)
        cd2 = r2.headers["content-disposition"]
        m = re.fullmatch(r'attachment; filename="(vulnloop-assessment-\d+-[A-Za-z0-9_.-]+)\.(md|json)"', cd2)
        assert m, (n, cd2)
        assert "\r" not in cd2 and "\n" not in cd2 and cd2.isascii() and "/" not in m.group(1) and "\\\\" not in m.group(1)
        assert not m.group(1).split("-", 3)[3].startswith("."), cd2
        assert len(m.group(1).split("-", 3)[3]) <= 50
assert export.safe_name("") == "server" and export.safe_name("\r\n") == "__" and export.safe_name("...") == "server"
assert export.safe_name("web-01.corp_x") == "web-01.corp_x" and export.safe_name("a b") == "a_b"

# --- output truncation (md + json) ---
big = "A" * 4000 + "B" * 123
bid = seed("big", report=False, output=big)
bd = c.get(f"/api/assessments/{bid}/export?format=json").json()["steps"][0]
assert bd["user_output_truncated_chars"] == 123 and bd["user_output"].endswith("[truncated 123 chars]") and "B" not in bd["user_output"].split("\n")[0]
assert len(bd["user_output"]) == 4000 + len("\n[truncated 123 chars]")
bm = c.get(f"/api/assessments/{bid}/export").text
assert "[truncated 123 chars]" in bm and "B" * 10 not in bm
exact = c.get(f"/api/assessments/{seed('exact', report=False, output='C' * 4000)}/export?format=json").json()["steps"][0]
assert exact["user_output_truncated_chars"] == 0 and "truncated" not in exact["user_output"]

# --- hostile content cannot break Markdown structure ---
evil = "line1\n```\n## INJECTED HEADING\n````\n| a | b |\n<script>alert(1)</script>\n```` ```"
eid = seed("evil", report=False, output=evil, reasoning="```\n# AI HEADING\n```")
em = c.get(f"/api/assessments/{eid}/export").text
lines = em.split("\n")
# every unescaped heading line must be one of ours: INJECTED/AI HEADING may only appear inside a fenced block
in_fence, fence, bad = False, "", []
for ln in lines:
    s = ln.strip()
    m = re.match(r"^(`{3,})", s)
    if m and not in_fence:
        in_fence, fence = True, m.group(1)
    elif in_fence and re.fullmatch(r"`{%d,}" % len(fence), s):
        in_fence = False
    elif not in_fence and re.match(r"^#{1,6} (INJECTED|AI HEADING)", s):
        bad.append(ln)
assert not in_fence, "unterminated fence"
assert not bad, bad
assert "<script>" in em  # preserved verbatim, but only inside a code fence (rendered as text)
assert export._fence("a ``` b").startswith("````") and export._fence("x").startswith("```")
assert export._fence("`" * 7).startswith("`" * 8)
assert export._cell("a|b\nc<d") == "a\\|b c&lt;d"
assert export._txt("# not a heading <i>") == "\\# not a heading &lt;i>"
assert "<i>" not in export._txt("<i>x") and export._txt("line1\nline2") == "line1 line2"
# --- export never touches the AI / executor (they raise if called) ---
for path in (f"/api/assessments/{aid}/export", f"/api/assessments/{run_id}/export?format=json"):
    assert c.get(path).status_code == 200

# --- JSON export is valid and round-trips ---
assert json.loads(rj.text) == d
print("ok: export checks passed")
