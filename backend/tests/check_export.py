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
          "risk_summary": "Remote code execution.", "remediation_steps": ["upgrade libfoo to 1.2"]}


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
assert re.fullmatch(rf'attachment; filename="vulnloop-assessment-{aid}-web-prod-\d{{4}}-\d{{2}}-\d{{2}}\.md"',
                    r.headers["content-disposition"]), r.headers
assert r.headers["x-content-type-options"] == "nosniff" and r.headers["cache-control"] == "no-store"
rj = c.get(f"/api/assessments/{aid}/export?format=json")
assert rj.headers["content-type"].startswith("application/json")
assert re.fullmatch(rf'attachment; filename="vulnloop-assessment-{aid}-web-prod-\d{{4}}-\d{{2}}-\d{{2}}\.json"',
                    rj.headers["content-disposition"])
assert rj.headers["x-content-type-options"] == "nosniff" and rj.headers["cache-control"] == "no-store"
# Word (.doc) = HTML document Word opens natively; every value is HTML-escaped
rd = c.get(f"/api/assessments/{aid}/export?format=doc")
assert rd.status_code == 200 and rd.headers["content-type"] == "application/msword; charset=utf-8", rd.headers
assert re.fullmatch(rf'attachment; filename="vulnloop-assessment-{aid}-web-prod-\d{{4}}-\d{{2}}-\d{{2}}\.doc"',
                    rd.headers["content-disposition"]), rd.headers
assert rd.headers["x-content-type-options"] == "nosniff" and rd.headers["cache-control"] == "no-store"
assert rd.text.startswith("<html>") and rd.text.rstrip().endswith("</html>")
assert "VulnLoop report - assessment" in rd.text and "Final report" in rd.text and "Server facts" in rd.text
assert "<b>libfoo</b>" not in rd.text and "&lt;b&gt;libfoo&lt;/b&gt;" in rd.text, "the CVE description must be escaped"

# --- JSON content ---
d = rj.json()
assert d["schema_version"] == 1, d.get("schema_version")
assert d["assessment"]["id"] == aid and d["assessment"]["status"] == "finished" and d["assessment"]["verdict"] == "Vulnerable"
assert d["server"] == {"name": "web-prod", "environment": "lab", "os": "Ubuntu 22.04", "connection_type": "ssh", "container_name": "web1"}
assert d["cves"][0]["id"] == "CVE-2021-0001" and d["cves"][0]["severity"] == "CRITICAL"
f = d["findings"][0]
assert (f["pkg_name"], f["installed_version"], f["fixed_version"], f["target"]) == ("libfoo", "1.0", "1.2", "nginx:1.18")
assert d["final_report"]["remediation_steps"] == ["upgrade libfoo to 1.2"] and d["final_report"]["risk_summary"] == "Remote code execution."
assert set(d["final_report"]) == {"verdict", "per_cve", "risk_summary", "remediation_steps"}
assert d["server_facts"][0]["key"] == "pkg.libfoo.version" and "raw_output" not in d["server_facts"][0]
st = d["steps"][0]
assert st["command"] == {"purpose": "os", "command": "uname -a"} and st["screenshot_file"] == "shot1.png" and st["user_output"].startswith("uname -a")

# --- Markdown content ---
md = r.text
for needle in ("# VulnLoop assessment #", "## Metadata", "finished", "## Server", "web-prod", "web1", "## CVEs", "CVE-2021-0001", "CRITICAL",
               "## Findings (Trivy)", "libfoo", "nginx:1.18", "## Final report", "**Verdict: Vulnerable**", "### Remediation",
               "upgrade libfoo to 1.2", "## Server facts", "pkg.libfoo.version", "## Investigation timeline", "### Step 1",
               "uname -a", "Linux x 5.15", "shot1.png", "Review and redact"):
    assert needle in md, needle
assert "## Live attack" not in md and d["live"] is None, "no live section when the live mode never ran"
assert "1.0 \\| old" in md and "n\\|ote" in md, "pipes inside table cells must be escaped"

# --- NO LEAKS (md + json, finished and running) ---
run_id = seed("web-run", report=False)
rr, rrj = c.get(f"/api/assessments/{run_id}/export"), c.get(f"/api/assessments/{run_id}/export?format=json")
rrd = c.get(f"/api/assessments/{run_id}/export?format=doc")
for text in (md, rj.text, rr.text, rrj.text, rd.text, rrd.text):
    for s in LEAK:
        assert s not in text, f"LEAK: {s!r}"

# --- running assessment: exportable, status stated, no final report ---
assert rr.status_code == 200 and "running" in rr.text and "No final report yet" in rr.text and "## Final report" in rr.text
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
    for fmt in ("md", "json", "doc"):
        r2 = c.get(f"/api/assessments/{a_id}/export?format={fmt}")
        assert r2.status_code == 200, (n, r2.status_code)
        cd2 = r2.headers["content-disposition"]
        m = re.fullmatch(r'attachment; filename="(vulnloop-assessment-\d+-[A-Za-z0-9_.-]+-\d{4}-\d{2}-\d{2})\.(md|json|doc)"', cd2)
        assert m, (n, cd2)
        assert "\r" not in cd2 and "\n" not in cd2 and cd2.isascii() and "/" not in m.group(1) and "\\\\" not in m.group(1)
        name_part = m.group(1).split("-", 3)[3].rsplit("-", 3)[0]  # strip the trailing `-yyyy-mm-dd`
        assert not name_part.startswith("."), cd2
        assert len(name_part) <= 50, cd2
# the date in the filename is the assessment date (UTC), formatted yyyy-mm-dd
from types import SimpleNamespace  # noqa: E402
from datetime import datetime, timezone  # noqa: E402
_fake = SimpleNamespace(id=7, server=SimpleNamespace(name="web-prod"),
                        created_at=datetime(2026, 12, 23, 23, 30, tzinfo=timezone.utc))
assert export.filename(_fake, "md") == "vulnloop-assessment-7-web-prod-2026-12-23.md", export.filename(_fake, "md")
_fake.created_at = datetime(2026, 12, 24, 0, 30)  # naive = UTC
assert export.filename(_fake, "doc") == "vulnloop-assessment-7-web-prod-2026-12-24.doc"
_fake.created_at = None  # never crashes: falls back to today (UTC)
assert re.fullmatch(r"vulnloop-assessment-7-web-prod-\d{4}-\d{2}-\d{2}\.json", export.filename(_fake, "json"))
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
# --- new report layout: executive summary / results / draft / triage-skipped / KEV / services / .docx ---
def seed_live(name):
    """Real-Attack style assessment: live done, no triage, mixed per-CVE results."""
    import time as _t
    db = SessionLocal()
    s = Server(name=name, environment="lab", os="", connection_type="local_docker", container_name=None,
               notes="target URL: http://nas:8089/x (network-only target)")
    db.add(s)
    db.flush()
    db.add(Cve(id="CVE-2022-0002", description="nginx flaw", severity="HIGH", cvss_score=7.5, vendor="f5", product="nginx_ui",
               known_exploited=False, raw={"nvd": {"affected": []}}))  # checked -> No
    db.add(Cve(id="CVE-2023-0003", description="never checked", severity="MEDIUM", cvss_score=5.0))
    db.flush()
    db.add(ServerFact(server_id=s.id, key="svc.nginx.listening", value="8089/tcp"))
    db.add(ServerFact(server_id=s.id, key="pkg.nginx.version", value="1.13.12"))
    a = Assessment(server_id=s.id, cve_ids=["CVE-2021-0001", "CVE-2022-0002", "CVE-2023-0003"], status="running",
                   turn_count=0, live_status="done", live_max_rounds=25, attack_mode="blackbox", auto=True,
                   live_report={"summary": "Live summary text", "risk": "High",
                                "per_cve": [{"cve_id": "CVE-2021-0001", "status": "exploited", "note": "RCE proof"},
                                            {"cve_id": "CVE-2022-0002", "status": "not_exploitable", "note": "directive absent"},
                                            {"cve_id": "CVE-2023-0003", "status": "not_reached", "note": "out of rounds"}],
                                "exploited": [{"cve_id": "CVE-2021-0001", "technique": "overwrite", "command": "curl x",
                                               "evidence": "uid=0(root)", "impact": "root RCE", "steps": ["do x"]}],
                                "extra_findings": [], "loot": [], "next_steps": ["check the host"]})
    db.add(a)
    db.flush()
    from app.models import LiveStep  # noqa: E402
    db.add(LiveStep(assessment_id=a.id, step_no=1, status="attack", reasoning="probe",
                    command={"cve_id": "", "technique": "recon", "purpose": "headers",
                             "command": "docker run --rm --network host curlimages/curl -sI http://nas:8089/x",
                             "timeout_s": 30}, output="HTTP/1.1 200 OK", exit_code=0))
    db.commit()
    lid = a.id
    db.close()
    return lid

lid = seed_live("nas")
lj = c.get(f"/api/assessments/{lid}/export?format=json").json()
la = lj["assessment"]
assert la["status"] == "finished" and la["draft"] is False and la["verdict"] == "Vulnerable", la  # done live == finished
assert la["triage"]["status"] == "skipped" and "skipped" in la["note"].lower() or la["triage"]["status"] == "skipped", la
assert lj["summary"]["counts"] == {"confirmed": 1, "not affected": 1, "insufficient evidence": 1, "not assessed": 0}, lj["summary"]
st_by = {r["cve_id"]: r for r in lj["results"]}
assert st_by["CVE-2021-0001"]["status"] == "confirmed" and st_by["CVE-2022-0002"]["status"] == "not affected" \
    and st_by["CVE-2023-0003"]["status"] == "insufficient evidence", st_by
# sorted by reachability: confirmed -> insufficient evidence -> not affected; reachable + basis explain why
assert [r["cve_id"] for r in lj["results"]] == ["CVE-2021-0001", "CVE-2023-0003", "CVE-2022-0002"], lj["results"]
assert st_by["CVE-2021-0001"]["reachable"] == "yes" and st_by["CVE-2022-0002"]["reachable"] == "no" \
    and st_by["CVE-2023-0003"]["reachable"] == "unknown"
assert st_by["CVE-2021-0001"]["basis"] == "live proof" and "config-derived" in st_by["CVE-2022-0002"]["basis"]
# explicit conclusion + stop reason (a finished live run never looks like it stopped halfway)
assert la["conclusion"] == "EXPLOITED" and la["stop_reason"] == "decisive_proof", la
assert lj["summary"]["conclusion"] == "EXPLOITED" and lj["summary"]["cve_exploited"] == {"exploited": 1, "in_scope": 3}
assert st_by["CVE-2021-0001"]["kev"] == "Yes" and st_by["CVE-2022-0002"]["kev"] == "No" \
    and st_by["CVE-2023-0003"]["kev"] == "Unknown", {k: v["kev"] for k, v in st_by.items()}
assert lj["target"]["url"] == "http://nas:8089/x" and any("observed in the live run" in x["confidence"] for x in lj["services"])
assert lj["remediation"] and any("CVE-2021-0001" in x for x in lj["remediation"]), lj["remediation"]
lm = c.get(f"/api/assessments/{lid}/export").text
for needle in ("## Executive summary", "Triage skipped", "## Scope & target", "## Results (per CVE)", "Known exploited",
               "Yes", "No", "Unknown", "confirmed", "not affected", "insufficient evidence", "## Evidence",
               "## Final report", "## Remediation", "## CVEs (full descriptions)", "## Appendix B - Live attack rounds",
               "observed in the live run", "No triage report", "Conclusion", "Stop reason", "Reachable", "Basis",
               "EXPLOITED", "decisive_proof", "Yes (in KEV)", "No (not in KEV/NVD data at export)",
               "config-derived (not a black-box absence proof)"):
    assert needle in lm, needle
assert lm.index("## Executive summary") < lm.index("## Results (per CVE)") < lm.index("## Evidence") \
    < lm.index("## CVEs (full descriptions)") < lm.index("Live round 1"), "section order"
assert "## Live attack (real commands)" in lm and "Plain (Kali / no docker):" in lm
# real Word document (.docx): OOXML zip, not HTML
rx = c.get(f"/api/assessments/{lid}/export?format=docx")
assert rx.status_code == 200 and rx.content[:2] == b"PK", rx.headers
assert rx.headers["content-type"] == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
assert re.fullmatch(rf'attachment; filename="vulnloop-assessment-{lid}-nas-\d{{4}}-\d{{2}}-\d{{2}}\.docx"',
                    rx.headers["content-disposition"]), rx.headers
import io as _io  # noqa: E402
import zipfile as _zip  # noqa: E402
with _zip.ZipFile(_io.BytesIO(rx.content)) as z:
    names = z.namelist()
    assert "[Content_Types].xml" in names and "word/document.xml" in names, names
    xml = z.read("word/document.xml").decode("utf-8")
assert "VulnLoop report - assessment" in xml and "Executive summary" in xml and "CVE-2021-0001" in xml
# a running run without a conclusion is labelled DRAFT and keeps its 'no final report yet' note
did = seed("web-draft", report=False)
dm = c.get(f"/api/assessments/{did}/export").text
dj = c.get(f"/api/assessments/{did}/export?format=json").json()
assert "DRAFT" in dm and dj["assessment"]["draft"] is True and dj["summary"]["verdict"] is None
assert dj["assessment"]["conclusion"] == "INCONCLUSIVE" and dj["assessment"]["stop_reason"] == "in_progress", dj["assessment"]
assert "## Executive summary" in dm and "No final report yet" in dm
# --- Vietnamese report option (lang=vi): localised headings/labels/legends, `-vi-` in the filename ---
vi = c.get(f"/api/assessments/{lid}/export?format=md&lang=vi")
assert vi.status_code == 200 and vi.headers["content-type"] == "text/markdown; charset=utf-8"
assert re.fullmatch(rf'attachment; filename="vulnloop-assessment-{lid}-nas-vi-\d{{4}}-\d{{2}}-\d{{2}}\.md"',
                    vi.headers["content-disposition"]), vi.headers
vt = vi.text
for needle in ("## Tóm tắt điều hành", "## Phạm vi & mục tiêu", "## Kết quả (theo từng CVE)", "Đã bị khai thác thực tế",
               "## Bằng chứng", "## Báo cáo cuối", "## Khắc phục", "## CVE (mô tả đầy đủ)", "## Facts của máy chủ",
               "đã xác nhận", "không bị ảnh hưởng", "chưa đủ bằng chứng", "Chưa rõ", "Bỏ qua triage",
               "Lệnh thuần (Kali / không cần docker):", "Chú giải trạng thái:", "Kết luận | ", "Có lỗ hổng (Vulnerable)",
               "Lý do dừng", "Cơ sở", "Có thể chạm tới", "suy từ cấu hình", "Có (trong KEV)", "ĐÃ KHAI THÁC (EXPLOITED)",
               "đủ bằng chứng quyết định (decisive_proof)"):
    assert needle in vt, needle
assert "## Executive summary" not in vt and "## Results (per CVE)" not in vt
# data stays verbatim: AI summary, CVE description, live output, command
assert "Live summary text" in vt and "nginx flaw" in vt and "HTTP/1.1 200 OK" in vt and "curlimages/curl" in vt
# English stays the default: no Vietnamese in the default export
assert "Tóm tắt điều hành" not in lm
vd = c.get(f"/api/assessments/{lid}/export?format=docx&lang=vi")
assert vd.status_code == 200 and vd.content[:2] == b"PK"
assert "-nas-vi-" in vd.headers["content-disposition"], vd.headers
with _zip.ZipFile(_io.BytesIO(vd.content)) as z:
    vxml = z.read("word/document.xml").decode("utf-8")
assert "Tóm tắt điều hành" in vxml and "Đã bị khai thác thực tế" in vxml and "CVE-2021-0001" in vxml
# invalid lang -> 422; HTML .doc also supports vi
assert c.get(f"/api/assessments/{lid}/export?lang=fr").status_code == 422
vh = c.get(f"/api/assessments/{lid}/export?format=doc&lang=vi").text
assert "Tóm tắt điều hành" in vh and "<html>" in vh[:10]
print("ok: export checks passed")
