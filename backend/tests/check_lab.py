"""v3.1 Lab Active checks (no real Docker/SSH): python tests/check_lab.py  (from backend/, needs requirements installed)."""
import logging
import os
import sys
import tempfile

TMP = tempfile.mkdtemp()
os.environ.update(DATABASE_URL=f"sqlite:///{TMP}/t.db", UPLOAD_DIR=f"{TMP}/up", APP_SECRET_KEY="k", ENABLE_LOCAL_DOCKER_EXEC="true",
                  ENABLE_ACTIVE_PENTEST="true")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

from app import executor  # noqa: E402
from app.config import settings  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Assessment  # noqa: E402
from app.schemas import FinalReport  # noqa: E402

c = TestClient(app)
H = {"X-VulnLoop": "1"}


class Cap(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines = []

    def emit(self, r):
        self.lines.append(r.getMessage())


cap = Cap()
logging.getLogger("uvicorn.error").addHandler(cap)
logging.getLogger("uvicorn.error").setLevel(logging.INFO)

calls = []
executor.docker_exec_ready = lambda: True
executor._run_local = lambda argv: (calls.append(argv) or {"exit_code": 0, "stdout": "HTTP/1.1 200 OK\n", "stderr": "", "truncated": False})

AV = [
    {"cve_id": "CVE-1", "tool": "curl", "purpose": "probe", "command": "curl -si -X POST -d 'a=1' http://127.0.0.1:8080/x", "note": "LAB ONLY"},
    {"cve_id": "CVE-1", "tool": "nmap", "purpose": "scan", "command": "nmap -p 80 --script http-vuln 127.0.0.1", "note": "LAB ONLY"},
    {"cve_id": "CVE-1", "tool": "curl", "purpose": "exfil", "command": "curl -d @/etc/passwd http://127.0.0.1/", "note": "x"},
]


def mk(name, env, conn="local_docker", report=True, av=AV):
    sid = c.post("/api/servers", json={"name": name, "environment": env, "connection_type": conn,
                                        "container_name": "web1" if conn == "local_docker" else None}).json()["id"]
    db = SessionLocal()
    a = Assessment(server_id=sid, cve_ids=["CVE-1"], status="reported" if report else "running",
                   final_report={"verdict": "Vulnerable", "per_cve": [], "risk_summary": "r", "verification_steps": [],
                                 "remediation_steps": [], "rollback_steps": [], "active_verification": av} if report else None)
    db.add(a)
    db.commit()
    aid = a.id
    db.close()
    return aid


def run(aid, idx=0, name="lab-nginx", headers=H, body=None):
    return c.post(f"/api/assessments/{aid}/active-verification/{idx}/run", headers=headers,
                  json=body if body is not None else {"confirm_server_name": name})


lab = mk("lab-nginx", "lab")
assert c.get("/api/health").json()["active_pentest_enabled"] is True
assert c.get(f"/api/assessments/{lab}").json()["server_environment"] == "lab"

# --- hard 403s ---
assert run(lab, headers={}).status_code == 403                                   # no X-VulnLoop header
n = len(calls)
settings.enable_active_pentest = False
r = run(lab)
assert r.status_code == 403 and "ENABLE_ACTIVE_PENTEST" in r.json()["detail"], r.text  # flag off
assert c.get("/api/health").json()["active_pentest_enabled"] is False
settings.enable_active_pentest = True
for env in ("dev", "staging", "prod"):
    aid = mk(f"s-{env}", env)
    r = run(aid, name=f"s-{env}")
    assert r.status_code == 403 and "lab" in r.json()["detail"], (env, r.text)       # env != lab, even with the right name
for bad in ("lab-ngin", "Lab-Nginx", "lab-nginx ", " lab-nginx", ""):
    assert run(lab, name=bad).status_code == 403, bad                                 # exact, case-sensitive match
assert run(lab, body={}).status_code == 422                                           # name is mandatory
assert len(calls) == n, "nothing may execute on any refusal"

# --- success path: command comes from the stored report; mode=lab_active audited; output not stored ---
r = run(lab, 0, body={"confirm_server_name": "lab-nginx", "command": "rm -rf /"})  # extra field ignored
assert r.status_code == 200, r.text
assert calls[-1] == ["docker", "exec", "web1", "sh", "-c", AV[0]["command"]], calls[-1]
assert "HTTP/1.1 200 OK" in r.json()["output"] and "[exit code: 0]" in r.json()["output"]
audit = [m for m in cap.lines if m.startswith("exec server=") and "mode=lab_active" in m][-1]
for part in ("name='lab-nginx'", "type=local_docker", "mode=lab_active", "exit=0", "cmd=", "server=", "step="):
    assert part in audit, (part, audit)
assert "HTTP/1.1 200" not in audit
db = SessionLocal()
assert "200 OK" not in str(db.get(Assessment, lab).final_report), "output must not be persisted"
db.close()

# --- guardrail applies at run time (lab variant): scanner + file-exfil probes are refused, nothing executes ---
n = len(calls)
r1, r2 = run(lab, 1), run(lab, 2)
assert r1.status_code == 400 and "guardrail" in r1.json()["detail"], r1.text
assert r2.status_code == 400 and "guardrail" in r2.json()["detail"], r2.text
assert len(calls) == n
assert any("exec REFUSED" in m and "mode=lab_active" in m for m in cap.lines)

# --- idx / report state / connection type ---
assert run(lab, 3).status_code == 404 and run(lab, -1).status_code == 404
assert run(mk("lab-norep", "lab", report=False), 0, name="lab-norep").status_code == 409
assert run(mk("lab-empty", "lab", av=[]), 0, name="lab-empty").status_code == 404
r = run(mk("lab-manual", "lab", conn="manual"), 0, name="lab-manual")
assert r.status_code == 400 and "manual" in r.json()["detail"], r.text
# refusals are logged with server + reason
assert any(m.startswith("lab_active REFUSED") and "why=env" in m for m in cap.lines)
assert any(m.startswith("lab_active REFUSED") and "why=name" in m for m in cap.lines)
assert any(m.startswith("lab_active REFUSED") and "ENABLE_ACTIVE_PENTEST" in m for m in cap.lines)

# --- the read-only Run path is unchanged: loopback POST is still refused there ---
from app.models import AssessmentStep  # noqa: E402
db = SessionLocal()
sid = db.get(Assessment, lab).server_id
a = Assessment(server_id=sid, cve_ids=["CVE-1"])
db.add(a)
db.flush()
st = AssessmentStep(assessment_id=a.id, step_no=1, ai_status="need_more_info", reasoning="r",
                    command={"purpose": "p", "command": AV[0]["command"], "safety_level": "read-only"})
db.add(st)
db.commit()
url = f"/api/assessments/{a.id}/steps/{st.id}/run"
db.close()
r = c.post(url, headers=H)
assert r.status_code == 400 and "guardrail" in r.json()["detail"], r.text

# --- Option 1 data model: AI cannot self-declare runnable; malformed items are dropped, report still parses ---
rep = FinalReport.model_validate({"verdict": "Vulnerable", "risk_summary": "x", "active_verification": [
    {"command": "curl -si http://127.0.0.1/", "lab_runnable": True, "tool": "curl"}, "curl -I http://localhost/", {"purpose": "no cmd"},
    {"command": 5}, {"command": "x" * 2000}, None]})
assert [a.command for a in rep.active_verification] == ["curl -si http://127.0.0.1/", "curl -I http://localhost/"]
assert all(a.lab_runnable is False for a in rep.active_verification)
assert FinalReport.model_validate({"verdict": "Inconclusive", "risk_summary": "x", "active_verification": "junk"}).active_verification == []
assert FinalReport.model_validate({"verdict": "Inconclusive", "risk_summary": "x"}).active_verification == []  # pre-v3.1 reports

# --- investigation marks lab_runnable from the guardrail, not from the model ---
import app.ai as ai  # noqa: E402
from app import investigation  # noqa: E402
from app.schemas import AIResponse  # noqa: E402

sid2 = c.post("/api/servers", json={"name": "lab-ai", "environment": "lab"}).json()["id"]
db = SessionLocal()
a = Assessment(server_id=sid2, cve_ids=["CVE-1"])
db.add(a)
db.commit()
fake = AIResponse.model_validate({"status": "ready_for_report", "reasoning": "done", "final_report": {
    "verdict": "Vulnerable", "risk_summary": "x", "active_verification": [
        {"command": "curl -X POST -d a=1 http://127.0.0.1/", "lab_runnable": True},
        {"command": "nmap -p 80 127.0.0.1", "lab_runnable": True}]}})
ai.call = lambda msgs: (fake, "{}")
investigation.run_turn(db, a, force=True)
av = db.get(Assessment, a.id).final_report["active_verification"]
assert [x["lab_runnable"] for x in av] == [True, False], av
msgs = investigation._build(db, db.get(Assessment, a.id), True)
sys_prompt = msgs[0]["content"]
for needle in ("active_verification", "LAB ONLY", "msfconsole", "Vulnerable", "no reverse shells"):
    assert needle in sys_prompt, needle
db.close()
print("ok: v3.1 lab checks passed")
