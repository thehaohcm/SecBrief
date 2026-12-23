"""v3 checks (no real Docker/SSH): python tests/check_exec.py  (from backend/, needs requirements installed)."""
import importlib
import os
import sqlite3
import sys
import tempfile

TMP = tempfile.mkdtemp()
os.environ.update(
    DATABASE_URL=f"sqlite:///{TMP}/t.db", UPLOAD_DIR=f"{TMP}/up", APP_SECRET_KEY="test-key-1", ENABLE_LOCAL_DOCKER_EXEC="true",
)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# --- migration: an old (v2) servers table keeps its rows and gains the new columns ---
con = sqlite3.connect(f"{TMP}/t.db")
con.execute("CREATE TABLE servers (id INTEGER PRIMARY KEY, name VARCHAR(200) UNIQUE, os VARCHAR(200), environment VARCHAR(20),"
            " tags JSON, notes TEXT, created_at DATETIME, updated_at DATETIME)")
con.execute("INSERT INTO servers VALUES (1,'legacy','Ubuntu','prod','[]','n','2024-01-01','2024-01-01')")
con.commit()
con.close()

from fastapi.testclient import TestClient  # noqa: E402

from app import crypto, executor  # noqa: E402
from app.db import SessionLocal, ensure_columns  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Assessment, AssessmentStep, Server  # noqa: E402

ensure_columns()  # main already ran it once: must be idempotent
c = TestClient(app)
H = {"X-VulnLoop": "1"}
old = c.get("/api/servers/1").json()
assert old["name"] == "legacy" and old["connection_type"] == "manual" and old["ssh_port"] == 22 and old["has_secret"] is False, old

# --- crypto + API never leaks secrets ---
assert crypto.decrypt(crypto.encrypt("pw")) == "pw"
r = c.post("/api/servers", json={"name": "web", "connection_type": "ssh", "ssh_host": "10.0.0.5", "ssh_user": "ops",
                                  "ssh_auth_type": "password", "ssh_secret": "S3cr3t-PLAIN"})
assert r.status_code == 201, r.text
sid = r.json()["id"]
for body in (r.text, c.get(f"/api/servers/{sid}").text, c.get("/api/servers").text):
    assert "S3cr3t-PLAIN" not in body and "ssh_secret" not in body and "encrypted" not in body, body
assert r.json()["has_secret"] is True
raw = sqlite3.connect(f"{TMP}/t.db").execute("SELECT ssh_secret_encrypted FROM servers WHERE id=?", (sid,)).fetchone()[0]
assert raw and "S3cr3t-PLAIN" not in raw
# blank secret on edit keeps it; switching auth type drops it; non-ssh wipes ssh fields
base = {"name": "web", "connection_type": "ssh", "ssh_host": "10.0.0.5", "ssh_user": "ops", "ssh_auth_type": "password"}
assert c.put(f"/api/servers/{sid}", json=base).json()["has_secret"] is True
assert c.put(f"/api/servers/{sid}", json={**base, "ssh_auth_type": "private_key"}).json()["has_secret"] is False
j = c.put(f"/api/servers/{sid}", json={"name": "web", "connection_type": "manual"}).json()
assert j["ssh_host"] is None and j["has_secret"] is False
# validation
assert c.post("/api/servers", json={"name": "x", "connection_type": "ssh"}).status_code == 422
assert c.post("/api/servers", json={"name": "x", "connection_type": "local_docker", "container_name": "--privileged"}).status_code == 422
assert c.post("/api/servers", json={"name": "x", "connection_type": "local_docker", "container_name": "a b"}).status_code == 422
# no APP_SECRET_KEY -> clear 400 on save
executor.settings.app_secret_key = ""
r = c.post("/api/servers", json={"name": "nokey", "connection_type": "ssh", "ssh_host": "h", "ssh_user": "u",
                                  "ssh_auth_type": "password", "ssh_secret": "x"})
assert r.status_code == 400 and "APP_SECRET_KEY" in r.json()["detail"], r.text
executor.settings.app_secret_key = "test-key-1"
# a changed key makes old secrets unreadable -> clear message, no crash
did = c.post("/api/servers", json={"name": "d", "connection_type": "local_docker", "container_name": "web1"}).json()["id"]
s1 = c.post("/api/servers", json={"name": "s1", "connection_type": "ssh", "ssh_host": "h", "ssh_user": "u",
                                   "ssh_auth_type": "password", "ssh_secret": "x"}).json()["id"]
executor.settings.app_secret_key = "other"
t = c.post(f"/api/servers/{s1}/test-connection", headers=H).json()
assert t["ok"] is False and "Re-enter" in t["message"], t
executor.settings.app_secret_key = "test-key-1"

# --- CSRF header required ---
for url, m in ((f"/api/servers/{did}/test-connection", "post"), (f"/api/servers/{did}/ssh-host-key", "delete"),
               ("/api/assessments/1/steps/1/run", "post")):
    assert getattr(c, m)(url).status_code == 403, url

# --- docker exec: opt-in, list args, command from DB only ---
calls = []


def fake_run(argv, timeout=None):
    calls.append(argv)
    if argv[:2] == ["docker", "inspect"]:
        return {"exit_code": 0, "stdout": "true\n", "stderr": "", "truncated": False}
    out = "ok\n" if argv[-1] == "echo ok" else "nginx/1.18\n"
    return {"exit_code": 0, "stdout": out, "stderr": "", "truncated": False}


db = SessionLocal()
a = Assessment(server_id=did, cve_ids=["CVE-2021-0001"])
db.add(a)
db.flush()
CMD = {"purpose": "p", "command": "nginx -v 2>&1", "safety_level": "read-only"}
st = AssessmentStep(assessment_id=a.id, step_no=1, ai_status="need_more_info", reasoning="r", command=CMD)
st2 = AssessmentStep(assessment_id=a.id, step_no=2, ai_status="need_more_info", reasoning="r", command=CMD)
db.add_all([st, st2])
db.commit()
aid, step1, step2 = a.id, st.id, st2.id
db.close()
run = f"/api/assessments/{aid}/steps/{step2}/run"

executor.docker_exec_ready = lambda: False
r = c.post(run, headers=H)
assert r.status_code == 400 and "docker.sock" in r.json()["detail"], r.text  # opt-in hint
executor.docker_exec_ready = lambda: True
executor._run_local = fake_run
r = c.post(run, headers=H, json={"command": "rm -rf /"})  # body is ignored: command comes from the DB
assert r.status_code == 200, r.text
assert calls[-1] == ["docker", "exec", "web1", "sh", "-c", "nginx -v 2>&1"], calls[-1]
assert "nginx/1.18" in r.json()["output"] and "[exit code: 0]" in r.json()["output"]
assert c.post(f"/api/assessments/{aid}/steps/{step1}/run", headers=H).status_code == 409  # not the latest step
db = SessionLocal()  # tampered stored command: guardrail must re-check at run time
db.get(AssessmentStep, step2).command = {**CMD, "command": "rm -rf /tmp/x"}
db.commit()
n = len(calls)
r = c.post(run, headers=H)
assert r.status_code == 400 and "guardrail" in r.json()["detail"] and len(calls) == n, r.text
# manual servers cannot run
mid = c.post("/api/servers", json={"name": "m"}).json()["id"]
a2 = Assessment(server_id=mid, cve_ids=["CVE-1"])
db.add(a2)
db.flush()
s_m = AssessmentStep(assessment_id=a2.id, step_no=1, ai_status="need_more_info", reasoning="r", command={**CMD, "command": "uname -a"})
db.add(s_m)
db.commit()
a2id, smid = a2.id, s_m.id
db.close()
r = c.post(f"/api/assessments/{a2id}/steps/{smid}/run", headers=H)
assert r.status_code == 400 and "manual" in r.json()["detail"], r.text
assert c.get(f"/api/assessments/{a2id}").json()["connection_type"] == "manual"
# test-connection: failing inspect -> ok false; healthy -> ok true
executor._run_local = lambda argv, timeout=None: ({"exit_code": 1, "stdout": "", "stderr": "Error: No such container: web1", "truncated": False}
                                                  if argv[1] == "inspect" else fake_run(argv))
assert c.post(f"/api/servers/{did}/test-connection", headers=H).json()["ok"] is False
executor._run_local = fake_run
assert c.post(f"/api/servers/{did}/test-connection", headers=H).json()["ok"] is True

# --- real subprocess (reload drops the mocks): 32 KB cap and timeout ---
importlib.reload(executor)
r = executor._run_local([sys.executable, "-c", "print('a'*200000)"])
assert r["truncated"] and len(r["stdout"]) <= executor.MAX_OUT, len(r["stdout"])
executor.TIMEOUT = 1
try:
    executor._run_local([sys.executable, "-c", "import time; time.sleep(5)"])
    raise SystemExit("timeout not enforced")
except executor.ExecError as e:
    assert e.status == 504
executor.TIMEOUT = 30
# grep/find exit 1 with no output = nothing matched: must not read like a failure in the textarea
assert "nothing matched" in executor.format_output({"exit_code": 1, "stdout": "", "stderr": "", "truncated": False})
assert executor.format_output({"exit_code": 0, "stdout": "ok\n", "stderr": "", "truncated": False}) == "ok\n[exit code: 0]"
# minimal containers: `ss: not found` (exit 127) must carry the missing tool name + a hint for the AI
out = executor.format_output({"exit_code": 127, "stdout": "", "stderr": "sh: 1: ss: not found\n", "truncated": False})
assert "[exit code: 127]" in out and "'ss' is not installed" in out and "do not propose `ss` again" in out, out
out = executor.format_output({"exit_code": 127, "stdout": "", "stderr": "bash: curl: command not found\n", "truncated": False})
assert "'curl' is not installed" in out, out
assert executor._missing_tool("sh: 1: foo: not found") == "foo" and executor._missing_tool("ls: cannot access x") == ""
# a broken pipeline is not a missing tool (was reported as `-40 is not installed` before)
assert executor._missing_tool("sh: 1: path | head -40: not found") == ""
out = executor.format_output({"exit_code": 127, "stdout": "", "stderr": "sh: 1: path | head -40: not found\nwrite /dev/stdout: broken pipe\n", "truncated": False})
assert "[hint:" not in out, out  # no bogus `-40 is not installed` hint

# --- ssh: TOFU pin, host key mismatch ---
class Key:
    def get_name(self): return "ssh-ed25519"
    def get_base64(self): return "AAAAKEY1"


class Key2(Key):
    def get_base64(self): return "AAAAEVIL"


srv = Server(name="t", connection_type="ssh", ssh_host_key=None)
p = executor._policy(srv, allow_pin=True)
p.missing_host_key(None, "h", Key())
assert p.new_key == "ssh-ed25519 AAAAKEY1"
try:
    executor._policy(srv, allow_pin=False).missing_host_key(None, "h", Key())
    raise SystemExit("unpinned key accepted for Run")
except executor.ExecError as e:
    assert "Test connection" in e.message
srv.ssh_host_key = "ssh-ed25519 AAAAKEY1"
executor._policy(srv, False).missing_host_key(None, "h", Key())  # same key: fine
try:
    executor._policy(srv, False).missing_host_key(None, "h", Key2())
    raise SystemExit("changed host key accepted")
except executor.ExecError as e:
    assert "CHANGED" in e.message

# --- ssh: private key parsing ---
from cryptography.hazmat.primitives import serialization as ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402

k = ed25519.Ed25519PrivateKey.generate()
plain = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()).decode()
locked = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.BestAvailableEncryption(b"pw")).decode()
assert executor._load_pkey(plain)
for bad, word in ((locked, "passphrase"), ("not a key", "Unrecognised")):
    try:
        executor._load_pkey(bad)
        raise SystemExit(f"accepted: {word}")
    except executor.ExecError as e:
        assert e.status == 400 and word in e.message, e.message


# --- ssh: output cap + exec path via fake channel ---
class Chan:
    def __init__(self, data): self.data = data
    def recv_ready(self): return bool(self.data)
    def recv_stderr_ready(self): return False
    def exit_status_ready(self): return True
    def recv(self, n): d, self.data = self.data[:n], self.data[n:]; return d
    def recv_exit_status(self): return 0
    def exec_command(self, cmd): pass
    def close(self): pass


class Client:
    def __init__(self, data): self.ch = Chan(data)
    def get_transport(self): return self
    def open_session(self, timeout=None): return self.ch
    def close(self): pass


res = executor._ssh_exec(Client(b"x" * 200000), "cat big")
assert res["truncated"] and len(res["stdout"]) <= executor.MAX_OUT
res = executor._ssh_exec(Client(b"hello\n"), "echo hello")
assert res == {"exit_code": 0, "stdout": "hello\n", "stderr": "", "truncated": False}, res

# Run uses the pinned-key path only (allow_pin=False) and the guardrail runs first
seen = []
executor._ssh_connect = lambda server, allow_pin: (seen.append(allow_pin) or Client(b"ok\n"), None)
srv.connection_type, srv.id = "ssh", 9
assert executor.run_command(srv, "uname -a")["stdout"] == "ok\n" and seen == [False]
try:
    executor.run_command(srv, "cat /etc/shadow")
    raise SystemExit("guardrail skipped")
except executor.ExecError as e:
    assert e.status == 400 and len(seen) == 1
print("ok: v3 exec/crypto/migration checks passed")
