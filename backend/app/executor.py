"""Run an AI-proposed command on the target. Called from an explicit user click (Run) or by the live mode loop.

Every command passes guardrail.check first (policy readonly | live). 30 s timeout (live: settings.live_cmd_timeout),
32 KB output cap. ponytail: blocklist is not a sandbox.
"""
import io
import logging
import os
import re
import shlex
import shutil
import subprocess
import threading
import time

from . import crypto, guardrail
from .config import settings

# uvicorn.error is configured at INFO, so audit lines show up in `docker compose logs`.
log = logging.getLogger("uvicorn.error")

TIMEOUT = 30
MAX_OUT = 32 * 1024
ERR_CAP = 4 * 1024  # stderr budget; stdout gets MAX_OUT minus whatever stderr used
DOCKER_SOCK = "/var/run/docker.sock"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")

DOCKER_HELP = (
    "Local Docker exec is disabled. To enable: (1) uncomment `- /var/run/docker.sock:/var/run/docker.sock` "
    "in docker-compose.yml, (2) set ENABLE_LOCAL_DOCKER_EXEC=true in .env, (3) run `docker compose up -d --build`. "
    "Note: docker.sock gives this container root-equivalent control of the host."
)


class ExecError(Exception):
    """status: 400 config/guardrail, 502 connection, 504 timeout."""

    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.message, self.status = message, status


def docker_exec_ready() -> bool:
    return settings.enable_local_docker_exec and os.path.exists(DOCKER_SOCK) and shutil.which("docker") is not None


def _require_docker(server) -> None:
    if not docker_exec_ready():
        raise ExecError(DOCKER_HELP, 400)
    if not server.container_name or not NAME_RE.match(server.container_name):
        raise ExecError("Invalid or missing container name.", 400)


def _result(out: bytes, err: bytes, exit_code, truncated: bool) -> dict:
    err = err[:ERR_CAP]
    room = max(MAX_OUT - len(err), 0)
    if len(out) > room:
        out, truncated = out[:room], True
    return {
        "exit_code": exit_code,
        "stdout": out.decode("utf-8", "replace"),
        "stderr": err.decode("utf-8", "replace"),
        "truncated": truncated,
    }


# ---------- local docker ----------

def _run_local(argv: list[str], timeout: int | None = None) -> dict:
    timeout = TIMEOUT if timeout is None else timeout
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    bufs = {"out": bytearray(), "err": bytearray()}
    caps = {"out": MAX_OUT, "err": ERR_CAP}
    over = threading.Event()

    def pump(stream, key):
        while True:
            chunk = stream.read1(8192)
            if not chunk:
                return
            bufs[key] += chunk
            if len(bufs[key]) > caps[key]:
                over.set()
                p.kill()
                return

    threads = [threading.Thread(target=pump, args=(p.stdout, "out"), daemon=True),
               threading.Thread(target=pump, args=(p.stderr, "err"), daemon=True)]
    for t in threads:
        t.start()
    try:
        p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()
        raise ExecError(f"Command timed out after {timeout}s.", 504) from None
    finally:
        for t in threads:
            t.join(timeout=2)
        p.stdout.close()
        p.stderr.close()
    return _result(bytes(bufs["out"]), bytes(bufs["err"]), None if over.is_set() else p.returncode, over.is_set())


def _with_remote_timeout(command: str, timeout: int) -> str:
    """Run the command under `timeout N sh -c '<cmd>'` ON THE TARGET, so a timeout (or an output-overflow kill) also
    kills the command's children; killing the local docker/ssh client alone leaves them running on the target.
    Only used for the live policy on POSIX targets (Windows cmd/PowerShell has no `timeout N sh -c`)."""
    return f"timeout {int(timeout)} sh -c {shlex.quote(command)}"


def _docker_exec(server, command: str, timeout: int | None = None, wrap: bool = False) -> dict:
    _require_docker(server)
    t = TIMEOUT if timeout is None else timeout
    inner = _with_remote_timeout(command, t) if wrap else command
    # List args, no host shell. Name is regex-validated and starts alnum, so it cannot be parsed as a flag.
    res = _run_local(["docker", "exec", server.container_name, "sh", "-c", inner], t + 5 if wrap else t)
    err = res["stderr"].lower()
    if res["exit_code"] in (125, 126, 127) and ("no such container" in err or "is not running" in err):
        raise ExecError(res["stderr"].strip()[:300] or "docker exec failed", 502)
    if res["exit_code"] == 125:  # docker CLI/daemon failure, not the inner command
        raise ExecError(res["stderr"].strip()[:300] or "docker exec failed", 502)
    if res["exit_code"] in (126, 127) and 'exec: "sh"' in err:
        raise ExecError("Container has no `sh` (distroless?). Use manual mode for this server.", 502)
    return res


# ---------- ssh ----------

def _paramiko():
    import paramiko

    return paramiko


def _load_pkey(text: str):
    paramiko = _paramiko()
    text = text.replace("\r\n", "\n").strip() + "\n"
    for cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return cls.from_private_key(io.StringIO(text))
        except paramiko.PasswordRequiredException:
            raise ExecError("Private keys with a passphrase are not supported yet. Use an unencrypted key or a password.", 400) from None
        except (paramiko.SSHException, ValueError):
            continue
    raise ExecError("Unrecognised private key (use an OpenSSH/PEM Ed25519, ECDSA or RSA key).", 400)


def _policy(server, allow_pin: bool):
    """TOFU: first successful Test pins the host key; afterwards any other key is refused."""
    paramiko = _paramiko()

    class Policy(paramiko.MissingHostKeyPolicy):
        new_key: str | None = None

        def missing_host_key(self, client, hostname, key):
            presented = f"{key.get_name()} {key.get_base64()}"
            if server.ssh_host_key:
                if presented != server.ssh_host_key:
                    raise ExecError(
                        "SSH host key CHANGED since it was pinned (possible MITM, or server reinstalled). "
                        "If expected, click 'Reset host key' and Test again.", 502)
            elif allow_pin:
                self.new_key = presented
            else:
                raise ExecError("SSH host key not pinned yet. Click 'Test connection' first and verify the fingerprint.", 400)

    return Policy()


def _ssh_connect(server, allow_pin: bool):
    paramiko = _paramiko()
    if not (server.ssh_host and server.ssh_user and server.ssh_auth_type and server.ssh_secret_encrypted):
        raise ExecError("SSH settings incomplete (host, user, auth type and secret are required).", 400)
    try:
        secret = crypto.decrypt(server.ssh_secret_encrypted)
    except crypto.CryptoError as e:
        raise ExecError(str(e), 400) from None
    pkey = _load_pkey(secret) if server.ssh_auth_type == "private_key" else None
    policy = _policy(server, allow_pin)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(policy)
    try:
        client.connect(
            server.ssh_host, port=server.ssh_port or 22, username=server.ssh_user,
            password=secret if pkey is None else None, pkey=pkey,
            look_for_keys=False, allow_agent=False, timeout=10, banner_timeout=10, auth_timeout=10,
        )
    except ExecError:
        client.close()
        raise
    except paramiko.AuthenticationException:
        client.close()
        raise ExecError("SSH authentication failed.", 502) from None
    except (paramiko.SSHException, OSError, EOFError) as e:
        client.close()
        raise ExecError(f"SSH connection failed: {e}"[:300], 502) from None
    return client, policy


def _ssh_exec(client, command: str, timeout: int | None = None) -> dict:
    paramiko = _paramiko()
    timeout = TIMEOUT if timeout is None else timeout
    deadline = time.monotonic() + timeout
    try:
        chan = client.get_transport().open_session(timeout=10)
        chan.exec_command(command)
        if hasattr(chan, "shutdown_write"):
            chan.shutdown_write()  # EOF on stdin: a command that reads input fails fast instead of hanging until timeout
    except (paramiko.SSHException, OSError, EOFError) as e:
        raise ExecError(f"SSH exec failed: {e}"[:300], 502) from None
    out, err, truncated = bytearray(), bytearray(), False
    try:
        while True:
            got = False
            if chan.recv_ready():
                out += chan.recv(8192)
                got = True
            if chan.recv_stderr_ready():
                err += chan.recv_stderr(8192)
                got = True
            if len(out) > MAX_OUT or len(err) > ERR_CAP:
                truncated = True
                break
            if chan.exit_status_ready() and not chan.recv_ready() and not chan.recv_stderr_ready():
                break
            if time.monotonic() > deadline:
                raise ExecError(f"Command timed out after {timeout}s.", 504)
            if not got:
                time.sleep(0.05)
        code = chan.recv_exit_status() if (not truncated and chan.exit_status_ready()) else None
    finally:
        chan.close()
    return _result(bytes(out), bytes(err), code, truncated)


# ---------- public API ----------

def test_connection(server) -> dict:
    """-> {ok, message, new_host_key?}. Never raises for connectivity problems."""
    try:
        if server.connection_type == "local_docker":
            _require_docker(server)
            r = _run_local(["docker", "inspect", "-f", "{{.State.Running}}", server.container_name])
            if r["exit_code"] != 0:
                return {"ok": False, "message": (r["stderr"].strip() or "container not found")[:300]}
            if r["stdout"].strip() != "true":
                return {"ok": False, "message": f"Container '{server.container_name}' exists but is not running."}
            r = _docker_exec(server, "echo ok")
            ok = r["exit_code"] == 0 and r["stdout"].strip() == "ok"
            return {"ok": ok, "message": "Container reachable, exec works." if ok else (r["stderr"].strip() or "exec failed")[:300]}
        if server.connection_type == "ssh":
            client, policy = _ssh_connect(server, allow_pin=True)
            try:
                r = _ssh_exec(client, "echo ok")
            finally:
                client.close()
            ok = r["exit_code"] == 0 and r["stdout"].strip() == "ok"
            res = {"ok": ok, "message": "SSH login OK, exec works." if ok else "Connected but `echo ok` failed."}
            if ok and policy.new_key:
                res["new_host_key"] = policy.new_key
                res["message"] += " Host key pinned: verify the fingerprint matches your server."
            return res
        return {"ok": False, "message": "Server is in manual mode: nothing to test."}
    except ExecError as e:
        return {"ok": False, "message": e.message}


def run_command(server, command: str, step_id: int | None = None, policy: str = "readonly",
                timeout: int | None = None) -> dict:
    """Guardrail -> execute -> {exit_code, stdout, stderr, truncated}. Raises ExecError.

    policy "readonly" (triage: nothing may change) or "live" (ENABLE_LIVE_EXEC: real attack, irreversible
    destruction still blocked). The caller enforces the feature flag; this only re-checks the command.
    """
    reason = guardrail.check(command, policy=policy)
    if reason:
        log.warning("exec REFUSED server=%s step=%s policy=%s reason=%s cmd=%r", server.id, step_id, policy, reason, command[:300])
        raise ExecError(f"Blocked by guardrail: {reason}", 400)
    if server.connection_type not in ("local_docker", "ssh"):
        raise ExecError("This server is in manual mode; run the command yourself and paste the output.", 400)
    timeout = TIMEOUT if timeout is None else int(timeout)
    windows = "windows" in (server.os or "").lower()
    wrap = policy == "live" and not windows  # on-target timeout wrapper, POSIX only
    started = time.monotonic()
    code = "error"
    try:
        if server.connection_type == "local_docker":
            res = _docker_exec(server, command, timeout, wrap=wrap)
        else:
            client, _ = _ssh_connect(server, allow_pin=False)
            try:
                res = _ssh_exec(client, _with_remote_timeout(command, timeout) if wrap else command,
                                timeout + 5 if wrap else timeout)
            finally:
                client.close()
        code = res["exit_code"]
        return res
    finally:  # audit: what ran and the result code; never the output or any secret
        log.info("exec server=%s name=%r type=%s step=%s policy=%s exit=%s ms=%d cmd=%r", server.id, server.name,
                 server.connection_type, step_id, policy, code, (time.monotonic() - started) * 1000, command[:300])


def format_output(res: dict) -> str:
    """Text for the 'paste output' textarea."""
    parts = [res["stdout"].rstrip("\n")]
    if res["stderr"].strip():
        parts.append("[stderr]\n" + res["stderr"].rstrip("\n"))
    if res["truncated"]:
        parts.append(f"[output truncated at {MAX_OUT // 1024} KB]")
    parts.append(f"[exit code: {res['exit_code'] if res['exit_code'] is not None else 'n/a'}]")
    return "\n".join(p for p in parts if p)
