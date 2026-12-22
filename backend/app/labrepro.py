"""Lab Repro Script: validate the model's JSON spec against an ALLOWLIST. TEXT ONLY: nothing here runs or pulls anything.

The model cannot add privileged/docker.sock/0.0.0.0/host mounts/arbitrary commands: the schema has no field for them, and
labrender.py rebuilds the compose YAML and bash itself from the validated values.
"""
import re

from .labrules import Reject, check_image, scan

COMPOSE_FILE = "docker-compose.lab.yml"
MAX_SERVICES, MAX_PORTS, MAX_ENV, MAX_FILES, MAX_STEPS, MAX_ASSUME = 3, 3, 10, 4, 6, 5
HOST_LO, HOST_HI = 18000, 18999  # published ONLY on 127.0.0.1
_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,30}$")
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_PATH = re.compile(r"^/[A-Za-z0-9._@+-]+(?:/[A-Za-z0-9._@+-]+)*$")
_BAD_PATH = ("/proc", "/sys", "/dev", "/run", "/var/run")
_CTRL = re.compile(r"[\x00-\x1f\x7f]+")


def only(d: dict, allowed: set, what: str) -> None:
    extra = sorted(set(d) - allowed)
    if extra:  # privileged / volumes / network_mode / command / cap_add ... are deliberately not part of the schema
        raise Reject(f"unsupported key(s) {extra} in {what}; allowed: {sorted(allowed)}")


def text(v, what: str, limit: int) -> str:
    if not isinstance(v, str):
        raise Reject(f"{what} must be a string")
    return _CTRL.sub(" ", v).strip()[:limit]


def _int(v, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _ports(s: dict, hosts: set) -> list:
    out = []
    for p in s.get("ports") or []:
        if not isinstance(p, dict):
            raise Reject("ports must be [{host, container}]")
        only(p, {"host", "container"}, "port")
        h, c = p.get("host"), p.get("container")
        if not _int(h, HOST_LO, HOST_HI):
            raise Reject(f"host port {h!r} must be an integer in {HOST_LO}-{HOST_HI} (it is bound to 127.0.0.1 only)")
        if not _int(c, 1, 65535):
            raise Reject(f"container port {c!r} must be 1-65535")
        if h in hosts:
            raise Reject(f"host port {h} is used twice")
        hosts.add(h)
        out.append((h, c))
    if len(out) > MAX_PORTS:
        raise Reject(f"at most {MAX_PORTS} ports per service")
    return out


def _env(s: dict) -> dict:
    env = s.get("env") or {}
    if not isinstance(env, dict) or len(env) > MAX_ENV:
        raise Reject(f"env must be an object with at most {MAX_ENV} entries")
    out = {}
    for k, v in env.items():
        if not _ENV_KEY.fullmatch(k) or not isinstance(v, (str, int, float)) or isinstance(v, bool) or len(str(v)) > 200:
            raise Reject(f"env {k!r}: key must be NAME_LIKE_THIS and value a short string/number (use dummy lab values)")
        out[k] = str(v)
    return out


def _files(s: dict) -> list:
    out = []
    for f in s.get("files") or []:
        if not isinstance(f, dict):
            raise Reject("files must be [{path, content}]")
        only(f, {"path", "content"}, "file")
        path, content = f.get("path"), f.get("content")
        if (not isinstance(path, str) or not _PATH.fullmatch(path) or len(path) > 200 or ".." in path.split("/")
                or any(path == b or path.startswith(b + "/") for b in _BAD_PATH)):
            raise Reject(f"file path {str(path)[:60]!r} must be an absolute path inside the container (not /proc /sys /dev /run)")
        if not isinstance(content, str) or len(content) > 4000:
            raise Reject("file content must be a string up to 4000 characters")
        out.append((path, content.replace("\r\n", "\n")))
    if len(out) > MAX_FILES:
        raise Reject(f"at most {MAX_FILES} files per service")
    return out


def service(s, seen: set, hosts: set) -> dict:
    if not isinstance(s, dict):
        raise Reject("each service must be an object")
    only(s, {"name", "image", "ports", "env", "files"}, "service")
    name = s.get("name")
    if not isinstance(name, str) or not _NAME.fullmatch(name) or name in seen:
        raise Reject(f"service name {name!r} must be unique, lowercase, like 'web' or 'app-1'")
    seen.add(name)
    problem = check_image(s.get("image"))
    if problem:
        raise Reject(problem)
    return {"name": name, "image": s["image"], "ports": _ports(s, hosts), "env": _env(s), "files": _files(s)}


_LOOP_URL = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\]):(\d{2,5})(?:[/?#]\S*)?$", re.I)


def _curl_ok(cmd: str, published: set) -> None:
    """A read-only curl against a port THIS lab publishes. BOTH guardrail modes must pass: the read-only one forbids
    -X/-d/-o/-F/-T, the lab one forces loopback-only URLs and an option allowlist."""
    import shlex

    from . import guardrail

    for lab in (False, True):
        why = guardrail.check(cmd, lab=lab)
        if why:
            raise Reject(f"curl step rejected by guardrail: {why}")
    try:
        toks = shlex.split(cmd)
    except ValueError:
        raise Reject("curl step has unbalanced quotes") from None
    if not toks or toks[0] != "curl":
        raise Reject("a curl step must start with 'curl'")
    urls = [t for t in toks[1:] if re.match(r"(?i)^(https?://|localhost|127\.|\[::1\])", t)]
    if not urls:
        raise Reject("curl step needs a URL like http://127.0.0.1:18080/ with an explicit published port")
    for u in urls:
        m = _LOOP_URL.fullmatch(u)
        if not m or int(m.group(1)) not in published:
            raise Reject(f"curl URL {u[:60]!r} must be http(s)://127.0.0.1:<one of the published ports {sorted(published)}>")


def step(st, names: set, published: set) -> dict:
    import shlex

    from . import guardrail

    if not isinstance(st, dict):
        raise Reject("each step must be an object")
    only(st, {"kind", "service", "purpose", "command"}, "step")
    kind, svc = st.get("kind"), st.get("service")
    purpose = text(st.get("purpose", ""), "purpose", 160)
    cmd = text(st.get("command", ""), "command", 300)
    if kind == "curl":
        _curl_ok(cmd, published)
        return {"purpose": purpose, "line": cmd}
    if svc not in names:
        raise Reject(f"step service {svc!r} must be one of {sorted(names)}")
    if kind == "logs":
        return {"purpose": purpose, "line": f"docker compose -f {COMPOSE_FILE} logs --no-color --tail 100 {svc}"}
    if kind == "exec":
        why = guardrail.check(cmd)
        if why:
            raise Reject(f"exec step rejected by guardrail: {why} (read-only commands only)")
        return {"purpose": purpose, "line": f"docker compose -f {COMPOSE_FILE} exec -T {svc} sh -c {shlex.quote(cmd)}"}
    raise Reject(f"step kind {kind!r} must be one of curl, exec, logs")


def parse_spec(obj) -> dict:
    """Model JSON -> normalised spec, or Reject with a reason the model can act on (it gets one corrective retry)."""
    if not isinstance(obj, dict):
        raise Reject("top level must be a JSON object")
    scan(obj, [0])
    only(obj, {"services", "steps", "assumptions"}, "top level")
    raw = obj.get("services")
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_SERVICES:
        raise Reject(f"services must be a list of 1-{MAX_SERVICES} objects")
    seen, hosts = set(), set()
    services = [service(s, seen, hosts) for s in raw]
    steps_raw = obj.get("steps") or []
    if not isinstance(steps_raw, list) or len(steps_raw) > MAX_STEPS:
        raise Reject(f"steps must be a list of at most {MAX_STEPS}")
    steps = [step(s, seen, hosts) for s in steps_raw]
    assume = obj.get("assumptions") or []
    if not isinstance(assume, list):
        raise Reject("assumptions must be a list of strings")
    notes = [text(x, "assumption", 300) for x in assume[:MAX_ASSUME] if isinstance(x, str) and x.strip()]
    return {"services": services, "steps": steps, "assumptions": notes}
