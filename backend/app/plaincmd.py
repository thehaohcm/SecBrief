"""PLAIN form of a live command = the same command run directly on Kali / a normal host (no `docker run` wrapper).

LIVE commands are usually `docker run --rm [--network ...] [-v /tmp:/tmp] <image> <args>`: the backend runs them with
the host docker CLI, but a human who wants to reproduce/test the attack on Kali just needs the bare tool command
(`curl ...`, `nmap ...`, `sh -c '...'`). `plain_command()` strips the wrapper; anything it cannot translate
(unknown image, non-docker command) returns None so the UI/export simply shows no extra line.
"""
import re
import shlex

_TOOLS = (("curl", "curl"), ("nmap", "nmap"), ("nuclei", "nuclei"), ("sqlmap", "sqlmap"), ("python", "python3"))
_VAL_FLAGS = {
    "--network", "--net", "-v", "--volume", "-e", "--env", "--entrypoint", "--name", "-w", "--workdir", "--user", "-u",
    "--cap-add", "--cap-drop", "--add-host", "--dns", "--hostname", "-h", "--label", "-l", "--platform", "-m", "--memory",
    "--cpus", "--ulimit", "--restart", "--pull", "--runtime", "--security-opt", "--log-driver", "--log-opt", "--pid",
    "--ipc", "--uts", "--device", "--group-add", "--link", "--expose", "-p", "--publish", "--env-file", "--tmpfs",
    "--shm-size", "--mount",
}
_LOCAL = re.compile(r"(?:127\.0\.0\.1|localhost)(?::(\d+))?")
_RUN = re.compile(r"\bdocker\s+run\b")
_CACHE: dict[tuple[str, str], tuple[float, object]] = {}  # (kind, container) -> (monotonic, value): one docker call per TTL
_TTL = 10.0


def _cached(kind: str, ctr: str, fn):
    """docker ps / inspect are slow and the UI re-renders every step on every poll: cache the lookup briefly."""
    import time
    hit = _CACHE.get((kind, ctr))
    now = time.monotonic()
    if hit and now - hit[0] < _TTL:
        return hit[1]
    val = fn(ctr)
    _CACHE[(kind, ctr)] = (now, val)
    return val


def _segments(s: str) -> list[tuple[str, str]]:
    """Split on top-level `;` / `&&` / `||` (quotes respected): one tool invocation per segment."""
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    q = None
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if q:
            buf.append(ch)
            if ch == "\\" and q == '"' and i + 1 < n:
                buf.append(s[i + 1]); i += 2; continue
            if ch == q:
                q = None
            i += 1; continue
        if ch in "'\"":
            q = ch; buf.append(ch); i += 1; continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch); buf.append(s[i + 1]); i += 2; continue
        if ch == ";":
            out.append(("".join(buf), ";")); buf = []; i += 1; continue
        if s[i:i + 2] in ("&&", "||"):
            out.append(("".join(buf), s[i:i + 2])); buf = []; i += 2; continue
        buf.append(ch); i += 1
    out.append(("".join(buf), ""))
    return out


def _word(s: str, i: int) -> tuple[str, int]:
    """Next shell word from i (stops at whitespace or an unquoted `;|&<>`); quotes are kept verbatim."""
    buf: list[str] = []
    q = None
    n = len(s)
    while i < n:
        ch = s[i]
        if q:
            buf.append(ch)
            if ch == "\\" and q == '"' and i + 1 < n:
                buf.append(s[i + 1]); i += 2; continue
            if ch == q:
                q = None
            i += 1; continue
        if ch in "'\"":
            q = ch; buf.append(ch); i += 1; continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch); buf.append(s[i + 1]); i += 2; continue
        if ch.isspace() or ch in ";|&<>":
            break
        buf.append(ch); i += 1
    return "".join(buf), i


def _unq(w: str) -> str:
    try:
        p = shlex.split(w)
        return p[0] if len(p) == 1 else w.strip("'\"")
    except ValueError:
        return w.strip("'\"")


def _tool(image: str) -> str | None:
    """Container image -> host tool (`""` = plain args, e.g. alpine). None = unknown image."""
    img = image.split("@", 1)[0]
    last = img.rsplit("/", 1)[-1]
    if ":" in last:
        img = img[: len(img) - len(last)] + last.rsplit(":", 1)[0]
    name = img.rsplit("/", 1)[-1].lower()
    if name == "alpine":
        return ""
    for needle, tool in _TOOLS:
        if needle in name:
            return tool
    return None


def _published_ports(ctr: str) -> dict[int, int]:
    """container port -> host published port (docker ps), empty when docker is unavailable."""
    from . import executor  # local import: keeps this module import-light (models/export call it)
    if not executor.docker_exec_ready():
        return {}
    r = executor._run_local(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"])
    if r.get("exit_code") != 0:
        return {}
    out: dict[int, int] = {}
    for line in (r.get("stdout") or "").splitlines():
        name, _, ports = line.partition("\t")
        if name.strip() != ctr:
            continue
        for hp, cp in re.findall(r":(\d+)->(\d+)/tcp", ports or ""):
            out[int(cp)] = int(hp)
    return out


def _container_ip(ctr: str) -> str | None:
    from . import executor
    if not executor.docker_exec_ready():
        return None
    r = executor._run_local(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", ctr])
    ips = (r.get("stdout") or "").split()
    return ips[0] if r.get("exit_code") == 0 and ips else None


def _rewrite_localhost(cmd: str, ctr: str) -> str:
    """`--network container:X` makes 127.0.0.1 = X's netns. On the host, reach X through its published host port or
    its container IP instead (so the plain command works without docker)."""
    pub = _cached("pub", ctr, _published_ports)
    ip = None if pub else _cached("ip", ctr, _container_ip)

    def sub(m: re.Match) -> str:
        cp = int(m.group(1) or 80)
        if cp in pub:
            return f"127.0.0.1:{pub[cp]}"
        if ip:
            return f"{ip}{':' + str(cp) if (m.group(1) or cp != 80) else ''}"
        return m.group(0)

    plain = _LOCAL.sub(sub, cmd)
    if not pub and not ip and _LOCAL.search(cmd):
        plain += f"   # 127.0.0.1 = container {ctr}: use its published host port or IP"
    return plain


def _convert(text: str) -> str:
    """One `;`/`&&` segment: `docker run ... <image> <args>` -> `<tool> <args>`."""
    m = re.match(r"(\s*)docker\s+run\b", text)
    if not m:
        return text
    lead, i = m.group(1), m.end()
    n = len(text)
    net, env, image = None, [], None
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            break
        w, j = _word(text, i)
        if not w:
            break
        if w.startswith("-"):
            name, eq, val = w.partition("=")
            if not eq and name in _VAL_FLAGS:
                k = j
                while k < n and text[k].isspace():
                    k += 1
                val, j = _word(text, k)
            if name in ("--network", "--net"):
                net = _unq(val)
            elif name in ("-e", "--env"):
                env.append(_unq(val))
            i = j
            continue
        image = _unq(w)
        i = j
        break
    if not image:
        return text
    args = text[i:].strip()
    try:
        toks = shlex.split(args)
    except ValueError:
        toks = []
    if toks and toks[0].rsplit("/", 1)[-1] in ("sh", "bash", "ash") and len(toks) >= 2 and toks[1] in ("-c", "-lc", "-ec"):
        payload = toks[2] if len(toks) > 2 else ""
        tail = " ".join(toks[3:])
        # keep `sh -c '<payload>'` (identical semantics: the trailing `2>&1 | head` stays on the outer shell)
        body = ("sh -c " + shlex.quote(payload) + (" " + tail if tail else "")).strip()
    else:
        tool = _tool(image)
        if tool is None:
            return text  # unknown image: keep the docker command as-is
        body = f"{tool} {args}".strip()
    if net and net.startswith("container:"):
        body = _rewrite_localhost(body, net.split(":", 1)[1].strip())
    if env:
        body = "env " + " ".join(shlex.quote(e) for e in env) + " " + body
    return lead + body


def plain_command(cmd: str | None) -> str | None:
    """Bare host command for a live command (`docker run ...` stripped), or None when there is nothing to strip."""
    if not cmd or not _RUN.search(cmd):
        return None
    out, changed = [], False
    for text, sep in _segments(cmd):
        new = _convert(text)
        if new != text:
            changed = True
        out.append(new + sep)
    res = "".join(out).strip()
    return res if changed and res and res != cmd.strip() else None
