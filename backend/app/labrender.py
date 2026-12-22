"""Render the validated lab spec to text. The compose YAML and bash are BUILT HERE from validated values; the model's own
text is never copied into a file. Nothing in this module runs anything, pulls anything, or touches the executor.
"""
import shlex
import time

import yaml

from .labrepro import COMPOSE_FILE

CAPS = ["CHOWN", "DAC_OVERRIDE", "SETGID", "SETUID", "NET_BIND_SERVICE"]  # everything else is dropped
NETWORK = "vulnloop_lab"
TTL, MAX_CACHE = 3600, 100

SAFETY_NOTES = [
    "Review every line manually before running anything. This text was AI-generated and is NOT verified to reproduce the CVE.",
    "Run it ONLY on an isolated lab machine or VM. Never on production, a shared host, or a host reachable from the internet.",
    "Ports are published on 127.0.0.1 only (never 0.0.0.0), so nothing is reachable from other machines.",
    f"The containers use their own dedicated bridge network '{NETWORK}' (not the default bridge, not host networking). It is NOT "
    "internal: Docker cannot publish ports from an internal network, so the containers still have outbound internet access. "
    "Run the lab on a throwaway VM and firewall its egress if the software under test could phone home.",
    "No docker.sock, no privileged mode, no host bind mounts: only files written into the container's own filesystem. "
    "All Linux capabilities are dropped except a minimal set, and no-new-privileges is on.",
    "Use dummy data only. Do not put real credentials, customer data or production configuration into the lab.",
    "VulnLoop did not run, pull or download anything. External PoC links are for reading only: inspect the source code yourself first.",
]


class _Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):  # never emit &anchors / *aliases: the output must be plain, reviewable YAML
        return True


def _service_yaml(s: dict) -> dict:
    d: dict = {"image": s["image"], "container_name": f"vulnloop-lab-{s['name']}", "networks": [NETWORK], "restart": "no",
               "cap_drop": ["ALL"], "cap_add": list(CAPS), "security_opt": ["no-new-privileges:true"]}
    if s["ports"]:
        d["ports"] = [f"127.0.0.1:{h}:{c}" for h, c in s["ports"]]
    if s["env"]:
        d["environment"] = dict(s["env"])
    if s["files"]:  # inline config (compose `configs.content`): created inside the container, nothing is mounted from the host
        d["configs"] = [{"source": f"{s['name']}_{i}", "target": p} for i, (p, _) in enumerate(s["files"], 1)]
    return d


def compose_dict(spec: dict) -> dict:
    out: dict = {"services": {s["name"]: _service_yaml(s) for s in spec["services"]},
                 "networks": {NETWORK: {}}}  # dedicated bridge. NOT internal: an internal network cannot publish ports to the host
    configs = {f"{s['name']}_{i}": {"content": c} for s in spec["services"] for i, (_, c) in enumerate(s["files"], 1)}
    if configs:
        out["configs"] = configs
    return out


def render_compose(spec: dict, cve_id: str) -> str:
    head = ("# VulnLoop lab repro for " + cve_id + "\n# AI-generated TEXT. Review it, then run ONLY in an isolated lab. Never on production.\n"
            "# Ports bind to 127.0.0.1 only. Needs Docker Compose v2.23.1+ (inline `configs.content`).\n")
    body = yaml.dump(compose_dict(spec), Dumper=_Dumper, sort_keys=False, default_flow_style=False, allow_unicode=False, width=100)
    text = head + body
    # Proof: the file we show parses back (safe_load) to exactly the validated structure, so nothing was smuggled in.
    if yaml.safe_load(text) != compose_dict(spec):
        raise ValueError("generated YAML did not round-trip; refusing to show it")
    return text


def render_bash(spec: dict, cve_id: str) -> str:
    c = shlex.quote(COMPOSE_FILE)
    lines = [
        "#!/usr/bin/env bash",
        f"# Lab repro for {cve_id}. REVIEW EVERY LINE. Run ONLY in an isolated lab, never on production.",
        "# VulnLoop only generated this text; it has not run anything.",
        "set -euo pipefail", "",
        "# 0) Save the YAML tab as " + COMPOSE_FILE + " in an empty directory, then run this script from there.",
        "# 1) Pull the pinned images (needs Docker Compose v2.23.1+ for inline configs):",
        f"docker compose -f {c} pull", "",
        "# 2) Start the lab (ports are bound to 127.0.0.1 only):",
        f"docker compose -f {c} up -d", "",
    ]
    for n, st in enumerate(spec["steps"], 1):
        lines += [f"# step {n}: {st['purpose'] or 'check'}", st["line"], ""]
    if not spec["steps"]:
        lines += [f"docker compose -f {c} ps", ""]
    lines += ["# Cleanup (removes the lab containers and its network):", f"docker compose -f {c} down --volumes --remove-orphans", ""]
    return "\n".join(lines)


def safety_notes(spec: dict) -> list[str]:
    return SAFETY_NOTES + [f"Model assumption: {a}" for a in spec["assumptions"]]


# ---------- 1 h in-memory cache (the generated text is cheap to keep, the LLM call is not) ----------
_cache: dict = {}


def cache_get(key):
    hit = _cache.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    _cache.pop(key, None)
    return None


def cache_put(key, value) -> None:
    _cache[key] = (time.monotonic() + TTL, value)
    while len(_cache) > MAX_CACHE:
        _cache.pop(next(iter(_cache)))


def cache_clear() -> None:
    _cache.clear()
