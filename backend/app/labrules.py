"""Shared checks for AI-generated lab files. TEXT ONLY: nothing in this app runs, pulls or mounts anything from them.

The model returns JSON; labrepro.py REBUILDS the compose YAML and the bash from validated fields (allowlist), so a model
can never add `privileged`, a docker.sock mount, a 0.0.0.0 port or an arbitrary command. PAYLOAD is a second layer.
"""
import re

REGISTRIES = {"docker.io", "ghcr.io", "quay.io", "mcr.microsoft.com", "registry.k8s.io", "gcr.io", "public.ecr.aws", "registry.gitlab.com"}
MAX_NODES, MAX_DEPTH, MAX_STR = 3000, 8, 4000  # caps on the size/nesting of what the model may send

# Reverse shells, droppers and host-escape helpers. Matched against every string the model sends.
PAYLOAD = re.compile(
    r"/dev/(?:tcp|udp)|\bnc(?:at)?\b|\bnetcat\b|\bsocat\b|\bmkfifo\b|\b(?:ba|z|da|k)?sh\s+-i\b|\bbase64\b|\beval\b"
    r"|(?:curl|wget)\b[^|]*\|\s*(?:ba|z|da)?sh\b|docker\.sock|\bchroot\b|\bnsenter\b|/proc/|\bsudo\b"
    r"|\bpython[\d.]*\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b|\bphp\s+-r\b",
    re.I,
)

_IMAGE = re.compile(
    r"^(?:(?P<reg>[a-z0-9][a-z0-9.-]*(?::\d+)?)/)?(?P<path>[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*)"
    r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9._-]{0,127}))?(?:@sha256:[a-f0-9]{64})?$"
)


class Reject(ValueError):
    """The model's output was rejected. ValueError so ai.call_json feeds the reason back for one corrective retry."""


def check_image(v) -> str | None:
    """Problem text, or None when the image is acceptable: well-formed, from Docker Hub or a well-known registry, and pinned
    to an exact tag/digest (a lab that must mimic an affected version cannot float on `latest`)."""
    if not isinstance(v, str) or not v or len(v) > 200:
        return "image must be a non-empty string"
    m = _IMAGE.fullmatch(v)
    if not m:
        return f"image '{v[:60]}' is not a valid image reference"
    reg = m["reg"]
    if reg and ("." in reg or ":" in reg or reg == "localhost") and reg not in REGISTRIES:
        return f"image registry '{reg}' is not allowed (use Docker Hub, ghcr.io, quay.io, mcr.microsoft.com, ...)"
    if "@sha256:" not in v and (not m["tag"] or m["tag"] == "latest"):
        return f"image '{v}' must be pinned to the affected version tag (for example nginx:1.25.5), not 'latest' or untagged"
    return None


def scan(o, state: list, depth: int = 0) -> None:
    """Walk the model's JSON: bounded size/depth, plain JSON types only, and no payload text in any string."""
    state[0] += 1
    if state[0] > MAX_NODES:
        raise Reject("document is too large")
    if depth > MAX_DEPTH:
        raise Reject("document is nested too deeply")
    if isinstance(o, dict):
        for k, v in o.items():
            if not isinstance(k, str):
                raise Reject(f"non-string key {k!r}")
            scan(k, state, depth + 1)
            scan(v, state, depth + 1)
    elif isinstance(o, list):
        for x in o:
            scan(x, state, depth + 1)
    elif isinstance(o, str):
        if len(o) > MAX_STR:
            raise Reject("a string value is too long")
        if PAYLOAD.search(o):
            raise Reject(f"suspicious content rejected: {o[:50]!r}")
    elif not (o is None or isinstance(o, (bool, int, float))):
        raise Reject(f"unsupported value type {type(o).__name__}")
