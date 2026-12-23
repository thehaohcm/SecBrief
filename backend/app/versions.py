"""Pure helpers for App + Version search: query parsing, safe version comparison, CPE range matching. No I/O."""
import re
from dataclasses import dataclass

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_VERSION_TOKEN = re.compile(r"^v?\d[A-Za-z0-9._+~-]*$", re.I)
_BARE_VERSION = re.compile(r"^v?\d+(\.\d+)+$", re.I)
_PRODUCT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,60}$")
_NOT_A_VERSION = {"latest", "stable", "lts", "current", "newest", "head", "master", "main"}
MAX_Q = 100


class QueryError(ValueError):
    """Bad user input (HTTP 400)."""


@dataclass(frozen=True)
class Query:
    kind: str  # "cve" | "product_version" | "keyword"
    text: str
    product: str = ""
    version: str = ""


def parse_query(q: str) -> Query:
    s = " ".join((q or "").split())
    if not s:
        raise QueryError("Enter a CVE ID, an application name, or 'application version' (e.g. nginx 1.25.5).")
    if len(s) > MAX_Q:
        raise QueryError(f"Query too long (max {MAX_Q} characters).")
    if CVE_RE.match(s):
        return Query("cve", s.upper())
    toks = s.split(" ")
    last = toks[-1]
    if len(toks) > 1 and last.lower() in _NOT_A_VERSION:
        raise QueryError("Version must be a number such as 1.25.5 (not 'latest').")
    if len(toks) == 1 and _BARE_VERSION.match(s):
        raise QueryError("Add the application name before the version, e.g. 'nginx 1.25.5'.")
    if len(toks) > 1 and _VERSION_TOKEN.match(last):
        product = " ".join(toks[:-1])
        if not _PRODUCT.match(product):
            raise QueryError("Unsupported characters in the application name.")
        version = last[1:] if last[:1] in "vV" and last[1:2].isdigit() else last
        if parse_version(version) is None:
            raise QueryError(f"Cannot read version '{last}'.")
        return Query("product_version", s, product, version)
    if not _PRODUCT.match(s):
        raise QueryError("Unsupported characters in the query.")
    return Query("keyword", s, product=s)


# ---------- versions ----------
# Pre-release words sort BEFORE the plain release. Single letters (1.0.2k) are patch releases and sort AFTER it.
_PRE = {"alpha": 0, "beta": 1, "pre": 2, "preview": 2, "dev": 2, "snapshot": 2, "milestone": 2, "rc": 3, "cr": 3}
_PAD = (1, 0, "")  # a missing component counts as 0, so 1.2 == 1.2.0


def parse_version(v: str | None) -> tuple | None:
    """'1.25.5' -> ((1,1,''),(1,25,''),(1,5,'')). Numbers compare as numbers (1.10 > 1.9), never as strings."""
    s = (v or "").strip().lower()
    if s[:1] == "v" and s[1:2].isdigit():
        s = s[1:]
    toks = re.findall(r"\d+|[a-z]+", s)
    if not any(t.isdigit() for t in toks):
        return None
    key = []
    for t in toks:
        if t.isdigit():
            key.append((1, int(t), ""))
        elif t in _PRE:
            key.append((-1, _PRE[t], t))
        else:
            key.append((2, 0, t))
    return tuple(key)


def compare(a: tuple, b: tuple) -> int:
    n = max(len(a), len(b))
    a, b = a + (_PAD,) * (n - len(a)), b + (_PAD,) * (n - len(b))
    return (a > b) - (a < b)


def in_range(version: str, start_inc=None, start_exc=None, end_inc=None, end_exc=None) -> bool:
    """NVD cpeMatch bounds. A missing bound is ignored; a bound we cannot read makes the answer False."""
    v = parse_version(version)
    if v is None:
        return False
    for bound, ok in ((start_inc, lambda c: c >= 0), (start_exc, lambda c: c > 0), (end_inc, lambda c: c <= 0), (end_exc, lambda c: c < 0)):
        if bound in (None, ""):
            continue
        b = parse_version(bound)
        if b is None or b[0][0] != 1 or not ok(compare(v, b)):  # non-numeric bounds (nginx_plus r27) are not comparable
            return False
    return True


# ---------- CPE matching ----------
def norm_product(p: str | None) -> str:
    return re.sub(r"[\s._/+-]+", "_", (p or "").lower()).strip("_")


# Only these suffixes after the product name are editions of the SAME product ("nginx_open_source", "log4j_core");
# anything else is another product ("nginx_ui" = Nginx UI, "nginx_gateway_fabric" = F5's Kubernetes gateway).
_VARIANTS = {"open_source", "opensource", "core", "plus", "pro", "enterprise", "community", "server", "oss",
             "mainline", "stable", "source", "free", "community_edition"}


def accept_name(name: str):
    """Free-text product: 'tomcat' and 'apache tomcat' both accept CPE product 'tomcat'; 'nginx' also accepts
    'nginx_open_source' / 'nginx_plus' (same product, edition suffix) but NOT 'nginx_ui' / 'nginx_gateway_fabric'."""
    n = norm_product(name)

    def ok(p) -> bool:
        q = norm_product(p)
        if not q or not n:
            return False
        if q == n or n.endswith("_" + q):
            return True
        if q.startswith(n + "_"):
            suffix = q[len(n) + 1:]
            return suffix in _VARIANTS or suffix.split("_")[0] in _VARIANTS
        return False
    return ok


@dataclass
class Match:
    reason: str
    vendor: str
    product: str


def _fields(criteria: str) -> list[str]:
    return re.split(r"(?<!\\):", criteria or "")


def cve_affects(cve: dict, version: str, accept) -> tuple[Match | None, bool]:
    """Does this NVD `cve` object list `version` of an accepted product as vulnerable?
    -> (Match or None, analyzed). analyzed=False when NVD has no configuration data yet (cannot decide).
    Known simplification: AND-combined configurations (app + OS) are treated as OR; `negate` nodes are skipped."""
    uv = parse_version(version)
    analyzed = False
    for cfg in cve.get("configurations") or []:
        for node in cfg.get("nodes") or []:
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch") or []:
                analyzed = True
                f = _fields(m.get("criteria", ""))
                if not m.get("vulnerable") or len(f) < 6 or not accept(f[4]):
                    continue
                vendor, prod, ver = f[3], f[4], f[5]
                if ver == "*":
                    keys = ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
                    b = [m.get(k) for k in keys]
                    if not any(b):
                        return Match(f"all versions of {vendor}:{prod} are listed as affected", vendor, prod), True
                    if in_range(version, *b):
                        rng = " ".join(f"{sym}{m[k]}" for k, sym in zip(keys, (">=", ">", "<=", "<")) if m.get(k))
                        return Match(f"{version} is in affected range {rng} ({vendor}:{prod})", vendor, prod), True
                elif ver != "-":
                    listed = parse_version(re.sub(r"\\(.)", r"\1", ver))
                    if listed is not None and listed[0][0] == 1 and uv is not None and compare(listed, uv) == 0:
                        return Match(f"version {version} is listed exactly ({vendor}:{prod})", vendor, prod), True
    return None, analyzed
