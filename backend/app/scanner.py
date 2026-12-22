"""Run Trivy (no shell, no docker socket), parse its JSON report, persist CVEs + per-server findings."""
import json
import os
import re
import subprocess
import tempfile
import threading
from datetime import datetime, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .models import Cve, Finding

IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")  # first char can never be '-': no flag injection
MAX_UPLOAD = 50 * 1024 * 1024
RUN_TIMEOUT = 15 * 60  # seconds; Trivy's own --timeout is 10m, this is the hard kill
LOCKFILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "pipfile.lock", "poetry.lock",
    "uv.lock", "go.sum", "go.mod", "pom.xml", "gemfile.lock", "composer.lock", "cargo.lock",
    "packages.lock.json", "gradle.lockfile", "mix.lock", "pubspec.lock",
}
_scan_lock = threading.Lock()  # one scan at a time: Trivy's bbolt cache dislikes concurrent writers


class ScanError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status, self.msg = status, msg


_version: str | None = None


def trivy_version() -> str | None:
    """Cached only on success, so a transient failure does not hide Trivy until restart."""
    global _version
    if _version is None:
        try:
            out = subprocess.run(["trivy", "--version"], capture_output=True, text=True, timeout=20).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        m = re.search(r"Version:\s*(\S+)", out)
        _version = m.group(1) if m else None
    return _version


def classify(filename: str, data: bytes) -> tuple[str, str]:
    """Return (kind, name to store the file under). SBOMs are recognised by content, lockfiles by exact name."""
    base = os.path.basename(filename or "")
    if base.lower() in LOCKFILES:
        return "lockfile", base
    try:
        doc = json.loads(data)
    except ValueError:
        doc = None
    if isinstance(doc, dict) and (doc.get("bomFormat") == "CycloneDX" or "spdxVersion" in doc):
        return "sbom", "sbom.json"
    raise ScanError(
        400,
        "Unsupported file. Upload a CycloneDX/SPDX JSON SBOM or a lockfile "
        "(package-lock.json, requirements.txt, go.sum, Gemfile.lock, ...).",
    )


def run_trivy(kind: str, target: str, workdir: str) -> dict:
    """target = image name (kind=image) or path to the uploaded file. Returns the parsed JSON report."""
    out = os.path.join(workdir, "report.json")
    common = ["--format", "json", "--output", out, "--quiet", "--no-progress", "--scanners", "vuln", "--timeout", "10m"]
    if kind == "image":
        cmd = ["trivy", "image", *common, "--image-src", "remote", target]
    elif kind == "sbom":
        cmd = ["trivy", "sbom", *common, target]
    else:
        cmd = ["trivy", "fs", *common, os.path.dirname(target)]
    if not _scan_lock.acquire(blocking=False):
        raise ScanError(409, "Another scan is already running. Try again when it finishes.")
    try:
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=RUN_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise ScanError(504, f"Trivy timed out after {RUN_TIMEOUT // 60} minutes.")
        except FileNotFoundError:
            raise ScanError(502, "trivy binary not found in the backend container.")
    finally:
        _scan_lock.release()
    if p.returncode != 0:
        tail = (p.stderr or p.stdout or "").strip()[-800:]
        raise ScanError(502, f"Trivy failed (exit {p.returncode}): {tail}")
    try:
        with open(out, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise ScanError(502, f"Trivy produced no readable report: {e}")


def _score(v: dict) -> float | None:
    cvss = v.get("CVSS") or {}
    for src in ("nvd", *cvss):  # prefer NVD, then any vendor
        s = cvss.get(src) or {}
        for k in ("V40Score", "V3Score", "V2Score"):
            if s.get(k):
                return float(s[k])
    return None


def parse_report(report: dict) -> list[dict]:
    """Flatten Trivy's Results[].Vulnerabilities[] into unique (cve, pkg, installed) rows."""
    seen: dict[tuple, dict] = {}
    for res in report.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            cid, pkg = v.get("VulnerabilityID"), v.get("PkgName")
            if not cid or not pkg:
                continue
            key = (cid, pkg, v.get("InstalledVersion", ""))
            if key in seen:
                continue
            sev = (v.get("Severity") or "UNKNOWN").upper()
            seen[key] = {
                "cve_id": cid,
                "pkg_name": pkg,
                "installed_version": v.get("InstalledVersion", ""),
                "fixed_version": v.get("FixedVersion", "") or "",
                "severity": sev if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"} else "UNKNOWN",
                "description": v.get("Description") or v.get("Title") or "",
                "cvss": _score(v),
                "published": v.get("PublishedDate"),
                "url": v.get("PrimaryURL"),
            }
    return list(seen.values())


def _dt(s: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None
    except ValueError:
        return None


def persist(db: Session, server_id: int, kind: str, target: str, rows: list[dict]) -> None:
    """Upsert CVEs (never downgrade KEV data) and replace this server+target's findings."""
    ids = {r["cve_id"] for r in rows}
    existing = {c.id: c for c in db.scalars(select(Cve).where(Cve.id.in_(ids)))} if ids else {}
    for r in rows:
        c = existing.get(r["cve_id"])
        if c is None:
            c = existing[r["cve_id"]] = Cve(id=r["cve_id"], source="trivy", known_exploited=False)
            db.add(c)
        if not c.description:
            c.description = r["description"]
        if c.severity in (None, "", "UNKNOWN"):
            c.severity = r["severity"]
        if c.cvss_score is None:
            c.cvss_score = r["cvss"]
        if not c.product:
            c.product = r["pkg_name"]
        if c.published_at is None:
            c.published_at = _dt(r["published"])
        if r["url"]:
            raw = dict(c.raw or {})
            raw.setdefault("trivy", {})["url"] = r["url"]
            c.raw = raw
    db.execute(delete(Finding).where(Finding.server_id == server_id, Finding.target == target))
    now = datetime.now(timezone.utc)
    db.add_all(
        Finding(
            server_id=server_id, cve_id=r["cve_id"], pkg_name=r["pkg_name"], installed_version=r["installed_version"],
            fixed_version=r["fixed_version"], severity=r["severity"], target=target, target_kind=kind, scanned_at=now,
        )
        for r in rows
    )
    db.commit()


def scan(db: Session, server_id: int, *, image: str | None = None, filename: str | None = None,
         data: bytes | None = None) -> tuple[str, str, list[dict]]:
    """Validate input, run Trivy, persist. Returns (kind, target, parsed rows)."""
    if bool(image) == bool(data is not None):
        raise ScanError(400, "Provide either an image name or a file, not both.")
    with tempfile.TemporaryDirectory(prefix="vulnloop-scan-") as wd:
        if image:
            image = image.strip()
            if not IMAGE_RE.match(image):
                raise ScanError(400, "Invalid image name. Example: nginx:1.25 or ghcr.io/org/app@sha256:...")
            kind, target, path = "image", image, image
        else:
            if len(data) > MAX_UPLOAD:
                raise ScanError(413, "File larger than 50 MB.")
            kind, stored = classify(filename or "", data)
            sub = os.path.join(wd, "in")
            os.makedirs(sub)
            path = os.path.join(sub, stored)
            with open(path, "wb") as f:
                f.write(data)
            target = os.path.basename(filename or stored)[:300]
        rows = parse_report(run_trivy(kind, path, wd))
    persist(db, server_id, kind, target, rows)
    return kind, target, rows
