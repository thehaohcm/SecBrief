"""Run from backend/: python tests/check_trivy_parse.py  (needs deps; in the container: python /srv/tests/check_trivy_parse.py)"""
import json
import os
import sys
import tempfile

tmp = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = f"sqlite:///{tmp}/t.db"
os.environ["UPLOAD_DIR"] = f"{tmp}/up"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sqlalchemy import select  # noqa: E402

from app import models, scanner  # noqa: E402,F401
from app.db import Base, SessionLocal, engine  # noqa: E402

# Shape of `trivy image --format json` (SchemaVersion 2): Results[].Vulnerabilities[]
REPORT = {
    "SchemaVersion": 2,
    "Results": [
        {"Target": "nginx (debian 12.5)", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.11-1",
             "FixedVersion": "3.0.13-1", "Severity": "HIGH", "Description": "d1", "PublishedDate": "2024-01-02T10:00:00Z",
             "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2024-0001",
             "CVSS": {"nvd": {"V3Score": 7.5}, "redhat": {"V3Score": 5.0}}},
            {"VulnerabilityID": "CVE-2024-0001", "PkgName": "openssl", "InstalledVersion": "3.0.11-1",  # duplicate (2nd Result)
             "FixedVersion": "3.0.13-1", "Severity": "HIGH"},
            {"VulnerabilityID": "CVE-2024-0002", "PkgName": "libc6", "InstalledVersion": "2.36", "Severity": "LOW",
             "Title": "t2"},  # no FixedVersion key = unfixed
            {"VulnerabilityID": "CVE-2024-0003", "PkgName": "zlib", "InstalledVersion": "1", "Severity": "bogus"},
            {"PkgName": "no-id"},
        ]},
        {"Target": "Node.js", "Vulnerabilities": [
            {"VulnerabilityID": "GHSA-abcd-1234-wxyz", "PkgName": "lodash", "InstalledVersion": "4.17.0",
             "FixedVersion": "4.17.21", "Severity": "CRITICAL", "CVSS": {"ghsa": {"V3Score": 9.8}}},
        ]},
        {"Target": "clean"},  # no Vulnerabilities key
    ],
}
rows = scanner.parse_report(REPORT)
by = {r["cve_id"]: r for r in rows}
assert len(rows) == 4, rows
assert by["CVE-2024-0001"]["fixed_version"] == "3.0.13-1" and by["CVE-2024-0001"]["cvss"] == 7.5
assert by["CVE-2024-0002"]["fixed_version"] == "" and by["CVE-2024-0002"]["description"] == "t2"
assert by["CVE-2024-0003"]["severity"] == "UNKNOWN"
assert by["GHSA-abcd-1234-wxyz"]["cvss"] == 9.8  # falls back to a non-nvd source
assert scanner.parse_report({}) == [] and scanner.parse_report({"Results": None}) == []

# input validation
for ok in ["nginx", "nginx:1.25", "ghcr.io/org/app:v1", "repo/app@sha256:" + "a" * 64, "localhost:5000/x"]:
    assert scanner.IMAGE_RE.match(ok), ok
for bad in ["--config=/etc/x", "-v", "a b", "a;b", "$(id)", "a\nb", "", "x" * 300, "a`id`"]:
    assert not scanner.IMAGE_RE.match(bad), bad
assert scanner.classify("package-lock.json", b"{}")[0] == "lockfile"
assert scanner.classify("x/../Requirements.TXT", b"flask==1")[1] == "Requirements.TXT"
assert scanner.classify("bom.json", json.dumps({"bomFormat": "CycloneDX"}).encode())[0] == "sbom"
assert scanner.classify("s.spdx.json", json.dumps({"spdxVersion": "SPDX-2.3"}).encode())[0] == "sbom"
for name, data in [("notes.txt", b"hi"), ("evil.json", b'{"a":1}'), ("x.json", b"\x00\x01")]:
    try:
        scanner.classify(name, data)
        raise AssertionError(f"should reject {name}")
    except scanner.ScanError as e:
        assert e.status == 400

# persistence: KEV data kept, rescan replaces (idempotent), findings are per server+target
Base.metadata.create_all(engine)
with SessionLocal() as db:
    db.add_all([models.Server(name="a"), models.Server(name="b")])
    db.add(models.Cve(id="CVE-2024-0001", description="kev text", severity="CRITICAL", cvss_score=9.9,
                      known_exploited=True, source="cisa"))
    db.commit()
    scanner.persist(db, 1, "image", "nginx:1", rows)
    scanner.persist(db, 1, "image", "nginx:1", rows)  # rescan
    scanner.persist(db, 2, "image", "nginx:1", rows)
    kev = db.get(models.Cve, "CVE-2024-0001")
    assert kev.known_exploited and kev.severity == "CRITICAL" and kev.description == "kev text" and kev.cvss_score == 9.9
    new = db.get(models.Cve, "CVE-2024-0002")
    assert new.source == "trivy" and new.severity == "LOW" and new.description == "t2" and not new.known_exploited
    assert db.get(models.Cve, "GHSA-abcd-1234-wxyz").severity == "CRITICAL"
    f1 = db.scalars(select(models.Finding).where(models.Finding.server_id == 1)).all()
    assert len(f1) == 4, len(f1)
    scanner.persist(db, 1, "image", "nginx:1", rows[:1])  # shrinks: stale findings must go
    assert len(db.scalars(select(models.Finding).where(models.Finding.server_id == 1)).all()) == 1
    assert len(db.scalars(select(models.Finding).where(models.Finding.server_id == 2)).all()) == 4
print("ok: trivy parse/validate/persist")
