"""References & PoC links checks (no network): python tests/check_refs.py  (from backend/)."""
import os
import re
import sys
import tempfile

TMP = tempfile.mkdtemp()
os.environ.update(DATABASE_URL=f"sqlite:///{TMP}/t.db", UPLOAD_DIR=f"{TMP}/up", APP_SECRET_KEY="k")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import cve_sync, refs  # noqa: E402

# ---------- safe_url: http/https only ----------
OK = ["http://example.com/a", "https://nvd.nist.gov/vuln/detail/CVE-2021-1", "https://github.com/o/r/pull/1?x=1&y=2#frag",
      "HTTPS://Example.COM/Path", "http://127.0.0.1:8080/x", "https://[::1]/x"]
BAD = ["javascript:alert(1)", "JaVaScRiPt:alert(1)", "  javascript:alert(1)", "data:text/html,<script>alert(1)</script>", "file:///etc/passwd",
       "ftp://example.com/x", "vbscript:msgbox(1)", "//evil.com/x", "/relative/path", "example.com/x", "https:///nohost", "http://",
       "https://good.com@evil.com/x", "https://user:pw@example.com/", "https://exa mple.com/", "https://example.com/a b",
       "https://example.com/<script>", "https://example.com/\"onmouseover=alert(1)", "https://example.com/\x00", "https://example.com/\nX: y",
       "https://example.com/`x`", "https://example.com/\\@evil.com", "javascript://example.com/%0aalert(1)", "x" * 600, "", "   ", None, 5, ["https://a.com"], {}]
for u in OK:
    assert refs.safe_url(u) == u.strip(), u
for u in BAD:
    assert refs.safe_url(u) is None, f"must reject: {u!r}"
assert refs.safe_url("  https://example.com/x  ") == "https://example.com/x"  # whitespace around is trimmed, inside is rejected

# ---------- tags ----------
assert refs.clean_tags(["Exploit", "Patch", "Exploit", "Vendor Advisory", "<b>x</b>", "", None, 5, "a" * 80, "Third Party Advisory"]) == \
    ["Exploit", "Patch", "Vendor Advisory", "Third Party Advisory"]
assert refs.clean_tags(None) == [] and refs.clean_tags("Exploit") == [] and len(refs.clean_tags([f"t{i}" for i in range(20)])) == 6

# ---------- exploit classification ----------
assert refs.is_exploit("https://example.com/x", ["Exploit"])
assert refs.is_exploit("https://www.exploit-db.com/exploits/1", [])
assert refs.is_exploit("https://github.com/someone/poc-CVE-2021-1", [])
assert refs.is_exploit("https://gist.github.com/x/y", ["Third Party Advisory"])
assert not refs.is_exploit("https://github.com/org/repo/commit/abc", ["Patch"])            # a fix on GitHub is not a PoC
assert not refs.is_exploit("https://github.com/org/repo/security/advisories/GHSA-x", ["Vendor Advisory"])
assert not refs.is_exploit("https://vendor.example/advisory", ["Vendor Advisory"])
assert not refs.is_exploit("https://notgithub.com/x", []) and not refs.is_exploit("https://evilgithub.com/x", [])  # suffix must be a real subdomain

# ---------- extract() from an NVD 2.0 cve object ----------
def nvd(refs_list):
    return {"id": "CVE-2024-0001", "references": refs_list}


many = [{"url": f"https://example.com/{i}", "source": "x", "tags": ["Third Party Advisory"]} for i in range(20)]
got = refs.extract(nvd(many))
assert len(got) == refs.MAX_REFS == 8 and all(set(g) == {"url", "tags"} for g in got)
mixed = refs.extract(nvd([
    {"url": "javascript:alert(1)", "tags": ["Exploit"]},
    {"url": "https://vendor.example/adv", "tags": ["Vendor Advisory"]},
    {"url": "data:text/html;base64,PHNjcmlwdD4=", "tags": []},
    {"url": "https://github.com/org/repo/commit/abc", "tags": ["Patch"]},
    {"url": "https://www.exploit-db.com/exploits/51234", "tags": ["Exploit", "Third Party Advisory"]},
    {"url": "https://vendor.example/adv", "tags": ["Vendor Advisory"]},        # duplicate
    {"url": "ftp://files.example/x"}, {"url": None}, "not-a-dict", {}, {"tags": ["Exploit"]},
    {"url": "https://blog.example/post", "tags": []},
]))
assert [g["url"] for g in mixed] == ["https://www.exploit-db.com/exploits/51234", "https://vendor.example/adv",
                                     "https://github.com/org/repo/commit/abc", "https://blog.example/post"], mixed  # exploit first, then advisory/patch (NVD order kept within a group), untagged last
assert mixed[0]["tags"] == ["Exploit", "Third Party Advisory"]
assert not any(re.match(r"(?i)\s*(javascript|data|ftp|file):", g["url"]) for g in mixed)
assert refs.extract({}) == [] and refs.extract({"references": None}) == [] and refs.extract({"references": "x"}) == []
print("part 1 ok")

# ---------- parse_nvd_cve carries references ----------
cve_obj = {"id": "CVE-2024-0001", "descriptions": [{"lang": "en", "value": "d"}], "references": [
    {"url": "https://www.exploit-db.com/exploits/1", "tags": ["Exploit"]}, {"url": "javascript:alert(1)", "tags": ["Exploit"]},
    {"url": "https://vendor.example/a", "tags": ["Vendor Advisory"]}]}
info = cve_sync.parse_nvd_cve(cve_obj)
assert [r["url"] for r in info["references"]] == ["https://www.exploit-db.com/exploits/1", "https://vendor.example/a"]
assert cve_sync._parse_nvd({"vulnerabilities": [{"cve": cve_obj}]})["references"] == info["references"]
assert cve_sync.parse_nvd_cve({"id": "CVE-X"})["references"] == []

# ---------- standard links ----------
L = refs.std_links("CVE-2021-44228")
assert [x["url"] for x in L] == ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-44228"]
assert all(x["kind"] == "standard" and x["exploit"] is False for x in L)
assert refs.std_links("GHSA-abcd-1234-wxyz")[0]["url"] == "https://github.com/advisories/GHSA-abcd-1234-wxyz"
for evil in ("CVE-2021-1", "CVE-2021-44228/../../x", "CVE-2021-44228&x=1", "../etc", "", None, "javascript:alert(1)", "CVE-2021-44228 "):
    assert refs.std_links(evil) == [], evil  # an id that is not a well-formed CVE/GHSA never reaches a URL

# ---------- DB / API / export ----------
from fastapi.testclient import TestClient  # noqa: E402

import app.ai as ai  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Assessment, Cve, Server  # noqa: E402

ai.call = lambda *a, **k: (_ for _ in ()).throw(AssertionError("references must not call the AI"))
c = TestClient(app)
XSS = "javascript:alert(document.cookie)"
db = SessionLocal()
db.add(Server(name="web1", environment="lab", os="Ubuntu"))
db.add(Cve(id="CVE-2024-0001", description="d", severity="HIGH", source="nvd", raw={"nvd": {"affected": [], "references": [
    {"url": "https://www.exploit-db.com/exploits/51234", "tags": ["Exploit", "Third Party Advisory"]},
    {"url": "https://github.com/org/repo/commit/abc", "tags": ["Patch"]},
    {"url": "https://vendor.example/adv", "tags": ["Vendor Advisory"]},
    {"url": XSS, "tags": ["Exploit"]},                       # tampered row: must be dropped when READ, not only when stored
    {"url": "data:text/html,<script>1</script>", "tags": []}]}}))
db.add(Cve(id="CVE-2024-0002", description="no refs", severity="LOW", source="cisa", raw=None))
db.add(Cve(id="GHSA-abcd-1234-wxyz", description="g", severity="LOW", source="trivy", raw={"kev": {}}))
db.flush()
a = Assessment(server_id=1, cve_ids=["CVE-2024-0001", "CVE-2024-0002", "GHSA-abcd-1234-wxyz"], status="reported", verdict="Vulnerable", turn_count=1,
               final_report={"verdict": "Vulnerable", "per_cve": [], "risk_summary": "r", "verification_steps": [], "remediation_steps": [],
                             "rollback_steps": [], "active_verification": []})
db.add(a)
db.commit()
aid = a.id
db.close()

d = c.get(f"/api/assessments/{aid}").json()
by = {r["cve_id"]: r["links"] for r in d["references"]}
assert list(by) == ["CVE-2024-0001", "CVE-2024-0002", "GHSA-abcd-1234-wxyz"]
u1 = [x["url"] for x in by["CVE-2024-0001"]]
assert u1[:2] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-0001", "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-0001"]
assert u1[2:] == ["https://www.exploit-db.com/exploits/51234", "https://github.com/org/repo/commit/abc", "https://vendor.example/adv"]
assert XSS not in str(d) and "data:text" not in str(d), "unsafe URLs must be dropped on read"
ex = {x["url"]: x for x in by["CVE-2024-0001"]}
assert ex["https://www.exploit-db.com/exploits/51234"]["exploit"] is True and ex["https://www.exploit-db.com/exploits/51234"]["tags"] == ["Exploit", "Third Party Advisory"]
assert ex["https://github.com/org/repo/commit/abc"]["exploit"] is False and ex["https://vendor.example/adv"]["exploit"] is False
assert all(x["kind"] == "standard" for x in by["CVE-2024-0001"][:2]) and all(x["kind"] == "nvd" for x in by["CVE-2024-0001"][2:])
assert [x["url"] for x in by["CVE-2024-0002"]] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-0002", "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-0002"]  # standard links even with no NVD data
assert [x["url"] for x in by["GHSA-abcd-1234-wxyz"]] == ["https://github.com/advisories/GHSA-abcd-1234-wxyz"]
assert c.get("/api/assessments").status_code == 200 and "references" not in c.get("/api/assessments").json()[0]

# markdown + json exports
md = c.get(f"/api/assessments/{aid}/export").text
j = c.get(f"/api/assessments/{aid}/export?format=json").json()
assert "## References & PoC Links (reference only)" in md and "Unverified external PoC" in md and "did not download or run anything" in md
assert "https://www.exploit-db.com/exploits/51234" in md and "https://nvd.nist.gov/vuln/detail/CVE-2024-0001" in md and "EXPLOIT / PoC: unverified" in md
assert md.index("## Final report") < md.index("## References & PoC Links") < md.index("## Server facts")
assert XSS not in md and "data:text" not in md and XSS not in str(j)
assert not re.search(r"\]\(https?://", md), "URLs are plain code blocks, never clickable markdown links"
jr = {r["cve_id"]: r["links"] for r in j["references"]}
assert [x["url"] for x in jr["CVE-2024-0001"]] == u1 and jr["CVE-2024-0001"][2]["exploit"] is True and "Unverified external PoC" in j["references_note"]
assert set(jr["CVE-2024-0001"][0]) == {"url", "label", "tags", "kind", "exploit"}

# ---------- lookup/save stores references from NVD ----------
import httpx  # noqa: E402

from app import nvd_lookup  # noqa: E402

cve_sync.nvd_wait = lambda: None
NEW = {"id": "CVE-2026-123007", "published": "2026-03-02T00:00:00.000", "descriptions": [{"lang": "en", "value": "new"}],
       "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}, "configurations": [],
       "references": [{"url": "https://github.com/x/poc", "tags": []}, {"url": XSS, "tags": ["Exploit"]}, {"url": "https://vendor.example/p", "tags": ["Patch"]}]}
httpx.get = lambda url, params=None, headers=None, timeout=None: httpx.Response(
    200, json={"totalResults": 1, "resultsPerPage": 1, "vulnerabilities": [{"cve": NEW}]}, request=httpx.Request("GET", url))
assert c.get("/api/cves/lookup", params={"q": "CVE-2026-123007"}).status_code == 200
assert c.post("/api/cves/lookup/save", json={"cve_ids": ["CVE-2026-123007"]}).status_code == 200
db = SessionLocal()
stored = db.get(Cve, "CVE-2026-123007").raw["nvd"]["references"]
db.close()
assert [r["url"] for r in stored] == ["https://github.com/x/poc", "https://vendor.example/p"]  # exploit-like (untagged GitHub) ranks before the Patch link: refs._rank
assert XSS not in str(stored) and len(stored) == 2

# ---------- enrich_nvd stores references too ----------
importlib_src = open(os.path.join(os.path.dirname(__file__), "..", "app", "cve_sync.py"), encoding="utf-8").read()
assert importlib_src.count('"references": info["references"]') == 1 and 'refs.extract(cve)' in importlib_src
print("ok: refs checks passed")
