"""App + Version lookup checks (NVD is mocked, no network): python tests/check_lookup.py  (from backend/)."""
import os
import sys
import tempfile
import threading
import time

TMP = tempfile.mkdtemp()
os.environ.update(DATABASE_URL=f"sqlite:///{TMP}/t.db", UPLOAD_DIR=f"{TMP}/up", APP_SECRET_KEY="k")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.versions import (QueryError, accept_name, compare, cve_affects, in_range, parse_query,  # noqa: E402
                          parse_version)


def raises(fn, *a):
    try:
        fn(*a)
    except QueryError as e:
        return str(e)
    raise AssertionError(f"expected QueryError for {a!r}")


# ---------- parse_query ----------
q = parse_query("nginx 1.25.5")
assert (q.kind, q.product, q.version) == ("product_version", "nginx", "1.25.5")
q = parse_query("  openssl   3.0.11 ")
assert (q.kind, q.product, q.version, q.text) == ("product_version", "openssl", "3.0.11", "openssl 3.0.11")
q = parse_query("apache http server 2.4.49")
assert (q.product, q.version) == ("apache http server", "2.4.49")
assert parse_query("OpenSSL 1.0.2k").version == "1.0.2k"
assert parse_query("nginx v1.25.5").version == "1.25.5"
assert parse_query("nginx 1.25.0-rc1").version == "1.25.0-rc1"
assert parse_query("python 3").version == "3"
q = parse_query("cve-2026-123007")
assert (q.kind, q.text) == ("cve", "CVE-2026-123007")  # 6-digit IDs are valid; case-insensitive input
assert parse_query("CVE-2021-44228").kind == "cve"
assert parse_query("log4j").kind == "keyword" and parse_query("log4j").product == "log4j"
assert parse_query("heap overflow").kind == "keyword"
assert parse_query("CVE-2021-1").kind == "keyword"  # not a valid CVE id: free text, never sent as cveId
for bad in ("", "   ", "x" * 101):
    raises(parse_query, bad)
assert "not 'latest'" in raises(parse_query, "nginx latest")
assert "application name" in raises(parse_query, "1.25.5")
raises(parse_query, "nginx; rm -rf / 1.0")
raises(parse_query, "ng$inx 1.0")
raises(parse_query, "<script> 1.0")

# ---------- version comparison: numeric, not string ----------
V = parse_version
assert compare(V("1.10"), V("1.9")) > 0 and "1.10" < "1.9"  # a plain string compare gets this wrong
assert compare(V("1.2"), V("1.2.0")) == 0 and compare(V("1.2.0.0"), V("1.2")) == 0
assert compare(V("2.4.49"), V("2.4.50")) < 0 and compare(V("3.0.11"), V("3.0.2")) > 0
assert compare(V("1.0.2k"), V("1.0.2")) > 0 and compare(V("1.0.2k"), V("1.0.2j")) > 0  # letter = patch release
assert compare(V("1.0rc1"), V("1.0")) < 0 and compare(V("1.0-beta"), V("1.0-rc1")) < 0 and compare(V("1.0-alpha"), V("1.0-beta")) < 0
assert compare(V("v2.0"), V("2.0")) == 0
assert parse_version("latest") is None and parse_version("") is None and parse_version(None) is None

# ---------- in_range: versionStart(Including|Excluding) / versionEnd(Including|Excluding) ----------
assert in_range("1.25.5", start_inc="1.25.0", end_exc="1.25.6")
assert not in_range("1.25.6", start_inc="1.25.0", end_exc="1.25.6")      # end exclusive
assert in_range("1.25.6", start_inc="1.25.0", end_inc="1.25.6")          # end inclusive
assert not in_range("1.25.7", start_inc="1.25.0", end_inc="1.25.6")
assert in_range("1.25.0", start_inc="1.25.0")                            # start inclusive
assert not in_range("1.25.0", start_exc="1.25.0")                        # start exclusive
assert in_range("1.25.1", start_exc="1.25.0")
assert in_range("1.9", end_exc="1.10") and not in_range("1.10", end_exc="1.10")
assert in_range("0.1", end_exc="1.0") and in_range("99.0", start_inc="1.0")  # open-ended on one side
assert in_range("1.2", start_inc="1.2.0", end_inc="1.2.0")               # 1.2 == 1.2.0
assert in_range("5.0", start_inc=None, start_exc="", end_inc=None, end_exc=None)  # no bounds at all
assert not in_range("latest", end_exc="2.0") and not in_range("1.0", end_exc="rc27")  # unreadable -> False, never guessed
assert not in_range("1.0", end_exc="r31")  # nginx_plus style non-numeric bound
print("part A ok")


# ---------- cve_affects ----------
def cpe(prod, ver="*", vendor="f5", vulnerable=True, **rng):
    return {"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{vendor}:{prod}:{ver}:*:*:*:*:*:*:*", **rng}


def cve(*matches):
    return {"id": "CVE-X", "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]} if matches else {"id": "CVE-X"}


ng = accept_name("nginx")
m, an = cve_affects(cve(cpe("nginx_open_source", versionStartIncluding="1.25.0", versionEndExcluding="1.25.6")), "1.25.5", ng)
assert m and an and ">=1.25.0" in m.reason and "<1.25.6" in m.reason and "1.25.5" in m.reason, m
assert cve_affects(cve(cpe("nginx_open_source", versionEndExcluding="1.25.0")), "1.25.5", ng) == (None, True)
assert cve_affects(cve(cpe("nginx_open_source", versionStartIncluding="1.25.6")), "1.25.5", ng) == (None, True)
m, _ = cve_affects(cve(cpe("nginx", "1.25.5")), "1.25.5", ng)
assert m and "listed exactly" in m.reason
assert cve_affects(cve(cpe("nginx", "1.25.4")), "1.25.5", ng) == (None, True)
assert cve_affects(cve(cpe("nginx", "1.25.50")), "1.25.5", ng)[0] is None      # a prefix is not a match
m, _ = cve_affects(cve(cpe("nginx_open_source")), "9.9.9", ng)
assert m and "all versions" in m.reason                                        # '*' with no bounds
assert cve_affects(cve(cpe("nginx_open_source", vulnerable=False, versionEndExcluding="2.0")), "1.0", ng)[0] is None
assert cve_affects(cve(cpe("apache_http", versionEndExcluding="2.0", vendor="apache")), "1.0", ng) == (None, True)  # other product
assert cve_affects(cve(cpe("nginx_open_source", "-")), "1.0", ng)[0] is None  # '-' = "no version", not "every version"
assert cve_affects(cve(cpe("nginx_plus", versionStartIncluding="r27", versionEndExcluding="r31")), "30.0", accept_name("nginx_plus"))[0] is None
assert cve_affects({"id": "CVE-NEW"}, "1.0", ng) == (None, False)              # not analysed yet -> counted as unanalyzed
assert cve_affects({"id": "CVE-NEW", "configurations": []}, "1.0", ng) == (None, False)
assert cve_affects({"configurations": [{"nodes": [{"negate": True, "cpeMatch": [cpe("nginx_open_source")]}]}]}, "1.0", ng)[0] is None
tc = accept_name("apache tomcat")
assert tc("tomcat") and tc("apache_tomcat") and not tc("http_server") and not tc("")
assert accept_name("tomcat")("tomcat") and accept_name("log4j")("log4j_core") and not accept_name("log4j")("log")
# products that merely START with the name are different products (Nginx UI, F5 NGINX Gateway Fabric), not editions
assert ng("nginx_open_source") and ng("nginx_plus") and not ng("nginx_ui") and not ng("nginx_gateway_fabric")
# the vendor/product metadata comes from the CPE of the queried product (not from the first CPE NVD lists)
from app.nvd import parse_nvd_cve  # noqa: E402
_p = parse_nvd_cve({"id": "CVE-X", "configurations": [{"nodes": [{"cpeMatch": [
    {"vulnerable": True, "criteria": "cpe:2.3:a:f5:dos:*:*:*:*:*:*:*:*"},
    {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.30.0"}]}]}]},
    accept=ng)
assert _p["product"] == "nginx" and _p["vendor"] == "f5", _p
print("part B ok")


# ---------- mocked NVD: transport + fixtures ----------
import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import nvd  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Cve  # noqa: E402

c = TestClient(app)
nvd.nvd_wait = lambda: None  # throttle is tested separately below
CALLS: list[dict] = []
MODE = {"status": 200, "exc": None, "headers": {}}


def nvd_cve(cid, matches, published="2024-05-01T10:00:00.000", score=7.5, sev="HIGH", kev=False):
    d = {"id": cid, "published": published, "descriptions": [{"lang": "en", "value": f"desc of {cid}"}],
         "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "baseSeverity": sev}}]} if score else {},
         "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": matches}]}] if matches is not None else []}
    if kev:
        d["cisaExploitAdd"], d["cisaRequiredAction"] = "2024-06-01", "Apply updates."
    return {"cve": d}


def m(prod, ver="*", vendor="f5", vuln=True, **rng):
    return {"vulnerable": vuln, "criteria": f"cpe:2.3:a:{vendor}:{prod}:{ver}:*:*:*:*:*:*:*", **rng}


FIX = {  # what the fake NVD returns, keyed by the request params it recognises
    "CVE-2026-123007": [nvd_cve("CVE-2026-123007", [m("widget", vendor="acme", versionEndExcluding="2.0")], published="2026-03-02T00:00:00.000", score=9.8, sev="CRITICAL")],
}
NGINX_CPE = [  # candidates NVD would return for cpeName nginx_open_source:1.25.5 (some deliberately wrong, to prove local re-verification)
    nvd_cve("CVE-2024-31079", [m("nginx_open_source", versionStartIncluding="1.25.0", versionEndExcluding="1.25.6")], published="2024-04-01T00:00:00.000"),
    nvd_cve("CVE-2024-7347", [m("nginx_open_source", versionStartIncluding="1.5.13", versionEndExcluding="1.26.2"), m("nginx_plus", versionStartIncluding="r27", versionEndExcluding="r31")], published="2024-08-14T00:00:00.000", kev=True),
    nvd_cve("CVE-2013-0001", [m("nginx_open_source", versionEndExcluding="1.0.0")], published="2013-01-01T00:00:00.000"),  # range excludes 1.25.5: must be dropped
    nvd_cve("CVE-2099-0002", None, published="2026-12-01T00:00:00.000", score=None),  # not analysed yet
]


def fake_get(url, params=None, headers=None, timeout=None):
    CALLS.append(dict(params or {}, _hdr=dict(headers or {})))
    if MODE["exc"]:
        raise MODE["exc"]
    p = params or {}
    if MODE["status"] != 200:
        return httpx.Response(MODE["status"], headers=MODE["headers"], request=httpx.Request("GET", url))
    if "cveId" in p:
        vs = FIX.get(p["cveId"], [])
    elif "keywordSearch" in p and p["keywordSearch"] == "nginx":
        vs = NGINX_CPE
    elif "keywordSearch" in p:
        vs = [nvd_cve("CVE-2023-1111", [m("frobnicator", vendor="acme", versionEndExcluding="3.2")]),
              nvd_cve("CVE-2023-2222", [m("frobnicator", vendor="acme", versionEndExcluding="1.0")]),
              nvd_cve("CVE-2023-3333", [m("other", vendor="acme", versionEndExcluding="9.0")])]
    else:
        vs = []
    body = {"resultsPerPage": len(vs), "startIndex": p.get("startIndex", 0), "totalResults": len(vs), "vulnerabilities": vs}
    return httpx.Response(200, json=body, request=httpx.Request("GET", url))


httpx.get = fake_get
print("part C setup ok")

# ================= Case 1: exact CVE not in CISA KEV =================
n0 = len(CALLS)
r = c.get("/api/cves/lookup", params={"q": "cve-2026-123007"})
assert r.status_code == 200, r.text
d = r.json()
assert d["kind"] == "cve" and len(d["items"]) == 1 and d["cached"] is False
it = d["items"][0]
assert it["id"] == "CVE-2026-123007" and it["severity"] == "CRITICAL" and it["cvss_score"] == 9.8 and it["source"] == "nvd"
assert it["known_exploited"] is False and it["vendor"] == "acme" and it["product"] == "widget"
assert it["match"] == "exact CVE ID" and it["published_at"].startswith("2026-03-02")
assert len(CALLS) == n0 + 1 and CALLS[-1]["cveId"] == "CVE-2026-123007"
assert c.get("/api/cves/lookup", params={"q": "CVE-2026-999999"}).json()["items"] == []  # unknown id: empty, not an error
# read-only: nothing written
db = SessionLocal()
assert db.get(Cve, "CVE-2026-123007") is None
db.close()

# ================= Case 2: nginx 1.25.5 (one keywordSearch, then local range re-check) =================
n0 = len(CALLS)
r = c.get("/api/cves/lookup", params={"q": "nginx 1.25.5"})
assert r.status_code == 200, r.text
d = r.json()
ids = [i["id"] for i in d["items"]]
assert d["kind"] == "product_version"
assert set(ids) == {"CVE-2024-31079", "CVE-2024-7347"}, ids          # 2013 range and unanalysed CVE excluded
assert ids == ["CVE-2024-7347", "CVE-2024-31079"], ids                # newest first
assert d["unanalyzed"] == 1 and d["truncated"] is False and "version ranges" in d["note"]
by = {i["id"]: i for i in d["items"]}
assert "1.25.5 is in affected range" in by["CVE-2024-7347"]["match"] and ">=1.5.13" in by["CVE-2024-7347"]["match"] and "<1.26.2" in by["CVE-2024-7347"]["match"]
assert ">=1.25.0" in by["CVE-2024-31079"]["match"] and "<1.25.6" in by["CVE-2024-31079"]["match"]
assert by["CVE-2024-7347"]["known_exploited"] is True and by["CVE-2024-31079"]["known_exploited"] is False   # KEV badge data
sent = CALLS[n0:]
assert len(sent) == 1 and sent[0].get("keywordSearch") == "nginx" and "cpeName" not in sent[0], sent
# cache: same query (any case/spacing) costs zero NVD calls
n1 = len(CALLS)
d2 = c.get("/api/cves/lookup", params={"q": "  NGINX   1.25.5 "}).json()
assert d2["cached"] is True and len(CALLS) == n1 and [i["id"] for i in d2["items"]] == ids

# ================= unknown product -> keywordSearch, then local range filter =================
n0 = len(CALLS)
d = c.get("/api/cves/lookup", params={"q": "frobnicator 3.0.1"}).json()
assert [i["id"] for i in d["items"]] == ["CVE-2023-1111"], d["items"]   # 3.0.1 < 3.2 yes; < 1.0 no; other product no
assert d["total_found"] == 3 and "version ranges" in d["note"]
assert CALLS[n0].get("keywordSearch") == "frobnicator" and "cpeName" not in CALLS[n0]
d = c.get("/api/cves/lookup", params={"q": "frobnicator"}).json()  # no version: not filtered, and says so
assert d["kind"] == "keyword" and len(d["items"]) == 3 and "NOT filtered by version" in d["note"]
print("part D ok")

# ================= errors: 400 / 429 / 504 / 502, never cached =================
for bad in ("", "nginx latest", "1.25.5", "x" * 101):
    assert c.get("/api/cves/lookup", params={"q": bad}).status_code == 400, bad
assert c.get("/api/cves/lookup", params={"q": "x" * 201}).status_code == 422  # FastAPI max_length
MODE.update(status=429, headers={"Retry-After": "42"})
r = c.get("/api/cves/lookup", params={"q": "redis 6.2.5"})
assert r.status_code == 429 and r.headers["retry-after"] == "42" and "42s" in r.json()["detail"] and "NVD_API_KEY" in r.json()["detail"], (r.status_code, r.text)
MODE.update(status=403, headers={})
r = c.get("/api/cves/lookup", params={"q": "redis 6.2.5"})
assert r.status_code == 429 and r.headers["retry-after"] == "35"  # NVD uses 403 for rate limiting too; default 30 s window + margin
MODE.update(status=503, headers={})
assert c.get("/api/cves/lookup", params={"q": "redis 6.2.5"}).status_code == 502
MODE.update(status=200, exc=httpx.ReadTimeout("slow"))
r = c.get("/api/cves/lookup", params={"q": "redis 6.2.5"})
assert r.status_code == 504 and "20s" in r.json()["detail"], r.text
MODE.update(exc=httpx.ConnectError("down"))
assert c.get("/api/cves/lookup", params={"q": "redis 6.2.5"}).status_code == 502
MODE.update(exc=None)
n0 = len(CALLS)
assert c.get("/api/cves/lookup", params={"q": "redis 6.2.5"}).status_code == 200 and len(CALLS) > n0  # errors were not cached

# ================= cache TTL =================
n0 = len(CALLS)
real = nvd._now
nvd._now = lambda: real() + nvd.TTL + 1
try:
    d = c.get("/api/cves/lookup", params={"q": "nginx 1.25.5"}).json()
finally:
    nvd._now = real
assert d["cached"] is False and len(CALLS) > n0, "expired cache entry must trigger a new NVD call"
assert nvd.TTL == 3600

# ================= API key is sent when configured =================
from app.config import settings  # noqa: E402

nvd.clear_cache()
settings.nvd_api_key = "KEY123"
c.get("/api/cves/lookup", params={"q": "CVE-2026-123007"})
assert CALLS[-1]["_hdr"] == {"apiKey": "KEY123"}
settings.nvd_api_key = ""
nvd.clear_cache()
c.get("/api/cves/lookup", params={"q": "CVE-2026-123007"})
assert CALLS[-1]["_hdr"] == {}



# ================= throttle: NVD's public limit is enforced by nvd_wait =================
import importlib  # noqa: E402

importlib.reload(nvd)  # restore the real nvd_wait (the module-level mock replaced it)
slept = []
real_sleep, nvd.time.sleep = nvd.time.sleep, slept.append  # record the requested wait instead of really sleeping
try:
    settings.nvd_api_key = ""
    nvd._last_call = 0.0
    nvd.nvd_wait()
    assert slept == [], "first call never waits"
    nvd.nvd_wait()
    assert len(slept) == 1 and 6.0 < slept[0] <= 6.51, f"no key: 6.5 s gap, asked to sleep {slept}"
    slept.clear()
    settings.nvd_api_key = "K"
    nvd._last_call = time.monotonic()
    nvd.nvd_wait()
    assert len(slept) == 1 and 0.4 < slept[0] <= 0.71, f"with a key: 0.7 s gap, asked to sleep {slept}"
    slept.clear()
    nvd._last_call = time.monotonic() - 5
    nvd.nvd_wait()
    assert slept == [], "no wait once the gap has elapsed"
finally:
    nvd.time.sleep = real_sleep
settings.nvd_api_key = ""
nvd.nvd_wait = lambda: None
nvd.clear_cache()
print("part E ok")

# ================= upsert: the only DB write, IDs from a recent lookup only =================
nvd.clear_cache()
try:
    with SessionLocal() as db:
        nvd.upsert(db, ["CVE-2026-123007"])  # never looked up -> refuse (no client-injected data)
    raise AssertionError("upsert accepted an id that was never looked up")
except nvd.Expired as e:
    assert "CVE-2026-123007" in str(e)

# a row already in the DB: upsert keeps its own fields and fills in only what is missing
db = SessionLocal()
db.add(Cve(id="CVE-2024-7347", description="old text", severity="UNKNOWN", cvss_score=None, vendor="F5", product="NGINX",
           known_exploited=True, required_action="Patch now", source="nvd", raw={"nvd_old": True}))
db.commit()
db.close()
c.get("/api/cves/lookup", params={"q": "nginx 1.25.5"})
c.get("/api/cves/lookup", params={"q": "CVE-2026-123007"})
db = SessionLocal()
saved = nvd.upsert(db, ["CVE-2024-7347", "CVE-2024-31079", "CVE-2026-123007", "CVE-2026-123007"])
assert saved == ["CVE-2024-7347", "CVE-2024-31079", "CVE-2026-123007"], saved
k = db.get(Cve, "CVE-2024-7347")
assert k.known_exploited is True and k.required_action == "Patch now" and k.raw["nvd_old"] is True
assert k.vendor == "F5" and k.product == "NGINX"                       # existing vendor/product untouched
assert k.severity == "HIGH" and k.cvss_score == 7.5                    # filled in because it was UNKNOWN
assert k.raw["nvd"]["affected"], "affected ranges stored so the AI prompt can use them"
new = db.get(Cve, "CVE-2026-123007")
assert new.source == "nvd" and new.known_exploited is False and new.severity == "CRITICAL" and new.cvss_score == 9.8
assert new.description == "desc of CVE-2026-123007" and new.vendor == "acme" and new.published_at.year == 2026
# a CVE that already has a good severity is not downgraded/overwritten by a later lookup
k2 = db.get(Cve, "CVE-2024-31079")
k2.severity, k2.cvss_score = "CRITICAL", 9.9
db.commit()
db.close()
c.get("/api/cves/lookup", params={"q": "nginx 1.25.5"})
with SessionLocal() as db:
    nvd.upsert(db, ["CVE-2024-31079"])
    assert db.get(Cve, "CVE-2024-31079").severity == "CRITICAL" and db.get(Cve, "CVE-2024-31079").cvss_score == 9.9

# ================= Start Assessment saves a looked-up CVE on the fly + export =================
sid = c.post("/api/servers", json={"name": "web1"}).json()["id"]
FIX["CVE-2026-555555"] = [nvd_cve("CVE-2026-555555", [m("widget", vendor="acme", versionEndExcluding="2.0")],
                                 published="2026-04-01T00:00:00.000", score=8.1, sev="HIGH")]
db = SessionLocal()
assert db.get(Cve, "CVE-2026-555555") is None
db.close()
assert c.get("/api/cves/lookup", params={"q": "CVE-2026-555555"}).status_code == 200
import app.ai as ai  # noqa: E402
from app.schemas import AIResponse  # noqa: E402

ai.call = lambda msgs: (AIResponse.model_validate({"status": "need_more_info", "reasoning": "need version",
                                                      "next_command": {"purpose": "v", "command": "nginx -v 2>&1"}}), "{}")
r = c.post("/api/assessments", json={"server_id": sid, "cve_ids": ["CVE-2026-555555", "CVE-2024-7347"]})
assert r.status_code == 201, r.text
exp = c.get(f"/api/assessments/{r.json()['id']}/export?format=json").json()
assert [x["id"] for x in exp["cves"]] == ["CVE-2026-555555", "CVE-2024-7347"]
assert exp["cves"][0]["severity"] == "HIGH" and exp["cves"][0]["vendor"] == "acme"
# an id that was never looked up (and is not in the DB) is refused, with a clear message
r = c.post("/api/assessments", json={"server_id": sid, "cve_ids": ["CVE-2099-9999"]})
assert r.status_code == 404 and "Unknown CVE" in r.json()["detail"], r.text

# ================= unchanged endpoints =================
assert c.get("/api/cves/CVE-2026-123007").json()["source"] == "nvd"
assert c.get("/api/cves", params={"q": "123007"}).json()["total"] == 1
assert c.get("/api/health").status_code == 200
print("ok: lookup checks passed")

