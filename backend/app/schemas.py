from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Env = Literal["prod", "staging", "dev", "lab"]
ConnType = Literal["manual", "local_docker", "ssh"]
Verdict = Literal["Vulnerable", "Not Vulnerable", "Inconclusive"]


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------- lenient coercion: AI models drift, so never fail a whole turn on a null/list mismatch ----------
def _s(v: Any) -> str:
    return "" if v is None else (v if isinstance(v, str) else str(v))


def _dicts(v: Any, limit: int = 40) -> Any:
    return [x for x in v[:limit] if isinstance(x, dict)] if isinstance(v, list) else []


def _strs(v: Any, limit: int = 40) -> Any:
    if v is None:
        return []
    v = [v] if isinstance(v, (str, dict)) else v
    if not isinstance(v, list):
        return []
    out = []
    for x in v[:limit]:
        if isinstance(x, dict):
            out.append(f"{_s(x.get('key'))}={_s(x.get('value'))}".strip("=")[:600])
        else:
            out.append(_s(x)[:600])
    return [x for x in out if x]


# ---------- servers / facts ----------
class ServerIn(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    os: str = Field("", max_length=200)
    environment: Env = "dev"
    tags: list[str] = []
    notes: str = ""
    connection_type: ConnType = "manual"
    container_name: str | None = Field(None, max_length=200, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    ssh_host: str | None = Field(None, max_length=255, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")
    ssh_port: int = Field(22, ge=1, le=65535)
    ssh_user: str | None = Field(None, max_length=100, pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.@-]*$")
    ssh_auth_type: Literal["password", "private_key"] | None = None
    ssh_secret: str | None = Field(None, max_length=20000, repr=False)  # write-only; empty = keep the stored one

    @field_validator("container_name", "ssh_host", "ssh_user", "ssh_secret", mode="before")
    @classmethod
    def _blank_to_none(cls, v: Any) -> Any:
        return None if isinstance(v, str) and not v.strip() else v

    @model_validator(mode="after")
    def _conn_fields(self):
        if self.connection_type == "local_docker" and not self.container_name:
            raise ValueError("container_name is required for local_docker")
        if self.connection_type == "ssh" and not (self.ssh_host and self.ssh_user and self.ssh_auth_type):
            raise ValueError("ssh_host, ssh_user and ssh_auth_type are required for ssh")
        return self


class ServerOut(ORM):  # never exposes ssh_secret / ssh_secret_encrypted
    id: int
    name: str
    os: str
    environment: str
    tags: list[str]
    notes: str
    created_at: datetime
    updated_at: datetime
    connection_type: str
    container_name: str | None
    ssh_host: str | None
    ssh_port: int
    ssh_user: str | None
    ssh_auth_type: str | None
    has_secret: bool
    ssh_host_key_fingerprint: str | None


class ConnTest(BaseModel):
    ok: bool
    message: str
    fingerprint: str | None = None


class ExecResult(BaseModel):
    exit_code: int | None
    stdout: str
    stderr: str
    truncated: bool
    output: str  # ready-made text for the "paste output" box


class FactOut(ORM):
    id: int
    key: str
    value: str
    raw_output: str | None
    source_step_id: int | None
    collected_at: datetime


# ---------- cves ----------
class CveOut(ORM):
    id: str
    description: str
    severity: str
    cvss_score: float | None
    vendor: str
    product: str
    published_at: datetime | None
    known_exploited: bool
    required_action: str
    source: str


class CveList(BaseModel):
    items: list[CveOut]
    total: int


class LookupItem(BaseModel):
    id: str
    description: str
    severity: str
    cvss_score: float | None
    vendor: str
    product: str
    published_at: datetime | None
    known_exploited: bool  # NVD's own KEV flag (cisaExploitAdd)
    source: str = "nvd"
    match: str | None = None  # why this CVE applies to the searched version


class LookupResult(BaseModel):
    query: str
    kind: str  # cve | product_version | keyword
    items: list[LookupItem]
    total_found: int  # candidates NVD reported before the local version filter
    truncated: bool  # NVD had more candidates than we fetched
    unanalyzed: int  # candidates NVD has not analysed yet (no version data), so they could not be checked
    note: str | None = None
    cached: bool = False


# ---------- trivy findings ----------
class FindingOut(ORM):
    id: int
    cve_id: str
    pkg_name: str
    installed_version: str
    fixed_version: str
    severity: str
    target: str
    target_kind: str
    scanned_at: datetime


class ScanResult(BaseModel):
    target: str
    target_kind: str
    total: int
    counts_by_severity: dict[str, int]
    findings: list[FindingOut]


# ---------- AI contract (what the triage model must return) ----------
class NextCommand(BaseModel):
    purpose: str
    command: str
    safety_level: Literal["read-only"] = "read-only"


class ExtractedFact(BaseModel):
    key: str
    value: str

    @field_validator("key", "value", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)


class CveVerdict(BaseModel):
    cve_id: str
    verdict: Verdict
    note: str = ""


class FinalReport(BaseModel):
    verdict: Verdict = "Inconclusive"
    per_cve: list[CveVerdict] = []
    risk_summary: str = ""
    remediation_steps: list[str] = []

    @field_validator("risk_summary", mode="before")
    @classmethod
    def _risk(cls, v: Any) -> str:
        return _s(v)

    @field_validator("per_cve", mode="before")
    @classmethod
    def _per_cve(cls, v: Any) -> Any:
        return _dicts(v, 12)

    @field_validator("remediation_steps", mode="before")
    @classmethod
    def _steps(cls, v: Any) -> Any:
        return _strs(v, 20)


class AIResponse(BaseModel):
    status: Literal["need_more_info", "ready_for_report"]
    reasoning: str = ""
    next_command: NextCommand | None = None
    extracted_facts: list[ExtractedFact] = []
    final_report: FinalReport | None = None

    @model_validator(mode="after")
    def _report_required(self):
        if self.status == "ready_for_report" and self.final_report is None:
            raise ValueError("final_report is required when status is ready_for_report")
        return self


# ---------- live mode (ENABLE_LIVE_EXEC): the AI really runs commands on the target ----------
class LiveCommand(BaseModel):
    """One command the backend will really execute on the target (guardrail policy "live")."""

    cve_id: str = ""
    technique: str = "recon"
    purpose: str = ""
    command: str = Field(min_length=1, max_length=4000)
    timeout_s: int | None = None  # optional, clamped by the backend to [5, LIVE_CMD_TIMEOUT]

    @field_validator("cve_id", "technique", "purpose", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)

    @field_validator("timeout_s", mode="before")
    @classmethod
    def _timeout(cls, v: Any) -> int | None:
        try:
            return int(v)
        except (TypeError, ValueError):
            return None


class LiveObservation(BaseModel):
    cve_id: str = ""
    technique: str = ""
    evidence: str = ""
    success: bool = False
    note: str = ""

    @field_validator("cve_id", "technique", "evidence", "note", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)

    @field_validator("success", mode="before")
    @classmethod
    def _bool(cls, v: Any) -> bool:
        if isinstance(v, str):
            return v.strip().lower() in ("true", "yes", "y", "1", "ok", "success")
        return bool(v)

    @model_validator(mode="after")
    def _evidence_required(self):
        if self.success and not self.evidence.strip():
            self.success = False  # a claim without evidence from the output is not a success
        return self


class LiveLoot(BaseModel):
    key: str = "loot"
    value: str = ""

    @field_validator("key", "value", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)


class LiveExploited(BaseModel):
    cve_id: str = ""
    technique: str = ""
    command: str = ""
    evidence: str = ""
    impact: str = ""

    @field_validator("cve_id", "technique", "command", "evidence", "impact", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)


class LiveCveOut(BaseModel):
    cve_id: str = ""
    status: str = ""  # exploited | not_exploitable | not_reached
    note: str = ""

    @field_validator("cve_id", "status", "note", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)


class LiveFinding(BaseModel):
    """A weakness that is NOT one of the CVEs (misconfig, weak creds, exposed socket, privesc, ...)."""

    title: str = ""
    severity: str = "Medium"  # Critical | High | Medium | Low
    detail: str = ""
    evidence: str = ""

    @field_validator("title", "severity", "detail", "evidence", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)


class LiveReport(BaseModel):
    summary: str = ""
    risk: str = "High"  # Critical | High | Medium | Low
    per_cve: list[LiveCveOut] = []  # verdict for EVERY CVE in scope
    exploited: list[LiveExploited] = []
    extra_findings: list[LiveFinding] = []  # weaknesses outside the CVE list
    foothold: str = ""
    privilege: str = ""
    loot: list[str] = []
    next_steps: list[str] = []

    @field_validator("summary", "risk", "foothold", "privilege", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)

    @field_validator("per_cve", mode="before")
    @classmethod
    def _per_cve(cls, v: Any) -> Any:
        return _dicts(v, 12)

    @field_validator("exploited", "extra_findings", mode="before")
    @classmethod
    def _exploited(cls, v: Any) -> Any:
        return _dicts(v)

    @field_validator("loot", "next_steps", mode="before")
    @classmethod
    def _lists(cls, v: Any) -> Any:
        return _strs(v)


class LiveAIResponse(BaseModel):
    status: Literal["attack", "done"]
    reasoning: str = ""
    next_command: LiveCommand | None = None
    observations: list[LiveObservation] = []
    facts: list[ExtractedFact] = []  # observed target facts (e.g. pkg.nginx.version) -> CVE auto-discovery
    loot: list[LiveLoot] = []
    live_report: LiveReport | None = None

    @field_validator("reasoning", mode="before")
    @classmethod
    def _str(cls, v: Any) -> str:
        return _s(v)

    @field_validator("observations", "facts", mode="before")
    @classmethod
    def _obs(cls, v: Any) -> Any:
        return _dicts(v)

    @field_validator("loot", mode="before")
    @classmethod
    def _loot(cls, v: Any) -> Any:
        if not isinstance(v, list):
            return []
        out = []
        for x in v[:30]:
            if isinstance(x, str):
                out.append({"key": "loot", "value": x[:800]})
            elif isinstance(x, dict):
                out.append({"key": _s(x.get("key") or "loot")[:120], "value": _s(x.get("value"))[:800]})
        return out

    @model_validator(mode="after")
    def _need(self):
        if self.status == "attack" and self.next_command is None:
            raise ValueError("status=attack requires next_command")
        if self.status == "done" and self.live_report is None:
            raise ValueError("status=done requires live_report")
        return self


class LiveStepIn(BaseModel):
    force: bool = False


# ---------- assessments ----------
class AssessmentCreate(BaseModel):
    server_id: int
    # Empty = AUTO: no CVE picked; the AI maps the target and CVEs are discovered from the observed facts (NVD).
    cve_ids: list[str] = Field(default_factory=list, max_length=10)
    auto: bool = False


class StepOut(ORM):
    id: int
    step_no: int
    ai_status: str
    reasoning: str
    command: NextCommand | None
    command_blocked: bool
    user_text: str | None
    user_image_path: str | None
    extracted_facts: list[ExtractedFact]
    created_at: datetime


class AssessmentSummary(ORM):
    id: int
    server_id: int
    server_name: str
    connection_type: str
    server_environment: str
    cve_ids: list[str]
    auto: bool = False
    status: str
    turn_count: int
    max_turns: int
    verdict: str | None
    created_at: datetime
    finished_at: datetime | None


class RefLink(BaseModel):
    url: str
    label: str = ""
    tags: list[str] = []
    kind: str = "nvd"  # standard (NVD/MITRE, always present) | nvd (from the CVE's NVD references)
    exploit: bool = False  # Exploit tag or exploit/PoC host: show the "unverified external PoC" warning


class CveRefs(BaseModel):
    cve_id: str
    links: list[RefLink]


class AssessmentOut(AssessmentSummary):
    final_report: FinalReport | None
    steps: list[StepOut]
    references: list[CveRefs] = []  # reference-only links per CVE; filled by the router, never fetched or executed


class LiveStepOut(ORM):
    """One live round: the command the AI chose + the real output it got back."""

    id: int
    step_no: int
    status: str  # attack | done
    reasoning: str
    command: LiveCommand | None
    command_blocked: bool
    output: str | None
    exit_code: int | None
    observations: list[LiveObservation]
    loot: list[LiveLoot]
    created_at: datetime


class LiveOut(BaseModel):
    assessment_id: int
    status: str | None  # None = never started, "running", "done"
    turns: int  # rounds executed so far
    max_rounds: int
    model: str  # the model that runs the live mode (LIVE_AI_MODEL_ID or AI_MODEL_ID)
    cve_ids: list[str] = []  # CVEs in scope (auto-discovered ones appear here as they are found)
    report: LiveReport | None
    steps: list[LiveStepOut]
