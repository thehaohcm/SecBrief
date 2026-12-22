from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Env = Literal["prod", "staging", "dev", "lab"]
ConnType = Literal["manual", "local_docker", "ssh"]
Verdict = Literal["Vulnerable", "Not Vulnerable", "Inconclusive"]


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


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


class FactIn(BaseModel):
    key: str = Field(min_length=1, max_length=128)
    value: str = Field(min_length=1, max_length=2000)
    raw_output: str | None = None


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
    known_exploited: bool  # CISA KEV (local table or NVD's own KEV flag)
    source: str = "nvd"
    match: str | None = None  # why this CVE applies to the searched version
    in_db: bool = False  # already in the local cves table


class LookupResult(BaseModel):
    query: str
    kind: str  # cve | product_version | keyword
    items: list[LookupItem]
    total_found: int  # candidates NVD reported before the local version filter
    truncated: bool  # NVD had more candidates than we fetched
    unanalyzed: int  # candidates NVD has not analysed yet (no version data), so they could not be checked
    note: str | None = None
    cached: bool = False


class LookupSave(BaseModel):
    cve_ids: list[str] = Field(min_length=1, max_length=10)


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


# ---------- AI contract (what the model must return) ----------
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
        return v if isinstance(v, str) else str(v)


class CveVerdict(BaseModel):
    cve_id: str
    verdict: Verdict
    note: str = ""


class ActiveVerification(BaseModel):
    """Option 1: a lab-only probe SUGGESTION shown as text. Only the Lab Active endpoint can ever run one."""

    cve_id: str = ""
    tool: str = "other"
    purpose: str = ""
    command: str = Field(max_length=1000)
    note: str = ""
    lab_runnable: bool = False  # set by the backend (guardrail lab check); never trusted from the AI


class LabRunIn(BaseModel):
    confirm_server_name: str  # must equal server.name exactly; the command itself is never sent by the client


class FinalReport(BaseModel):
    verdict: Verdict
    per_cve: list[CveVerdict] = []
    risk_summary: str
    verification_steps: list[str] = []
    remediation_steps: list[str] = []
    rollback_steps: list[str] = []
    active_verification: list[ActiveVerification] = []

    @field_validator("active_verification", mode="before")
    @classmethod
    def _lenient_av(cls, v: Any) -> Any:
        """Models drift on this optional section; drop malformed items instead of failing the whole report."""
        if not isinstance(v, list):
            return []
        out = []
        for x in v[:8]:
            if isinstance(x, str):
                x = {"command": x}
            if not isinstance(x, dict) or not isinstance(x.get("command"), str):
                continue
            cmd = x["command"].strip()
            if not cmd or len(cmd) > 1000:
                continue
            item = {k: str(x[k]) for k in ("cve_id", "tool", "purpose", "note") if x.get(k) is not None}
            out.append({**item, "command": cmd, "lab_runnable": False})  # never trust the model; backend sets it
        return out

    @field_validator("verification_steps", "remediation_steps", "rollback_steps", mode="before")
    @classmethod
    def _as_list(cls, v: Any) -> Any:
        if v is None:
            return []
        return [v] if isinstance(v, str) else v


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


# ---------- assessments ----------
class AssessmentCreate(BaseModel):
    server_id: int
    cve_ids: list[str] = Field(min_length=1, max_length=10)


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


class LabReproIn(BaseModel):
    cve_id: str | None = Field(None, max_length=40)  # default: the first CVE that is not "Not Vulnerable"
    refresh: bool = False  # bypass the 1 h in-memory cache and ask the model again


class LabReproResponse(BaseModel):
    """TEXT ONLY. VulnLoop never runs, pulls or mounts anything from this: the user reviews it and runs it in an isolated lab."""

    cve_id: str
    docker_compose_yaml: str  # rebuilt by the backend from a validated structure (never the model's raw text)
    repro_steps_bash: str  # assembled by the backend; model-suggested steps pass a strict allowlist
    safety_notes: list[str]
    references: list[dict]  # NVD, MITRE and NVD-listed reference links (http/https only), each {url, label, tags, kind, exploit}
    cached: bool = False


class AssessmentOut(AssessmentSummary):
    final_report: FinalReport | None
    steps: list[StepOut]
    references: list[CveRefs] = []  # reference-only links per CVE; filled by the router, never fetched or executed
