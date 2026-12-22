from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Env = Literal["prod", "staging", "dev"]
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


class ServerOut(ORM):
    id: int
    name: str
    os: str
    environment: str
    tags: list[str]
    notes: str
    created_at: datetime
    updated_at: datetime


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


class FinalReport(BaseModel):
    verdict: Verdict
    per_cve: list[CveVerdict] = []
    risk_summary: str
    verification_steps: list[str] = []
    remediation_steps: list[str] = []
    rollback_steps: list[str] = []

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
    cve_ids: list[str]
    status: str
    turn_count: int
    max_turns: int
    verdict: str | None
    created_at: datetime
    finished_at: datetime | None


class AssessmentOut(AssessmentSummary):
    final_report: FinalReport | None
    steps: list[StepOut]
