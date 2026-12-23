from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import TypeDecorator

from .config import settings
from .db import Base


def now() -> datetime:
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """SQLite drops tzinfo; store naive UTC, return aware UTC so JSON carries the offset."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value else value

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=timezone.utc) if value else value


class Server(Base):
    __tablename__ = "servers"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    os: Mapped[str] = mapped_column(String(200), default="")
    environment: Mapped[str] = mapped_column(String(20), default="dev")
    tags: Mapped[list] = mapped_column(JSON, default=list)
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now, onupdate=now)

    # v3 remote execution. Any new column here must also be listed in db.ensure_columns().
    connection_type: Mapped[str] = mapped_column(String(16), default="manual", server_default="manual")
    container_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    ssh_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22, server_default="22")
    ssh_user: Mapped[str | None] = mapped_column(String(100), nullable=True)
    ssh_auth_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    ssh_secret_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)  # Fernet token, never serialized
    ssh_host_key: Mapped[str | None] = mapped_column(Text, nullable=True)  # TOFU pin: "<type> <base64>"

    facts: Mapped[list["ServerFact"]] = relationship(cascade="all, delete-orphan")

    @property
    def has_secret(self) -> bool:
        return bool(self.ssh_secret_encrypted)

    @property
    def ssh_host_key_fingerprint(self) -> str | None:
        if not self.ssh_host_key:
            return None
        import base64
        import hashlib

        try:
            blob = base64.b64decode(self.ssh_host_key.split(" ", 1)[1])
        except (IndexError, ValueError):
            return None
        return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


class ServerFact(Base):
    __tablename__ = "server_facts"
    __table_args__ = (UniqueConstraint("server_id", "key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(String(128))
    value: Mapped[str] = mapped_column(Text)
    raw_output: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_step_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    collected_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class Cve(Base):
    __tablename__ = "cves"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(16), default="UNKNOWN", index=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    vendor: Mapped[str] = mapped_column(String(200), default="")
    product: Mapped[str] = mapped_column(String(200), default="")
    # ponytail: for KEV rows this is the KEV dateAdded (what "newest" means for triage), not the NVD publish date.
    published_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True, index=True)
    known_exploited: Mapped[bool] = mapped_column(Boolean, default=False)
    required_action: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String(16), default="cisa")
    raw: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    synced_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class Finding(Base):
    """Deterministic Trivy result: this server/target has this package at this version affected by this CVE."""

    __tablename__ = "findings"
    __table_args__ = (Index("ix_findings_server_cve", "server_id", "cve_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"))
    cve_id: Mapped[str] = mapped_column(ForeignKey("cves.id"))
    pkg_name: Mapped[str] = mapped_column(String(300))
    installed_version: Mapped[str] = mapped_column(String(200), default="")
    fixed_version: Mapped[str] = mapped_column(String(300), default="")  # "" = no fix published
    severity: Mapped[str] = mapped_column(String(16), default="UNKNOWN", index=True)
    target: Mapped[str] = mapped_column(String(300))
    target_kind: Mapped[str] = mapped_column(String(16))  # image | sbom | lockfile
    scanned_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)

    cve: Mapped["Cve"] = relationship()


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[int] = mapped_column(primary_key=True)
    server_id: Mapped[int] = mapped_column(ForeignKey("servers.id"), index=True)
    cve_ids: Mapped[list] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="running")
    turn_count: Mapped[int] = mapped_column(Integer, default=0)
    verdict: Mapped[str | None] = mapped_column(String(32), nullable=True)
    final_report: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    # Live mode (ENABLE_LIVE_EXEC). Any new column here must also be listed in db.ensure_columns().
    live_status: Mapped[str | None] = mapped_column(String(16), nullable=True)  # None | running | done
    live_report: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    live_max_rounds: Mapped[int | None] = mapped_column(Integer, nullable=True)  # cap used by THIS run (env may change later)
    # Auto assessment: no CVE was picked by the user; CVEs are discovered from the observed facts (NVD).
    auto: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    # blackbox = attack from OUTSIDE (only the URL/network via the host-side docker toolbox, no internal facts);
    # whitebox = real shell inside the target (docker exec / ssh) with the triage facts + CVE list.
    attack_mode: Mapped[str] = mapped_column(String(16), default="whitebox", server_default="whitebox")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    server: Mapped[Server] = relationship()
    steps: Mapped[list["AssessmentStep"]] = relationship(
        order_by="AssessmentStep.step_no", cascade="all, delete-orphan"
    )
    live_steps: Mapped[list["LiveStep"]] = relationship(
        order_by="LiveStep.step_no", cascade="all, delete-orphan"
    )

    @property
    def server_name(self) -> str:
        return self.server.name

    @property
    def connection_type(self) -> str:
        return self.server.connection_type

    @property
    def server_environment(self) -> str:
        return self.server.environment

    @property
    def max_turns(self) -> int:
        return settings.max_turns


class AssessmentStep(Base):
    """Row N = AI output of turn N + the user's answer to that turn's command."""

    __tablename__ = "assessment_steps"
    __table_args__ = (UniqueConstraint("assessment_id", "step_no"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    step_no: Mapped[int] = mapped_column(Integer)
    ai_status: Mapped[str] = mapped_column(String(24))
    reasoning: Mapped[str] = mapped_column(Text, default="")
    command: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    command_blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    user_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    user_image_path: Mapped[str | None] = mapped_column(String(200), nullable=True)
    extracted_facts: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class LiveStep(Base):
    """Live mode (ENABLE_LIVE_EXEC): row N = the AI's chosen command + the REAL output executed on the target."""

    __tablename__ = "live_steps"
    __table_args__ = (UniqueConstraint("assessment_id", "step_no"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    step_no: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16))  # attack | done
    reasoning: Mapped[str] = mapped_column(Text, default="")
    command: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    command_blocked: Mapped[bool] = mapped_column(Boolean, default=False)
    output: Mapped[str | None] = mapped_column(Text, nullable=True)  # stdout+stderr as the AI saw it (capped)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observations: Mapped[list] = mapped_column(JSON, default=list)
    loot: Mapped[list] = mapped_column(JSON, default=list)
    facts: Mapped[list] = mapped_column(JSON, default=list)  # target facts recorded in this round (pkg.*.version, os.*, svc.*)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)

    @property
    def plain_command(self) -> str | None:
        """Bare Kali/host form of this round's command (`docker run ...` stripped) - computed on read, never stored."""
        from . import plaincmd  # local import: no import cycle (plaincmd -> executor -> ...)
        cmd = self.command.get("command") if isinstance(self.command, dict) else None
        return plaincmd.plain_command(cmd)
