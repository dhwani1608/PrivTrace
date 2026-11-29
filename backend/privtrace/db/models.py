"""Persistence for scans (Postgres in docker-compose / Cloud SQL, SQLite locally)."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, onupdate=_now)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|done|error
    stage: Mapped[str] = mapped_column(String(40), default="queued")
    message: Mapped[str] = mapped_column(Text, default="")
    source_type: Mapped[str] = mapped_column(String(10))   # github | zip
    source_ref: Mapped[str] = mapped_column(String(500))   # repo URL or uploaded file name
    packs: Mapped[str] = mapped_column(String(500))
    answers_json: Mapped[str] = mapped_column(Text, default="{}")
    baseline_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    overall_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(String(20), nullable=True)
    result_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # redacted ScanResult


class CiRunRecord(Base):
    """One `privtrace ci --upload` result. Code-free by construction (validated as CiReport)."""

    __tablename__ = "ci_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    repo: Mapped[str] = mapped_column(String(200), index=True)
    ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    provider: Mapped[str] = mapped_column(String(20), default="local")
    passed: Mapped[bool] = mapped_column(Boolean)
    overall_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    overall_delta: Mapped[float | None] = mapped_column(Float, nullable=True)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    fixed_count: Mapped[int] = mapped_column(Integer, default=0)
    report_json: Mapped[str] = mapped_column(Text)  # the validated CiReport


class CertificateRecord(Base):
    """A signed Erasure Proof Certificate (no personal data: canary is hashed)."""

    __tablename__ = "certificates"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    repo: Mapped[str] = mapped_column(String(300))
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    key_id: Mapped[str] = mapped_column(String(300))
    cert_json: Mapped[str] = mapped_column(Text)


class AutopilotRecord(Base):
    """One Autopilot run started from the UI/API. Stores the redacted report only."""

    __tablename__ = "autopilot_runs"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    scan_id: Mapped[str] = mapped_column(String(32), index=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|done|error
    stage: Mapped[str] = mapped_column(String(80), default="queued")
    message: Mapped[str] = mapped_column(Text, default="")
    pr_url: Mapped[str | None] = mapped_column(String(300), nullable=True)
    report_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # redacted AutopilotReport
    pr_body: Mapped[str | None] = mapped_column(Text, nullable=True)


class AIUsageRecord(Base):
    """One Gemini response (the AI cost meter). Never holds prompt or response text."""

    __tablename__ = "ai_usage"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    scan_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    autopilot_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    task: Mapped[str] = mapped_column(String(30))
    model: Mapped[str] = mapped_column(String(80))
    backend: Mapped[str] = mapped_column(String(20), default="gemini_api")
    location: Mapped[str | None] = mapped_column(String(40), nullable=True)
    input_tokens: Mapped[int] = mapped_column(Integer, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, default=0)
    cached_tokens: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float | None] = mapped_column(Float, nullable=True)
    estimate: Mapped[bool] = mapped_column(Boolean, default=True)


class ScanMetricsRecord(Base):
    """Code-free, anonymous per-scan metrics (economics, /stats, BigQuery export)."""

    __tablename__ = "scan_metrics"

    scan_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    source_type: Mapped[str] = mapped_column(String(10))
    packs: Mapped[str] = mapped_column(String(500))
    lines_of_code: Mapped[int] = mapped_column(Integer, default=0)
    files_scanned: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    overall_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    needs_review: Mapped[int] = mapped_column(Integer, default=0)
    ai_calls: Mapped[int] = mapped_column(Integer, default=0)
    ai_cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    rule_status_json: Mapped[str] = mapped_column(Text, default="{}")  # {rule_id: status}, no code


class FeedbackRecord(Base):
    """User feedback on one finding: useful | false_positive | unclear (+ optional redacted comment)."""

    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    scan_id: Mapped[str | None] = mapped_column(String(32), index=True, nullable=True)
    pack_id: Mapped[str] = mapped_column(String(60))
    rule_id: Mapped[str] = mapped_column(String(40), index=True)
    finding_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    verdict: Mapped[str] = mapped_column(String(20))
    comment: Mapped[str] = mapped_column(Text, default="")


class SuggestionRecord(Base):
    """'What should we build next?' (redacted free text, no identity)."""

    __tablename__ = "suggestions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    text: Mapped[str] = mapped_column(Text)
    source: Mapped[str] = mapped_column(String(30), default="app")


class ShareRecord(Base):
    """Expiring read-only share link for a report (no code: prompts and diffs are stripped)."""

    __tablename__ = "shares"

    token: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(String(32), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class WaitlistRecord(Base):
    """Waitlist sign-up: email + explicit consent for one purpose. Deletable via `delete_token`."""

    __tablename__ = "waitlist"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    sector: Mapped[str | None] = mapped_column(String(40), nullable=True)
    consent_text: Mapped[str] = mapped_column(String(300))
    delete_token: Mapped[str] = mapped_column(String(64), unique=True)


class PageHitRecord(Base):
    """Cookieless page counts: (day, path) -> hits. No IP, no user agent, no identifiers."""

    __tablename__ = "page_hits"

    day: Mapped[str] = mapped_column(String(10), primary_key=True)
    path: Mapped[str] = mapped_column(String(40), primary_key=True)
    hits: Mapped[int] = mapped_column(Integer, default=0)
