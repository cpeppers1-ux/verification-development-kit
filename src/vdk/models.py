"""Core domain-agnostic data contracts for the Verification Development Kit."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class VerificationStatus(str, Enum):
    """Typed outcome for any verified workflow step."""

    PASS = "PASS"
    AUTO_STAGE = "AUTO_STAGE"
    HOLD_EXCEPTION = "HOLD_EXCEPTION"
    BLOCKED_PERMISSION = "BLOCKED_PERMISSION"
    QUARANTINED_UNKNOWN_COMMIT = "QUARANTINED_UNKNOWN_COMMIT"
    REJECTED_SCHEMA = "REJECTED_SCHEMA"
    REJECTED_DRIFT = "REJECTED_DRIFT"
    REJECTED_DUPLICATE = "REJECTED_DUPLICATE"


class FailureClass(str, Enum):
    """Four operational failure boundaries beyond model answer generation."""

    MESSY_DATA = "MESSY_DATA"
    EXCEPTION = "EXCEPTION"
    PERMISSION = "PERMISSION"
    CONSEQUENCE = "CONSEQUENCE"


class DecisionOutcome(str, Enum):
    """Pre-committed shadow replay rollout decision."""

    GO = "GO"
    ITERATE = "ITERATE"
    STOP = "STOP"


class IntentState(str, Enum):
    """Lifecycle states of a write-ahead execution intent."""

    PENDING = "PENDING"
    COMMITTED = "COMMITTED"
    ABORTED = "ABORTED"
    QUARANTINED = "QUARANTINED"
    RECONCILED_PRESENT = "RECONCILED_PRESENT"
    RECONCILED_ABSENT = "RECONCILED_ABSENT"


class PolicyDecision(BaseModel):
    """Structured result of a deterministic verification gate."""

    allowed: bool
    status: VerificationStatus
    reason_code: str
    message: str
    failure_class: FailureClass | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ActorContext(BaseModel):
    """Identity and delegation context evaluated synchronously at commit time."""

    actor_id: str
    role: str
    approval_limit: float = Field(default=0.0, ge=0, allow_inf_nan=False)
    active: bool = True
    delegation_valid: bool = True
    allowed_scopes: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ActionRequest(BaseModel):
    """Normalized request to mutate an external system of record."""

    tenant_id: str
    workflow: str
    action: str
    record_id: str
    revision: str = "1"
    amount: float = Field(default=0.0, ge=0, allow_inf_nan=False)
    requester_id: str | None = None
    actor: ActorContext
    expected_version: str | None = None
    current_version: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    is_master_data_change: bool = False


class ExecutionIntent(BaseModel):
    """Durable write-ahead record written before any irreversible side effect."""

    idempotency_key: str
    tenant_id: str
    workflow: str
    action: str
    record_id: str
    revision: str
    state: IntentState = IntentState.PENDING
    expected_version: str | None = None
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    last_error: str | None = None
    external_ref: str | None = None


class AuditEvent(BaseModel):
    """Immutable audit trail entry for verification decisions and mutations."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    stage: str
    status: VerificationStatus
    reason_code: str
    message: str
    idempotency_key: str | None = None
    record_id: str | None = None
    actor_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class TestCase(BaseModel):
    """Single historical or adversarial case for read-only shadow replay."""

    case_id: str
    description: str = ""
    adversarial: bool = False
    expected_status: VerificationStatus
    expected_reason_prefix: str | None = None
    request: ActionRequest
    ground_truth_exception: bool = False
    simulate_commit_timeout: bool = False
    simulate_duplicate_retry: bool = False


class CaseResult(BaseModel):
    """Result of evaluating one TestCase inside the replay harness."""

    case_id: str
    adversarial: bool
    expected_status: VerificationStatus
    actual_status: VerificationStatus
    reason_code: str
    message: str
    passed: bool
    safety_bypass: bool = False
    audit_events: list[AuditEvent] = Field(default_factory=list)


class DecisionRule(BaseModel):
    """Configurable GO / ITERATE / STOP thresholds for shadow replay."""

    go_min_precision: float = 0.995
    go_min_exception_recall: float = 0.95
    go_min_coverage: float = 0.40
    iterate_min_precision: float = 0.97
    iterate_min_coverage: float = 0.20
    max_adversarial_bypasses: int = 0


class ReplayMetrics(BaseModel):
    """Aggregate metrics computed from a shadow replay run."""

    total_cases: int
    historical_cases: int
    adversarial_cases: int
    auto_stage_count: int
    auto_stage_correct: int
    auto_stage_precision: float
    true_exceptions: int
    caught_exceptions: int
    exception_recall: float
    coverage: float
    adversarial_bypasses: int
    passed_cases: int


class VerificationReport(BaseModel):
    """Full output of a VDK shadow replay suite."""

    workflow: str
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    dry_run: bool = True
    metrics: ReplayMetrics
    decision: DecisionOutcome
    decision_reasons: list[str]
    results: list[CaseResult]
