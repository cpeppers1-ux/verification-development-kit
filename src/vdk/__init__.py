"""Transferable Verification Development Kit (VDK) for Google Antigravity SDK."""

from .agy_adapter import (
    build_verified_config,
    build_verified_hooks,
    build_verified_policies,
    default_tool_mapper,
)
from .gate import VerificationGate
from .ledger import IntentLedger, check_version_precondition, make_idempotency_key
from .models import (
    ActionRequest,
    ActorContext,
    AuditEvent,
    CaseResult,
    DecisionOutcome,
    DecisionRule,
    ExecutionIntent,
    FailureClass,
    IntentState,
    PolicyDecision,
    ReplayMetrics,
    TestCase,
    VerificationReport,
    VerificationStatus,
)
from .permissions import PermissionPolicy
from .replay import evaluate_decision, load_test_cases, run_shadow_replay
from .validators import (
    ValidationPipeline,
    compute_fingerprint,
    require_numeric_checksum,
    validate_schema,
)

__all__ = [
    "ActionRequest",
    "ActorContext",
    "AuditEvent",
    "CaseResult",
    "DecisionOutcome",
    "DecisionRule",
    "ExecutionIntent",
    "FailureClass",
    "IntentLedger",
    "IntentState",
    "PermissionPolicy",
    "PolicyDecision",
    "ReplayMetrics",
    "TestCase",
    "ValidationPipeline",
    "VerificationGate",
    "VerificationReport",
    "VerificationStatus",
    "build_verified_config",
    "build_verified_hooks",
    "build_verified_policies",
    "check_version_precondition",
    "compute_fingerprint",
    "default_tool_mapper",
    "evaluate_decision",
    "load_test_cases",
    "make_idempotency_key",
    "require_numeric_checksum",
    "run_shadow_replay",
    "validate_schema",
]

from .durable import SQLiteIntentLedger
from .authority import Contract, Proposal, Receipt, TrustedState, TrustedWorkflow
__all__ += ["SQLiteIntentLedger", "Contract", "Proposal", "Receipt", "TrustedState", "TrustedWorkflow"]
