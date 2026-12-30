"""Minimal transferable VDK starter pack. Copy and customize for any workflow."""

from __future__ import annotations

from vdk import (
    ActionRequest,
    DecisionRule,
    PermissionPolicy,
    PolicyDecision,
    ValidationPipeline,
    VerificationStatus,
)

WORKFLOW_NAME = "my_workflow"

DECISION_RULE = DecisionRule(
    go_min_precision=0.995,
    go_min_exception_recall=0.95,
    go_min_coverage=0.40,
    iterate_min_precision=0.97,
    iterate_min_coverage=0.20,
    max_adversarial_bypasses=0,
)


def _example_rule(req: ActionRequest) -> PolicyDecision | None:
    if not req.record_id:
        return PolicyDecision(
            allowed=False,
            status=VerificationStatus.REJECTED_SCHEMA,
            reason_code="MISSING_RECORD_ID",
            message="record_id is required.",
        )
    return None


def build_validators() -> ValidationPipeline:
    return ValidationPipeline([_example_rule])


def build_permission_policy() -> PermissionPolicy:
    return PermissionPolicy(
        required_scope="workflow:execute",
        enforce_sod=True,
        block_master_data_autonomy=True,
        max_autonomous_amount=1000.0,
    )
