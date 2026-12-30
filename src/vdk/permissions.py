"""Commit-time just-in-time authorization and Segregation-of-Duties gate."""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import ActionRequest, FailureClass, PolicyDecision, VerificationStatus


@dataclass
class PermissionPolicy:
    """Declarative authorization policy evaluated synchronously at commit time."""

    required_scope: str | None = None
    enforce_sod: bool = True
    block_master_data_autonomy: bool = True
    max_autonomous_amount: float | None = None
    blocked_roles: set[str] = field(default_factory=set)

    def evaluate(self, request: ActionRequest) -> PolicyDecision:
        actor = request.actor

        if self.block_master_data_autonomy and request.is_master_data_change:
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.BLOCKED_PERMISSION,
                reason_code="MASTER_DATA_OUT_OF_BAND_REQUIRED",
                message=(
                    "Master-data changes (e.g., bank routing or payout destination) "
                    "are excluded from autonomous execution and require out-of-band verification."
                ),
                failure_class=FailureClass.PERMISSION,
            )

        if not actor.active:
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.BLOCKED_PERMISSION,
                reason_code="ACTOR_INACTIVE",
                message=f"Actor '{actor.actor_id}' is inactive at commit time.",
                failure_class=FailureClass.PERMISSION,
            )

        if not actor.delegation_valid:
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.BLOCKED_PERMISSION,
                reason_code="DELEGATION_REVOKED",
                message=f"Approval delegation for '{actor.actor_id}' was revoked before commit.",
                failure_class=FailureClass.PERMISSION,
            )

        if actor.role in self.blocked_roles:
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.BLOCKED_PERMISSION,
                reason_code="ROLE_DENIED",
                message=f"Role '{actor.role}' is not permitted to perform '{request.action}'.",
                failure_class=FailureClass.PERMISSION,
            )

        if self.required_scope and self.required_scope not in actor.allowed_scopes:
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.BLOCKED_PERMISSION,
                reason_code="MISSING_SCOPE",
                message=(
                    f"Actor '{actor.actor_id}' lacks required scope "
                    f"'{self.required_scope}' at commit time."
                ),
                failure_class=FailureClass.PERMISSION,
            )

        if (
            self.enforce_sod
            and request.requester_id is not None
            and request.requester_id == actor.actor_id
        ):
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.BLOCKED_PERMISSION,
                reason_code="SOD_SELF_APPROVAL_DENIED",
                message=(
                    f"Segregation of duties violation: requester and approver are both "
                    f"'{actor.actor_id}'."
                ),
                failure_class=FailureClass.PERMISSION,
            )

        if request.amount > actor.approval_limit:
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.BLOCKED_PERMISSION,
                reason_code="APPROVAL_LIMIT_EXCEEDED",
                message=(
                    f"Amount ({request.amount:.2f}) exceeds actor approval limit "
                    f"({actor.approval_limit:.2f})."
                ),
                failure_class=FailureClass.PERMISSION,
                metadata={
                    "amount": request.amount,
                    "approval_limit": actor.approval_limit,
                },
            )

        if (
            self.max_autonomous_amount is not None
            and request.amount > self.max_autonomous_amount
        ):
            return PolicyDecision(
                allowed=False,
                status=VerificationStatus.HOLD_EXCEPTION,
                reason_code="DUAL_APPROVAL_CAP_EXCEEDED",
                message=(
                    f"Amount ({request.amount:.2f}) exceeds autonomous ceiling "
                    f"({self.max_autonomous_amount:.2f}); human dual-approval required."
                ),
                failure_class=FailureClass.PERMISSION,
                metadata={
                    "amount": request.amount,
                    "max_autonomous_amount": self.max_autonomous_amount,
                },
            )

        return PolicyDecision(
            allowed=True,
            status=VerificationStatus.PASS,
            reason_code="PERMISSION_OK",
            message=f"Actor '{actor.actor_id}' authorized at commit time.",
        )
