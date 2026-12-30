"""Unified verification gate combining schema, permission, version, and idempotency checks."""

from __future__ import annotations

from typing import Callable, TypeVar

from .ledger import IntentLedger, check_version_precondition
from .models import ActionRequest, AuditEvent, PolicyDecision, VerificationStatus
from .permissions import PermissionPolicy
from .validators import ValidationPipeline

T = TypeVar("T")


class VerificationGate:
    """Reusable deterministic boundary wrapping any AI-proposed workflow action."""

    def __init__(
        self,
        *,
        validators: ValidationPipeline | None = None,
        permission_policy: PermissionPolicy | None = None,
        ledger: IntentLedger | None = None,
    ) -> None:
        self.validators = validators or ValidationPipeline()
        self.permission_policy = permission_policy or PermissionPolicy()
        self.ledger = ledger or IntentLedger()
        self.audit_log: list[AuditEvent] = []

    def evaluate(self, request: ActionRequest, *, record_intent: bool = True) -> PolicyDecision:
        """Run all deterministic gates in strict fail-closed order."""
        # 1. Permission & SoD check (evaluated synchronously at commit time)
        perm_decision = self.permission_policy.evaluate(request)
        if not perm_decision.allowed:
            self._audit("permission", perm_decision, request)
            return perm_decision

        # 2. Optimistic state version precondition (stale read protection)
        version_decision = check_version_precondition(request)
        if not version_decision.allowed:
            self._audit("version", version_decision, request)
            return version_decision

        # 3. Deterministic messy-data / exception validation
        val_decision = self.validators.run(request)
        if not val_decision.allowed:
            self._audit("validation", val_decision, request)
            return val_decision

        # 4. Write-ahead intent / idempotency lock
        if record_intent:
            intent, intent_decision = self.ledger.begin_intent(request)
            if not intent_decision.allowed or intent is None:
                self._audit("ledger", intent_decision, request)
                return intent_decision
            auto_decision = PolicyDecision(
                allowed=True,
                status=VerificationStatus.AUTO_STAGE,
                reason_code="VERIFIED_AUTO_STAGE",
                message="All gates passed; write-ahead intent recorded.",
                metadata={"idempotency_key": intent.idempotency_key},
            )
            self._audit("gate", auto_decision, request, idempotency_key=intent.idempotency_key)
            return auto_decision

        auto_decision = PolicyDecision(
            allowed=True,
            status=VerificationStatus.AUTO_STAGE,
            reason_code="VERIFIED_DRY_RUN",
            message="All gates passed (dry-run, no intent recorded).",
        )
        self._audit("gate", auto_decision, request)
        return auto_decision

    def execute(
        self,
        request: ActionRequest,
        commit_fn: Callable[[ActionRequest, str], T],
        *,
        ambiguous_error_types: tuple[type[BaseException], ...] = (TimeoutError, ConnectionError),
    ) -> tuple[T | None, PolicyDecision]:
        """Verify, record write-ahead intent, execute commit_fn, and quarantine unknowns."""
        decision = self.evaluate(request, record_intent=True)
        if not decision.allowed:
            return None, decision

        key = str(decision.metadata["idempotency_key"])
        try:
            result = commit_fn(request, key)
        except ambiguous_error_types as exc:
            self.ledger.mark_quarantined(key, f"{type(exc).__name__}: {exc}")
            q_decision = PolicyDecision(
                allowed=False,
                status=VerificationStatus.QUARANTINED_UNKNOWN_COMMIT,
                reason_code="COMMIT_TIMEOUT_QUARANTINED",
                message=(
                    f"Ambiguous commit outcome ({type(exc).__name__}: {exc}). "
                    "Intent quarantined; automatic retry forbidden until reconciled."
                ),
                metadata={"idempotency_key": key},
            )
            self._audit("commit", q_decision, request, idempotency_key=key)
            return None, q_decision
        except Exception as exc:
            # Unknown callback failures may occur after an external side effect.
            self.ledger.mark_quarantined(key, type(exc).__name__)
            raise

        self.ledger.mark_committed(key, external_ref=str(result) if result is not None else None)
        committed = PolicyDecision(
            allowed=True,
            status=VerificationStatus.PASS,
            reason_code="COMMIT_CONFIRMED",
            message=f"Intent {key[:12]} committed successfully.",
            metadata={"idempotency_key": key},
        )
        self._audit("commit", committed, request, idempotency_key=key)
        return result, committed

    def _audit(
        self,
        stage: str,
        decision: PolicyDecision,
        request: ActionRequest,
        *,
        idempotency_key: str | None = None,
    ) -> None:
        self.audit_log.append(
            AuditEvent(
                stage=stage,
                status=decision.status,
                reason_code=decision.reason_code,
                message=decision.message,
                idempotency_key=idempotency_key or decision.metadata.get("idempotency_key"),
                record_id=request.record_id,
                actor_id=request.actor.actor_id,
                details=dict(decision.metadata),
            )
        )
