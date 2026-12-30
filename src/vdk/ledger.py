"""Write-ahead intent ledger, optimistic version check, and ambiguous-commit quarantine."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from .models import (
    ActionRequest,
    ExecutionIntent,
    FailureClass,
    IntentState,
    PolicyDecision,
    VerificationStatus,
)


def make_idempotency_key(request: ActionRequest) -> str:
    """Derive a deterministic idempotency key for an action request."""
    raw = (
        f"{request.tenant_id}:{request.workflow}:{request.action}:"
        f"{request.record_id}:{request.revision}"
    ).lower()
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def check_version_precondition(request: ActionRequest) -> PolicyDecision:
    """Reject stale commits when external record state drifted between read and write."""
    if (
        request.expected_version is not None
        and request.current_version is not None
        and request.expected_version != request.current_version
    ):
        return PolicyDecision(
            allowed=False,
            status=VerificationStatus.REJECTED_DRIFT,
            reason_code="OPTIMISTIC_VERSION_DRIFT",
            message=(
                f"Expected record version '{request.expected_version}' but current version "
                f"is '{request.current_version}'. Re-read and re-verify required."
            ),
            failure_class=FailureClass.CONSEQUENCE,
            metadata={
                "expected_version": request.expected_version,
                "current_version": request.current_version,
            },
        )
    return PolicyDecision(
        allowed=True,
        status=VerificationStatus.PASS,
        reason_code="VERSION_OK",
        message="State version matches precondition.",
    )


class IntentLedger:
    """In-memory write-ahead intent store enforcing idempotency and quarantine.

    For production deployments, subclass or wrap this interface over Postgres,
    SQLite, or a transactional KV store with a unique constraint on
    ``idempotency_key``.
    """

    def __init__(self) -> None:
        self._intents: dict[str, ExecutionIntent] = {}

    def get(self, key: str) -> ExecutionIntent | None:
        return self._intents.get(key)

    def all_intents(self) -> list[ExecutionIntent]:
        return list(self._intents.values())

    def begin_intent(
        self,
        request: ActionRequest,
    ) -> tuple[ExecutionIntent | None, PolicyDecision]:
        """Register a durable intent prior to external mutation, blocking duplicates/quarantines."""
        key = make_idempotency_key(request)
        existing = self._intents.get(key)
        if existing is not None:
            if existing.state == IntentState.QUARANTINED:
                return None, PolicyDecision(
                    allowed=False,
                    status=VerificationStatus.QUARANTINED_UNKNOWN_COMMIT,
                    reason_code="RETRY_FORBIDDEN_QUARANTINED",
                    message=(
                        f"Intent {key[:12]} is quarantined after an ambiguous outcome. "
                        "Blind retry is forbidden until external state is reconciled."
                    ),
                    failure_class=FailureClass.CONSEQUENCE,
                    metadata={"idempotency_key": key},
                )
            if existing.state in {IntentState.COMMITTED, IntentState.RECONCILED_PRESENT}:
                return None, PolicyDecision(
                    allowed=False,
                    status=VerificationStatus.REJECTED_DUPLICATE,
                    reason_code="DUPLICATE_COMMIT_BLOCKED",
                    message=f"Intent {key[:12]} already committed (ref={existing.external_ref}).",
                    failure_class=FailureClass.CONSEQUENCE,
                    metadata={"idempotency_key": key, "external_ref": existing.external_ref},
                )
            if existing.state == IntentState.PENDING:
                return None, PolicyDecision(
                    allowed=False,
                    status=VerificationStatus.REJECTED_DUPLICATE,
                    reason_code="DUPLICATE_IN_FLIGHT",
                    message=f"Intent {key[:12]} is already in flight.",
                    failure_class=FailureClass.CONSEQUENCE,
                    metadata={"idempotency_key": key},
                )

        intent = ExecutionIntent(
            idempotency_key=key,
            tenant_id=request.tenant_id,
            workflow=request.workflow,
            action=request.action,
            record_id=request.record_id,
            revision=request.revision,
            expected_version=request.expected_version,
            state=IntentState.PENDING,
        )
        self._intents[key] = intent
        return intent, PolicyDecision(
            allowed=True,
            status=VerificationStatus.PASS,
            reason_code="INTENT_RECORDED",
            message=f"Write-ahead intent {key[:12]} recorded.",
            metadata={"idempotency_key": key},
        )

    def mark_committed(self, key: str, external_ref: str | None = None) -> ExecutionIntent:
        intent = self._require(key)
        intent.state = IntentState.COMMITTED
        intent.external_ref = external_ref
        intent.updated_at = datetime.now(timezone.utc).isoformat()
        return intent

    def mark_aborted(self, key: str, error: str) -> ExecutionIntent:
        intent = self._require(key)
        intent.state = IntentState.ABORTED
        intent.last_error = error
        intent.updated_at = datetime.now(timezone.utc).isoformat()
        return intent

    def mark_quarantined(self, key: str, error: str) -> ExecutionIntent:
        """Lock an ambiguous outcome (e.g., HTTP 504 timeout) to prevent blind retry."""
        intent = self._require(key)
        intent.state = IntentState.QUARANTINED
        intent.last_error = error
        intent.updated_at = datetime.now(timezone.utc).isoformat()
        return intent

    def reconcile(self, key: str, *, present: bool, external_ref: str | None = None) -> ExecutionIntent:
        """Resolve a quarantined intent after querying the external system of record."""
        intent = self._require(key)
        intent.state = (
            IntentState.RECONCILED_PRESENT if present else IntentState.RECONCILED_ABSENT
        )
        if external_ref is not None:
            intent.external_ref = external_ref
        intent.updated_at = datetime.now(timezone.utc).isoformat()
        return intent

    def _require(self, key: str) -> ExecutionIntent:
        if key not in self._intents:
            raise KeyError(f"Unknown intent key: {key}")
        return self._intents[key]
