"""Deterministic messy-data and exception validation engine."""

from __future__ import annotations

import hashlib
import json
import math
from typing import Callable

from pydantic import BaseModel, ValidationError

from .models import ActionRequest, FailureClass, PolicyDecision, VerificationStatus

ValidatorFn = Callable[[ActionRequest], PolicyDecision | None]


def compute_fingerprint(
    *,
    tenant_id: str,
    workflow: str,
    record_id: str,
    normalized_fields: dict[str, object] | None = None,
) -> str:
    """Create a canonical SHA-256 fingerprint for duplicate detection."""
    clean_id = "".join(ch for ch in record_id.upper() if ch.isalnum())
    canonical = {
        "tenant_id": tenant_id.strip().lower(),
        "workflow": workflow.strip().lower(),
        "record_id": clean_id,
        "fields": normalized_fields or {},
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def validate_schema(
    payload: dict[str, object],
    schema: type[BaseModel],
) -> PolicyDecision:
    """Validate an untyped model output payload against a strict Pydantic schema."""
    try:
        schema.model_validate(payload, strict=True)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first.get("loc", ()))
        return PolicyDecision(
            allowed=False,
            status=VerificationStatus.REJECTED_SCHEMA,
            reason_code="SCHEMA_VALIDATION_FAILED",
            message=f"Schema error at '{loc or 'root'}': {first.get('msg', 'invalid')}",
            failure_class=FailureClass.MESSY_DATA,
            metadata={"error_count": len(exc.errors())},
        )
    return PolicyDecision(
        allowed=True,
        status=VerificationStatus.PASS,
        reason_code="SCHEMA_OK",
        message="Payload satisfies schema contract.",
    )


def require_numeric_checksum(
    *,
    parts: list[float],
    expected_total: float,
    tolerance: float = 0.01,
    reason_code: str = "CHECKSUM_MISMATCH",
) -> PolicyDecision | None:
    """Check that line components sum to the stated total within tolerance."""
    if not all(math.isfinite(x) for x in [*parts, expected_total, tolerance]) or tolerance < 0:
        return PolicyDecision(allowed=False, status=VerificationStatus.HOLD_EXCEPTION, reason_code="INVALID_NUMERIC_INPUT", message="Nonfinite numeric input or invalid tolerance.")
    computed = round(sum(parts), 4)
    diff = abs(computed - round(expected_total, 4))
    if diff > tolerance:
        return PolicyDecision(
            allowed=False,
            status=VerificationStatus.HOLD_EXCEPTION,
            reason_code=reason_code,
            message=(
                f"Component sum ({computed:.2f}) differs from stated total "
                f"({expected_total:.2f}) by {diff:.2f} (tolerance {tolerance:.2f})."
            ),
            failure_class=FailureClass.MESSY_DATA,
            metadata={"computed_sum": computed, "expected_total": expected_total, "diff": diff},
        )
    return None


class ValidationPipeline:
    """Ordered deterministic validator chain run before any workflow mutation."""

    def __init__(self, validators: list[ValidatorFn] | None = None) -> None:
        self._validators: list[ValidatorFn] = list(validators or [])

    def add(self, validator: ValidatorFn) -> "ValidationPipeline":
        self._validators.append(validator)
        return self

    def run(self, request: ActionRequest) -> PolicyDecision:
        for validator in self._validators:
            try:
                decision = validator(request)
            except Exception as exc:  # Fail closed on validator error
                return PolicyDecision(
                    allowed=False,
                    status=VerificationStatus.HOLD_EXCEPTION,
                    reason_code="VALIDATOR_EXCEPTION_FAIL_CLOSED",
                    message=f"Validator raised {type(exc).__name__}: {exc}",
                    failure_class=FailureClass.EXCEPTION,
                )
            if decision is not None and not decision.allowed:
                return decision
        return PolicyDecision(
            allowed=True,
            status=VerificationStatus.PASS,
            reason_code="VALIDATION_OK",
            message="All deterministic validators passed.",
        )
