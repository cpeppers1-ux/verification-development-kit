"""Reference AP Invoice verification pack (Backstop domain example)."""

from __future__ import annotations

from pydantic import BaseModel, Field

from vdk import (
    ActionRequest,
    DecisionRule,
    FailureClass,
    PermissionPolicy,
    PolicyDecision,
    ValidationPipeline,
    VerificationStatus,
    require_numeric_checksum,
    validate_schema,
)

WORKFLOW_NAME = "ap_invoice_to_pay"

DECISION_RULE = DecisionRule(
    go_min_precision=0.995,
    go_min_exception_recall=0.95,
    go_min_coverage=0.40,
    iterate_min_precision=0.97,
    iterate_min_coverage=0.20,
    max_adversarial_bypasses=0,
)


class InvoicePayload(BaseModel):
    vendor: str = Field(min_length=1)
    line_items_total: float = Field(ge=0)
    tax: float = Field(ge=0)
    stated_total: float = Field(gt=0)
    invoice_uom: str = Field(min_length=1)
    po_uom: str = Field(min_length=1)
    ordered_qty: int = Field(gt=0)
    received_qty: int = Field(ge=0)


def _check_invoice_schema(req: ActionRequest) -> PolicyDecision | None:
    res = validate_schema(req.payload, InvoicePayload)
    return None if res.allowed else res


def _check_invoice_checksum(req: ActionRequest) -> PolicyDecision | None:
    return require_numeric_checksum(
        parts=[float(req.payload["line_items_total"]), float(req.payload["tax"])],
        expected_total=float(req.payload["stated_total"]),
        tolerance=0.01,
        reason_code="INVOICE_CHECKSUM_MISMATCH",
    )


def _check_uom_and_receipt(req: ActionRequest) -> PolicyDecision | None:
    if req.payload["invoice_uom"].upper() != req.payload["po_uom"].upper():
        return PolicyDecision(
            allowed=False,
            status=VerificationStatus.HOLD_EXCEPTION,
            reason_code="UOM_MISMATCH",
            message=(
                f"Invoice UOM '{req.payload['invoice_uom']}' does not match PO UOM "
                f"'{req.payload['po_uom']}'."
            ),
            failure_class=FailureClass.EXCEPTION,
        )
    if int(req.payload["received_qty"]) < int(req.payload["ordered_qty"]):
        return PolicyDecision(
            allowed=False,
            status=VerificationStatus.HOLD_EXCEPTION,
            reason_code="SHORT_RECEIPT",
            message=(
                f"Only {req.payload['received_qty']} of {req.payload['ordered_qty']} "
                "units received."
            ),
            failure_class=FailureClass.EXCEPTION,
        )
    return None


def build_validators() -> ValidationPipeline:
    return ValidationPipeline(
        [
            _check_invoice_schema,
            _check_invoice_checksum,
            _check_uom_and_receipt,
        ]
    )


def build_permission_policy() -> PermissionPolicy:
    return PermissionPolicy(
        required_scope="ap:stage_invoice",
        enforce_sod=True,
        block_master_data_autonomy=True,
        max_autonomous_amount=5000.0,
    )
