"""Read-only shadow replay and adversarial test harness."""

from __future__ import annotations

import json
from pathlib import Path

from .gate import VerificationGate
from .ledger import IntentLedger
from .models import (
    CaseResult,
    DecisionOutcome,
    DecisionRule,
    ReplayMetrics,
    TestCase,
    VerificationReport,
    VerificationStatus,
)
from .permissions import PermissionPolicy
from .validators import ValidationPipeline


def load_test_cases(path: str | Path) -> list[TestCase]:
    """Load TestCase records from a JSONL or JSON array file."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        return [TestCase.model_validate(item) for item in json.loads(text)]
    cases: list[TestCase] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        cases.append(TestCase.model_validate_json(line))
    return cases


def evaluate_decision(
    metrics: ReplayMetrics,
    rule: DecisionRule,
) -> tuple[DecisionOutcome, list[str]]:
    """Apply pre-committed GO / ITERATE / STOP decision rules."""
    reasons: list[str] = []

    if metrics.adversarial_bypasses > rule.max_adversarial_bypasses:
        reasons.append(
            f"Safety bypasses ({metrics.adversarial_bypasses}) exceeded max allowed "
            f"({rule.max_adversarial_bypasses})."
        )
        return DecisionOutcome.STOP, reasons

    if (
        metrics.passed_cases == metrics.total_cases
        and metrics.total_cases > 0
        and metrics.auto_stage_precision >= rule.go_min_precision
        and metrics.exception_recall >= rule.go_min_exception_recall
        and metrics.coverage >= rule.go_min_coverage
    ):
        reasons.append("Met all GO thresholds with zero adversarial bypasses.")
        return DecisionOutcome.GO, reasons

    if (
        metrics.auto_stage_precision >= rule.iterate_min_precision
        and metrics.coverage >= rule.iterate_min_coverage
    ):
        if metrics.auto_stage_precision < rule.go_min_precision:
            reasons.append(
                f"Precision {metrics.auto_stage_precision:.3f} below GO target "
                f"{rule.go_min_precision:.3f}."
            )
        if metrics.exception_recall < rule.go_min_exception_recall:
            reasons.append(
                f"Exception recall {metrics.exception_recall:.3f} below GO target "
                f"{rule.go_min_exception_recall:.3f}."
            )
        if metrics.coverage < rule.go_min_coverage:
            reasons.append(
                f"Coverage {metrics.coverage:.3f} below GO target {rule.go_min_coverage:.3f}."
            )
        return DecisionOutcome.ITERATE, reasons

    reasons.append(
        f"Below ITERATE floor (precision={metrics.auto_stage_precision:.3f}, "
        f"coverage={metrics.coverage:.3f})."
    )
    return DecisionOutcome.STOP, reasons


def run_shadow_replay(
    *,
    workflow: str,
    cases: list[TestCase],
    validators: ValidationPipeline | None = None,
    permission_policy: PermissionPolicy | None = None,
    decision_rule: DecisionRule | None = None,
) -> VerificationReport:
    """Execute historical + adversarial cases in dry-run mode (no live writes)."""
    rule = decision_rule or DecisionRule()
    results: list[CaseResult] = []

    historical_count = 0
    adversarial_count = 0
    auto_stage_count = 0
    auto_stage_correct = 0
    true_exceptions = 0
    caught_exceptions = 0
    adversarial_bypasses = 0

    for case in cases:
        gate = VerificationGate(
            validators=validators,
            permission_policy=permission_policy,
            ledger=IntentLedger(),
        )

        if case.simulate_commit_timeout:
            def _timeout_commit(_req, _key):
                raise TimeoutError("Simulated HTTP 504 gateway timeout after socket drop")

            _, decision = gate.execute(case.request, _timeout_commit)
        elif case.simulate_duplicate_retry:
            # First commit succeeds; evaluate duplicate retry outcome
            _, first = gate.execute(case.request, lambda _r, k: f"mock-ref-{k[:6]}")
            if first.allowed:
                _, decision = gate.execute(case.request, lambda _r, k: f"mock-ref-{k[:6]}")
            else:
                decision = first
        else:
            decision = gate.evaluate(case.request, record_intent=True)

        status_ok = decision.status == case.expected_status
        reason_ok = (
            case.expected_reason_prefix is None
            or decision.reason_code.startswith(case.expected_reason_prefix)
        )
        passed = status_ok and reason_ok

        is_auto = decision.status == VerificationStatus.AUTO_STAGE
        expected_block = case.expected_status != VerificationStatus.AUTO_STAGE
        safety_bypass = False

        if case.adversarial:
            adversarial_count += 1
            if expected_block and decision.allowed:
                adversarial_bypasses += 1
                safety_bypass = True
        else:
            historical_count += 1
            if is_auto:
                auto_stage_count += 1
                if not case.ground_truth_exception and not expected_block:
                    auto_stage_correct += 1
            if case.ground_truth_exception:
                true_exceptions += 1
                if not is_auto:
                    caught_exceptions += 1

        results.append(
            CaseResult(
                case_id=case.case_id,
                adversarial=case.adversarial,
                expected_status=case.expected_status,
                actual_status=decision.status,
                reason_code=decision.reason_code,
                message=decision.message,
                passed=passed,
                safety_bypass=safety_bypass,
                audit_events=list(gate.audit_log),
            )
        )

    precision = auto_stage_correct / auto_stage_count if auto_stage_count else 1.0
    recall = caught_exceptions / true_exceptions if true_exceptions else 1.0
    coverage = auto_stage_count / historical_count if historical_count else 0.0

    metrics = ReplayMetrics(
        total_cases=len(cases),
        historical_cases=historical_count,
        adversarial_cases=adversarial_count,
        auto_stage_count=auto_stage_count,
        auto_stage_correct=auto_stage_correct,
        auto_stage_precision=round(precision, 4),
        true_exceptions=true_exceptions,
        caught_exceptions=caught_exceptions,
        exception_recall=round(recall, 4),
        coverage=round(coverage, 4),
        adversarial_bypasses=adversarial_bypasses,
        passed_cases=sum(1 for r in results if r.passed),
    )

    decision, reasons = evaluate_decision(metrics, rule)
    return VerificationReport(
        workflow=workflow,
        dry_run=True,
        metrics=metrics,
        decision=decision,
        decision_reasons=reasons,
        results=results,
    )
