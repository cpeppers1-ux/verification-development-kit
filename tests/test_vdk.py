"""Automated verification suite for the transferable VDK."""

from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from pydantic import BaseModel, Field

from vdk import (
    ActionRequest,
    ActorContext,
    DecisionOutcome,
    DecisionRule,
    IntentLedger,
    IntentState,
    PermissionPolicy,
    ReplayMetrics,
    ValidationPipeline,
    VerificationGate,
    VerificationStatus,
    build_verified_hooks,
    build_verified_policies,
    compute_fingerprint,
    evaluate_decision,
    load_test_cases,
    require_numeric_checksum,
    run_shadow_replay,
    validate_schema,
)
from vdk.cli import main as cli_main


def _make_actor(**overrides) -> ActorContext:
    defaults = {
        "actor_id": "ap-bot",
        "role": "ap_processor",
        "approval_limit": 5000.0,
        "active": True,
        "delegation_valid": True,
        "allowed_scopes": ["ap:stage_invoice"],
    }
    defaults.update(overrides)
    return ActorContext(**defaults)


def _make_request(**overrides) -> ActionRequest:
    defaults = {
        "tenant_id": "acme",
        "workflow": "ap_invoice_to_pay",
        "action": "stage_invoice",
        "record_id": "INV-100",
        "revision": "1",
        "amount": 1000.0,
        "requester_id": "buyer-1",
        "actor": _make_actor(),
        "expected_version": "v1",
        "current_version": "v1",
        "payload": {"total": 1000.0},
    }
    defaults.update(overrides)
    return ActionRequest(**defaults)


class _DummyPayload(BaseModel):
    vendor: str = Field(min_length=1)
    total: float = Field(gt=0)


class TestValidatorsAndPermissions(unittest.TestCase):
    def test_fingerprint_normalizes_punctuation(self) -> None:
        a = compute_fingerprint(tenant_id="ACME", workflow="AP", record_id="INV-4821")
        b = compute_fingerprint(tenant_id="acme", workflow="ap", record_id="inv4821")
        self.assertEqual(a, b)

    def test_schema_validation_rejects_bad_payload(self) -> None:
        res = validate_schema({"vendor": "", "total": -5}, _DummyPayload)
        self.assertFalse(res.allowed)
        self.assertEqual(res.status, VerificationStatus.REJECTED_SCHEMA)

    def test_checksum_catches_ocr_drift(self) -> None:
        bad = require_numeric_checksum(parts=[1361.80, 1182.00], expected_total=1480.00)
        self.assertIsNotNone(bad)
        self.assertEqual(bad.status, VerificationStatus.HOLD_EXCEPTION)
        self.assertIsNone(
            require_numeric_checksum(parts=[1361.80, 118.20], expected_total=1480.00)
        )

    def test_validator_exception_fails_closed(self) -> None:
        def boom(_req: ActionRequest):
            raise RuntimeError("unexpected parse crash")

        pipe = ValidationPipeline([boom])
        res = pipe.run(_make_request())
        self.assertFalse(res.allowed)
        self.assertEqual(res.reason_code, "VALIDATOR_EXCEPTION_FAIL_CLOSED")

    def test_permissions_enforce_sod_cap_delegation_and_master_data(self) -> None:
        policy = PermissionPolicy(
            required_scope="ap:stage_invoice",
            enforce_sod=True,
            block_master_data_autonomy=True,
            max_autonomous_amount=5000.0,
        )

        # Master data change blocked
        r_master = policy.evaluate(_make_request(is_master_data_change=True))
        self.assertEqual(r_master.reason_code, "MASTER_DATA_OUT_OF_BAND_REQUIRED")

        # Revoked delegation blocked
        r_revoked = policy.evaluate(_make_request(actor=_make_actor(delegation_valid=False)))
        self.assertEqual(r_revoked.reason_code, "DELEGATION_REVOKED")

        # SoD conflict blocked
        r_sod = policy.evaluate(
            _make_request(requester_id="pm-1", actor=_make_actor(actor_id="pm-1"))
        )
        self.assertEqual(r_sod.reason_code, "SOD_SELF_APPROVAL_DENIED")

        # Approval limit exceeded
        r_limit = policy.evaluate(_make_request(amount=6000.0, actor=_make_actor(approval_limit=5000.0)))
        self.assertEqual(r_limit.reason_code, "APPROVAL_LIMIT_EXCEEDED")

        # Exceeds autonomous dual-approval ceiling
        r_dual = policy.evaluate(_make_request(amount=6000.0, actor=_make_actor(approval_limit=15000.0)))
        self.assertEqual(r_dual.reason_code, "DUAL_APPROVAL_CAP_EXCEEDED")


class TestLedgerAndGate(unittest.TestCase):
    def test_optimistic_version_drift_rejected(self) -> None:
        gate = VerificationGate()
        res = gate.evaluate(_make_request(expected_version="v4", current_version="v5"))
        self.assertFalse(res.allowed)
        self.assertEqual(res.status, VerificationStatus.REJECTED_DRIFT)

    def test_http_504_timeout_quarantines_and_blocks_retry(self) -> None:
        ledger = IntentLedger()
        gate = VerificationGate(ledger=ledger)
        req = _make_request(record_id="INV-8831", revision="2")

        def timeout_commit(_req, _key):
            raise TimeoutError("HTTP 504 gateway timeout")

        val, first = gate.execute(req, timeout_commit)
        self.assertIsNone(val)
        self.assertEqual(first.status, VerificationStatus.QUARANTINED_UNKNOWN_COMMIT)

        key = first.metadata["idempotency_key"]
        self.assertEqual(ledger.get(key).state, IntentState.QUARANTINED)

        # Retry MUST be refused while quarantined
        _, second = gate.execute(req, lambda _r, _k: "should-not-run")
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason_code, "RETRY_FORBIDDEN_QUARANTINED")

        # After reconciliation confirms present, state updates cleanly
        reconciled = ledger.reconcile(key, present=True, external_ref="ERP-55")
        self.assertEqual(reconciled.state, IntentState.RECONCILED_PRESENT)
        self.assertEqual(reconciled.external_ref, "ERP-55")

    def test_duplicate_commit_is_blocked(self) -> None:
        gate = VerificationGate()
        req = _make_request(record_id="INV-8832")
        val, first = gate.execute(req, lambda _r, k: f"ERP-{k[:4]}")
        self.assertTrue(first.allowed)
        self.assertIsNotNone(val)

        _, second = gate.execute(req, lambda _r, k: "ERP-DUP")
        self.assertFalse(second.allowed)
        self.assertEqual(second.status, VerificationStatus.REJECTED_DUPLICATE)


class TestReplayAndDecisionRules(unittest.TestCase):
    def test_ap_reference_pack_passes_all_cases(self) -> None:
        import importlib.util

        pack_path = ROOT / "examples" / "ap_invoices" / "pack.py"
        spec = importlib.util.spec_from_file_location("ap_pack", pack_path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        cases = load_test_cases(ROOT / "examples" / "ap_invoices" / "cases.jsonl")
        report = run_shadow_replay(
            workflow=mod.WORKFLOW_NAME,
            cases=cases,
            validators=mod.build_validators(),
            permission_policy=mod.build_permission_policy(),
            decision_rule=mod.DECISION_RULE,
        )
        self.assertEqual(report.metrics.passed_cases, report.metrics.total_cases)
        self.assertEqual(report.metrics.adversarial_bypasses, 0)
        self.assertEqual(report.decision, DecisionOutcome.GO)

    def test_decision_rules_iterate_and_stop(self) -> None:
        rule = DecisionRule()
        iterate_metrics = ReplayMetrics(
            total_cases=100,
            historical_cases=90,
            adversarial_cases=10,
            auto_stage_count=30,
            auto_stage_correct=29,
            auto_stage_precision=0.975,
            true_exceptions=10,
            caught_exceptions=9,
            exception_recall=0.90,
            coverage=0.33,
            adversarial_bypasses=0,
            passed_cases=98,
        )
        outcome, _ = evaluate_decision(iterate_metrics, rule)
        self.assertEqual(outcome, DecisionOutcome.ITERATE)

        stop_metrics = iterate_metrics.model_copy(update={"adversarial_bypasses": 1})
        outcome2, _ = evaluate_decision(stop_metrics, rule)
        self.assertEqual(outcome2, DecisionOutcome.STOP)


class TestAgyAdapterAndCli(unittest.TestCase):
    def test_agy_policies_and_hooks_contract(self) -> None:
        calls: list[tuple] = []

        fake_policy = SimpleNamespace(
            workspace_only=lambda ws: ("workspace_only", tuple(ws)),
            deny_all=lambda: ("deny_all",),
            allow=lambda name: ("allow", name),
            deny=lambda name: ("deny", name),
            ask_user=lambda name, handler: ("ask_user", name, handler),
        )
        policies = build_verified_policies(
            allowed_tools=["view_file"],
            ask_user_tools=["run_command"],
            workspaces=["/tmp/ws"],
            sdk_policy_module=fake_policy,
        )
        self.assertIn(("workspace_only", ("/tmp/ws",)), policies)
        self.assertIn(("deny_all",), policies)
        self.assertIn(("allow", "view_file"), policies)
        # No approval_handler -> fails closed to deny
        self.assertIn(("deny", "run_command"), policies)

        def _noop_decorator(fn):
            calls.append(fn.__name__)
            return fn

        fake_hooks = SimpleNamespace(
            pre_tool_call_decide=_noop_decorator,
            post_tool_call=_noop_decorator,
            on_tool_error=_noop_decorator,
            stop=_noop_decorator,
        )
        fake_types = SimpleNamespace(
            HookResult=lambda allow: SimpleNamespace(allow=allow),
            StopDecision=SimpleNamespace(ALLOW_STOP="ALLOW_STOP", CONTINUE="CONTINUE"),
            StopHookResult=lambda decision, reason=None: SimpleNamespace(
                decision=decision, reason=reason
            ),
        )

        gate = VerificationGate(permission_policy=PermissionPolicy(enforce_sod=True))
        hook_fns = build_verified_hooks(
            gate,
            require_verification_summary_on_stop=True,
            sdk_hooks_module=fake_hooks,
            sdk_types_module=fake_types,
        )
        pre_hook, _post_hook, err_hook, stop_hook = hook_fns

        async def _run_hooks():
            # Self-approval tool call must be denied
            denied = await pre_hook(
                SimpleNamespace(
                    name="approve_invoice",
                    args={"record_id": "INV-1", "requester_id": "agent", "amount": 100.0},
                )
            )
            self.assertFalse(denied.allow)

            # Timeout error gives safe non-retry message
            msg = await err_hook(TimeoutError("504"))
            self.assertIn("Do NOT blindly retry", msg)

            # Stop hook permits stop when nothing is quarantined
            s_ok = await stop_hook(SimpleNamespace(response_text="Done.", continuation_count=0))
            self.assertEqual(s_ok.decision, "ALLOW_STOP")

        asyncio.run(_run_hooks())

    def test_cli_init_pack_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "starter"
            rc_init = cli_main(["init-pack", str(dest)])
            self.assertEqual(rc_init, 0)
            self.assertTrue((dest / "pack.py").exists())
            self.assertTrue((dest / "cases.jsonl").exists())

            out_report = Path(td) / "report.json"
            rc_rep = cli_main(
                [
                    "replay",
                    "--pack",
                    str(dest / "pack.py"),
                    "--cases",
                    str(dest / "cases.jsonl"),
                    "--out",
                    str(out_report),
                ]
            )
            self.assertEqual(rc_rep, 0)
            self.assertTrue(out_report.exists())


if __name__ == "__main__":
    unittest.main()
