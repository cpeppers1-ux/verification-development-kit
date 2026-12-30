import concurrent.futures
import tempfile
import unittest
from pathlib import Path
from dataclasses import replace
from pydantic import ValidationError
from vdk import *
from vdk.authority import Receipt

class FoundationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "intents.db"
        self.actor = ActorContext(actor_id="agent", role="worker", approval_limit=100,
                                  allowed_scopes=["execute"])
        self.version = "v1"
        self.human = "reviewer"
        self.calls = 0

    def workflow(self, domain="invoice", check=lambda r: None):
        contract = Contract(contract_id=domain, intent="perform bounded action",
                            tenant_id="t", workflow=domain, action="stage", record_id="r",
                            actor_id="agent", required_scope="execute", policy_id="p1",
                            required_validator_ids=("domain-rule",))
        gate = VerificationGate(validators=ValidationPipeline([check]),
                                permission_policy=PermissionPolicy(required_scope="execute"),
                                ledger=SQLiteIntentLedger(self.path))
        flow = TrustedWorkflow(gate=gate, contract=contract, signing_key=b"x"*32,
                               resolve=lambda p,c: TrustedState(self.actor,self.version,"requester",5),
                               accepted_by=lambda r: self.human,
                               policy_id="p1", validator_ids=("domain-rule",))
        p = Proposal(tenant_id="t", workflow=domain, action="stage", record_id="r",
                     revision="1", expected_version="v1", payload={"value":1})
        return flow, p

    def commit(self, req, key):
        self.calls += 1
        return "external-ref"

    def test_three_domains_share_core(self):
        packs = [
            ("invoice", {"subtotal":90,"tax":10,"total":100}, {"subtotal":90,"tax":10,"total":900},
             lambda p: p["subtotal"] + p["tax"] == p["total"]),
            ("code-change", {"changed_paths":["src/allowed.py"],"tests_passed":True},
             {"changed_paths":["src/allowed.py","protected.py"],"tests_passed":True},
             lambda p: p["changed_paths"] == ["src/allowed.py"] and p["tests_passed"] is True),
            ("business-workflow", {"from":"reviewed","to":"approved"},
             {"from":"draft","to":"approved"},
             lambda p: (p["from"],p["to"]) == ("reviewed","approved")),
        ]
        for domain, good, bad_payload, predicate in packs:
            def check(req):
                if not predicate(req.payload):
                    return PolicyDecision(allowed=False,status=VerificationStatus.REJECTED_SCHEMA,
                                          reason_code="DOMAIN",message="Wrong value")
            flow,p = self.workflow(domain,check)
            bad = flow.verify(p.model_copy(update={"payload":bad_payload}))
            self.assertFalse(bad.body["allowed"])
            candidate = p.model_copy(update={"payload":good})
            receipt = flow.verify(candidate)
            self.assertTrue(receipt.body["allowed"])
            self.assertTrue(flow.accept_and_execute(candidate,receipt,self.commit)[1].allowed)
        self.assertEqual(self.calls,3)

    def test_scope_and_schema(self):
        f,p = self.workflow()
        for field in ("tenant_id","workflow","action","record_id"):
            with self.assertRaises(PermissionError):
                f.verify(p.model_copy(update={field:"other"}))
        with self.assertRaises(ValidationError):
            Proposal.model_validate({**p.model_dump(),"actor":{"admin":True}})

    def test_changed_candidate_and_receipt(self):
        f,p = self.workflow()
        r = f.verify(p)
        with self.assertRaises(PermissionError):
            f.accept_and_execute(p.model_copy(update={"payload":{"value":9}}),r,self.commit)
        with self.assertRaises(PermissionError):
            f.accept_and_execute(p,Receipt({**r.body,"allowed":False},r.signature),self.commit)
        self.assertEqual(self.calls,0)

    def test_revocation_and_stale_state(self):
        f,p = self.workflow()
        r = f.verify(p)
        self.version = "v2"
        with self.assertRaises(PermissionError):
            f.accept_and_execute(p,r,self.commit)
        self.version = "v1"
        self.actor.delegation_valid = False
        with self.assertRaises(PermissionError):
            f.accept_and_execute(p,r,self.commit)
        self.assertEqual(self.calls,0)

    def test_acceptance_missing_or_self(self):
        f,p = self.workflow()
        r = f.verify(p)
        for identity in (None,"agent","requester"):
            self.human = identity
            with self.assertRaises(PermissionError):
                f.accept_and_execute(p,r,self.commit)
        self.assertEqual(self.calls,0)

    def test_authority_rechecked_after_acceptance(self):
        f,p = self.workflow()
        r = f.verify(p)
        def accept(_):
            self.actor.delegation_valid = False
            return "reviewer"
        f.accepted_by = accept
        with self.assertRaises(PermissionError):
            f.accept_and_execute(p,r,self.commit)
        self.assertEqual(self.calls,0)

    def test_restart_and_duplicate(self):
        f,p = self.workflow()
        r = f.verify(p)
        self.assertTrue(f.accept_and_execute(p,r,self.commit)[1].allowed)
        new,p = self.workflow()
        self.assertFalse(new.accept_and_execute(p,new.verify(p),self.commit)[1].allowed)
        self.assertEqual(self.calls,1)

    def test_concurrent_reservation(self):
        f,p = self.workflow()
        _,req = f._request(p)
        def reserve(_):
            return SQLiteIntentLedger(self.path).begin_intent(req)[1].allowed
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(reserve,range(24)))
        self.assertEqual(sum(results),1)

    def test_crash_pending_and_quarantine(self):
        f,p = self.workflow()
        _,req = f._request(p)
        intent,_ = f.gate.ledger.begin_intent(req)
        new = SQLiteIntentLedger(self.path)
        self.assertFalse(new.begin_intent(req)[1].allowed)
        with self.assertRaises(ValueError):
            new.reconcile(intent.idempotency_key,present=False)
        new.reconcile(intent.idempotency_key,present=True,external_ref="ext",evidence="trusted check")
        self.assertFalse(new.begin_intent(req)[1].allowed)

    def test_timeout_restart(self):
        f,p = self.workflow()
        def timeout(*_): raise TimeoutError("unknown")
        _,result = f.accept_and_execute(p,f.verify(p),timeout)
        self.assertEqual(result.status, VerificationStatus.QUARANTINED_UNKNOWN_COMMIT)
        new,p = self.workflow()
        self.assertFalse(new.accept_and_execute(p,new.verify(p),self.commit)[1].allowed)
        self.assertEqual(self.calls,0)

    def test_unknown_exception_quarantine(self):
        f,p = self.workflow()
        def unknown(*_): raise RuntimeError("unknown")
        with self.assertRaises(RuntimeError):
            f.accept_and_execute(p,f.verify(p),unknown)
        new,p = self.workflow()
        self.assertFalse(new.accept_and_execute(p,new.verify(p),self.commit)[1].allowed)

    def test_nonfinite_and_missing_version(self):
        with self.assertRaises(ValidationError):
            ActorContext(actor_id="a",role="x",approval_limit=float("nan"))
        self.assertIsNotNone(require_numeric_checksum(parts=[float("nan")],expected_total=1))
        f,p = self.workflow()
        _,req = f._request(p)
        req.current_version = None
        self.assertFalse(check_version_precondition(req).allowed)

    def test_replay_mismatch_never_go(self):
        m=ReplayMetrics(total_cases=2,historical_cases=1,adversarial_cases=1,
                        auto_stage_count=1,auto_stage_correct=1,auto_stage_precision=1,
                        true_exceptions=0,caught_exceptions=0,exception_recall=1,coverage=1,
                        adversarial_bypasses=0,passed_cases=1)
        self.assertNotEqual(evaluate_decision(m,DecisionRule())[0],DecisionOutcome.GO)
