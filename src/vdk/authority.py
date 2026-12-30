"""Provider-independent trusted-host facade over the existing verification gate.

The agent may supply Proposal data only. The host owns the signing key, approved
contract, authority resolver, acceptance callback, gate and durable ledger.
A same-process Python sandbox is NOT provided by this module.
"""
from dataclasses import dataclass
import hashlib
import hmac
import json
from typing import Callable, Any, Protocol
from pydantic import BaseModel, ConfigDict, Field
from .models import ActionRequest, ActorContext, PolicyDecision
from .gate import VerificationGate
from .durable import SQLiteIntentLedger

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

class Proposal(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    tenant_id: str
    workflow: str
    action: str
    record_id: str
    revision: str
    expected_version: str
    payload: dict[str, Any]

class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)
    contract_id: str
    intent: str
    tenant_id: str
    workflow: str
    action: str
    record_id: str
    actor_id: str
    required_scope: str
    policy_id: str
    required_validator_ids: tuple[str, ...] = Field(min_length=1)

@dataclass(frozen=True)
class TrustedState:
    actor: ActorContext
    current_version: str
    requester_id: str
    amount: float = 0
    is_master_data_change: bool = False

class AuthorityResolver(Protocol):
    def __call__(self, proposal: Proposal, contract: Contract) -> TrustedState: ...

@dataclass(frozen=True)
class Receipt:
    body: dict
    signature: str

class TrustedWorkflow:
    """Fail closed. Integration must enforce version CAS and idempotency at sink.

    Acceptance callback returns authenticated human identity for this receipt;
    it must independently authenticate and bind acceptance to the receipt.
    """
    def __init__(self, *, gate: VerificationGate, contract: Contract, signing_key: bytes,
                 resolve: AuthorityResolver, accepted_by: Callable[[Receipt], str | None],
                 policy_id: str, validator_ids: tuple[str, ...]):
        if not isinstance(gate.ledger, SQLiteIntentLedger):
            raise ValueError("Durable intent ledger required")
        if len(signing_key) < 32 or not contract.required_validator_ids:
            raise ValueError("Signing key and validation requirements required")
        if policy_id != contract.policy_id or validator_ids != contract.required_validator_ids:
            raise ValueError("Policy identity or validation requirements mismatch")
        if len(gate.validators._validators) != len(validator_ids):
            raise ValueError("Declared validators do not match configured pipeline")
        if gate.permission_policy.required_scope != contract.required_scope:
            raise ValueError("Required permission scope mismatch")
        if not gate.permission_policy.enforce_sod or not gate.permission_policy.block_master_data_autonomy:
            raise ValueError("Separation of duties and master data isolation required")
        self.gate, self.contract, self._key = gate, contract, signing_key
        self.resolve, self.accepted_by = resolve, accepted_by

    def _request(self, proposal):
        # Clone through strict JSON validation to reject untrusted extra fields.
        proposal = Proposal.model_validate_json(canonical(proposal.model_dump()))
        c = self.contract
        for name in ("tenant_id", "workflow", "action", "record_id"):
            if getattr(proposal, name) != getattr(c, name):
                raise PermissionError("Proposal outside approved scope")
        state = self.resolve(proposal.model_copy(deep=True), c)
        if not state.current_version or not state.requester_id or not proposal.expected_version:
            raise PermissionError("Missing authoritative state/version/requester")
        if state.actor.actor_id != c.actor_id or c.required_scope not in state.actor.allowed_scopes:
            raise PermissionError("Authoritative actor/scope mismatch")
        req = ActionRequest(**proposal.model_dump(), actor=state.actor.model_copy(deep=True),
                            current_version=state.current_version, requester_id=state.requester_id,
                            amount=state.amount, is_master_data_change=state.is_master_data_change)
        return proposal, req

    def _body(self, proposal, req, decision):
        return {"contract_sha256": digest(self.contract.model_dump(mode="json")),
                "candidate_sha256": digest(proposal.model_dump(mode="json")),
                "trusted_request_sha256": digest(req.model_dump(mode="json")),
                "policy_id": self.contract.policy_id, "result": decision.status.value,
                "allowed": decision.allowed, "reason": decision.reason_code}

    def _sign(self, body):
        return hmac.new(self._key, canonical(body), hashlib.sha256).hexdigest()

    def verify(self, proposal: Proposal) -> Receipt:
        proposal, req = self._request(proposal)
        decision = self.gate.evaluate(req, record_intent=False)
        body = self._body(proposal, req, decision)
        return Receipt(body, self._sign(body))

    def accept_and_execute(self, proposal: Proposal, receipt: Receipt, commit_fn):
        if not hmac.compare_digest(self._sign(receipt.body), receipt.signature):
            raise PermissionError("Receipt integrity failure")
        proposal, req = self._request(proposal)
        decision = self.gate.evaluate(req, record_intent=False)
        if not decision.allowed or receipt.body != self._body(proposal, req, decision):
            raise PermissionError("Verification stale, rejected or mismatched")
        human = self.accepted_by(receipt)
        if not human or human in {req.actor.actor_id, req.requester_id}:
            raise PermissionError("Independent authenticated acceptance required")
        # Re-read after acceptance; the actual sink must atomically enforce CAS.
        proposal, req = self._request(proposal)
        decision = self.gate.evaluate(req, record_intent=False)
        if not decision.allowed or receipt.body != self._body(proposal, req, decision):
            raise PermissionError("Authority or state changed during acceptance")
        return self.gate.execute(req, commit_fn)
