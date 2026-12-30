# Verification Development Kit (VDK)

**Foundation candidate: local qualification only; no live mutation or release approval.** See [foundation review](FOUNDATION-REVIEW.md) for the trusted-host architecture, test evidence, and blockers. The core is provider-independent; Antigravity is an optional, currently read-only and unqualified native integration.

A **transferable, domain-agnostic Python kit** that wraps any **Google Antigravity SDK** agent workflow in deterministic controls for:

1. **Messy data** — strict Pydantic schema validation, numeric checksums, duplicate fingerprints (`src/vdk/validators.py`)
2. **Exceptions** — fail-closed typed holds (`HOLD_EXCEPTION`, `REJECTED_SCHEMA`) instead of confident guesses (`src/vdk/gate.py`)
3. **Permissions** — commit-time JIT authorization, delegation revocation, approval caps, Segregation of Duties, and master-data isolation (`src/vdk/permissions.py`)
4. **Consequences** — write-ahead intent ledger, optimistic version drift checks, duplicate-commit blocking, and ambiguous-commit (`HTTP 504` / timeout) quarantine (`src/vdk/ledger.py`)

Core verification and shadow replay require **only Pydantic v2**—so CI, air-gapped environments, and unit tests run with zero API keys. The optional Antigravity configuration is experimental; native SDK behavior has not been qualified. Live mutations must remain disabled until native integration and trusted sink behavior are proven.

## Structure

```text
verification-development-kit/
├── pyproject.toml
├── README.md
├── src/vdk/
│   ├── models.py          # Core contracts, statuses, metrics, audit events
│   ├── validators.py      # Schema, checksum, fingerprint, fail-closed pipeline
│   ├── permissions.py     # Commit-time JIT auth, SoD, caps, master-data lock
│   ├── ledger.py          # Write-ahead intents, version drift, quarantine
│   ├── gate.py            # Unified VerificationGate (evaluate / execute)
│   ├── replay.py          # Read-only shadow replay + GO/ITERATE/STOP rules
│   ├── agy_adapter.py     # Native Google Antigravity SDK hooks/policies/config
│   └── cli.py             # `vdk replay` and `vdk init-pack`
├── examples/ap_invoices/  # Reference AP workflow pack + 11 test/adversarial cases
├── templates/minimal_pack/# Blank starter pack to copy into any repo
└── tests/test_vdk.py      # Automated test suite
```

## Quick Start (Local, No API Key Required)

```bash
pip install -e .

# Run the AP invoice reference shadow replay
vdk replay --pack examples/ap_invoices/pack.py --cases examples/ap_invoices/cases.jsonl

# Scaffold a blank verification pack into another project
vdk init-pack /path/to/other-repo/verification_pack

# Run the automated test suite
python3 -m unittest discover -s tests -v
```

## Using with the Google Antigravity SDK

Install the optional SDK extra:

```bash
pip install -e ".[agy]"
```

### Authentication Setup

- **Hosted Gemini API (default):** Create an API key in Google AI Studio: https://aistudio.google.com/app/api-keys and export it as `GEMINI_API_KEY` (or pass `api_key="..."` to `build_verified_config(...)`).
- **Gemini Enterprise Agent Platform (Vertex AI):**
  - *Standard Mode (ADC):* Run `gcloud auth application-default login` and pass `vertex=True, project="...", location="..."`.
  - *Express Mode (API Key):* Pass `vertex=True, api_key="your-express-api-key"`.
- **On-device / Local Models:** No API key required—use `LiteRTAgentConfig` or `LocalOpenAIAgentConfig` from `google.antigravity` with `build_verified_policies(...)` and `build_verified_hooks(...)`.

### Minimal Integration Example

```python
import asyncio
from google.antigravity import Agent
from vdk import PermissionPolicy, ValidationPipeline, VerificationGate, build_verified_config

gate = VerificationGate(
    validators=ValidationPipeline(),
    permission_policy=PermissionPolicy(
        required_scope="workflow:execute",
        enforce_sod=True,
        max_autonomous_amount=5000.0,
    ),
)

config = build_verified_config(
    gate=gate,
    system_instructions="You execute verified business workflows safely.",
    allowed_tools=["view_file", "code_search"],
    ask_user_tools=["run_command"],
    max_model_calls=12,
    max_tool_calls=24,
    max_total_tokens=100_000,
)

async def main():
    async with Agent(config=config) as agent:
        response = await agent.chat("Process the pending queue.")
        print(await response.text())

asyncio.run(main())
```

## Transferring to Any Project

1. **Install or vendor:** Either `pip install -e /path/to/verification-development-kit` or copy `src/vdk/` into your repository.
2. **Scaffold a pack:** Run `vdk init-pack ./my_workflow_vdk`.
3. **Define your domain rules:** Edit `pack.py` (`build_validators()`, `build_permission_policy()`, `DECISION_RULE`).
4. **Add historical + adversarial cases:** Populate `cases.jsonl` with real closed records plus injected drift, revoked permission, duplicate retry, and `HTTP 504` timeout cases.
5. **Gate CI & rollouts:** Run `vdk replay --pack ./my_workflow_vdk/pack.py --cases ./my_workflow_vdk/cases.jsonl --out report.json` and require `GO` (zero adversarial bypasses and all expected cases matched). GO alone does not authorize live writes.

## Trusted-host API (local candidate)

The existing gate remains the common verifier. A trusted host can use
`Contract`, `Proposal`, `TrustedWorkflow`, and `SQLiteIntentLedger` to bind
a proposal to scope, trusted state and a signed receipt. See
`tests/test_foundation.py` for a credential-free runnable example across
three synthetic domains.

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
PYTHONPATH=src python -m vdk.cli replay --pack examples/ap_invoices/pack.py --cases examples/ap_invoices/cases.jsonl
```

Keep the gate, signing key, ledger, authoritative policies, human acceptance
and commit callback in a trusted host separate from the untrusted agent.
Do not treat a Python module as a security sandbox. The legacy low-level API
is useful for replay but is not a safe untrusted-agent interface.
