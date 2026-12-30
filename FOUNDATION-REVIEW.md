# VDK-FOUNDATION-001 — foundation candidate, 2026-12-30

Status: partial local qualification; **NO-GO for release/live use**.
Upstream parent: 89d840178678bb693ec2193b9182330561f72302.
All 17 original Git blobs were recovered through the GitHub connector and hash-verified; direct clone failed certificate validation. No certificate bypass.
Python 3.12.16 / Pydantic 2.13.4. No paid calls or production changes.

## Architecture
The existing VerificationGate is the canonical predicate pipeline; TrustedWorkflow is a provider-independent host facade for binding intent, scope, identity, candidate and receipt to the same gate. SQLiteIntentLedger provides transactional reservation and persistent state. The old low-level gate remains compatible for offline replay; it is not an isolation boundary and MUST NOT be exposed directly to an untrusted agent.

Trusted host responsibilities:
- Authenticate actors and human acceptance outside the agent. Obtain version, authorization, requester, amount and master-data classification from trusted systems; they are not agent-provided.
- Keep the signing key, contract, gate, validators, database and reconciliation controls outside the agent's permissions. HMAC integrity only holds with a secret key and independent host; no public-key nonrepudiation or host-compromise resistance is claimed.
- Ensure policy ID and validator identifiers uniquely identify pinned implementation/configuration; this kit does not independently attest code or policies.
- Ensure the final sink applies version compare-and-set atomically and honors the supplied idempotency key. Local SQLite alone cannot promise exactly-once effects in an external system.
- Persist independently authenticated acceptance evidence in the host; a receipt is a verification decision, not an acceptance record. Use synthetic values only in examples.
- Reconcile stranded pending or quarantined intents only after independently confirming no worker can still execute, checking external state, and supplying evidence. The ledger checks evidence presence, not truth.

## Changes
- SQLite transactional persistent ledger with guarded transitions and restart/concurrent reservation tests.
- Strict proposed-action contract, trusted state and permission resolution, HMAC-bound verification receipt, independent acceptance callback and authority re-read after acceptance.
- Fail closed for missing version counterpart, nonfinite values, unexpected commit exceptions, failed replay expected cases.
- Antigravity pre-tool hook restricted to read-only view_file/code_search candidates; unknown/mutating calls denied. Native lifecycle integration is not qualified. Never advertise live mutation protection through these hooks.
- Three synthetic domain policy checks use the same gate. Code example checks synthetic evidence, not actual source reconstruction or independently executed behavioral tests.

## Qualification and limits
Baseline 12/12; candidate 25/25 tests. Test suite includes 13 new tests. Existing invoice replay passes through regression test. Threaded concurrent local SQLite reservation allows 1/24. Restart tests cover committed, pending and quarantined states. SDK-specific test uses mocked hooks only; genuine SDK unavailable. Cross-process hostile isolation, externally atomic CAS, persistent acceptance and real code verification not demonstrated. No NAVI code or protected IP retrieved/reused.
 
DCP gates: G0 PASS bounded repo authorization; G1 PASS fixed criteria; G2 PASS design reviewed with limitations; G3 PASS source traceable; G4 PARTIAL local adversarial checks, host isolation and real sink not run; G5 PASS local tests; G6 NOT RUN genuine SDK/external sink; G7 NOT RUN release/recovery beyond local tree verification; G8 PENDING Founder; G9 candidate evidence in this branch. Any mandatory incomplete gate blocks release.
