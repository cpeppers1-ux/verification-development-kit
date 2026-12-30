# VDK-SANDBOX-001 — local qualification criteria

Optional Linux execution adapter; no changes to the verification engine or
production. Only explicit lab opt-in is supported. No remote updates or costs.

1. Namespace-isolated code receives only preloaded named inputs and can stage
   one inert JSON payload; no shell, database, verifier or acceptance broker tool.
2. Read-only root, /dev and /proc; capped 8 MiB /tmp; no host workspace or
   credentials mounted; no host networking. Per-process limits and wall watchdog.
3. Strict bounded JSON protocol, duplicate/nonfinite rejection, unknown
   capabilities denied; any protocol fault or dirty exit discards staging.
4. Broker uses no external callback, storage or network in the worker lifetime.
   Nonblocking pipes, finite frame/call caps, supervisor and external watchdog.
5. Only a clean session enters existing TrustedWorkflow.verify. Host sets
   scope/revision/version; retain exact candidate and receipt in memory through
   acceptance. One-use session token; acceptance still requires existing
   independent identity and sink CAS. No claim of durable session recovery.
6. Reproduce original tests and targeted adversarial tests; preserve original
   engine files. Recover exact local Git tree and test it again.
7. Production and hostile multitenancy remain NO-GO: no aggregate cgroup/VM
   boundary, syscall policy, independent host qualification or real reviewer
   authentication demonstrated. Host verification/acceptance phases are outside
   the worker deadline and must receive their own integration timeouts.
