# VDK-SANDBOX-003 — strict-profile admission and containment (local)
One active strict worker per trusted Python interpreter, across independent
runner instances. Refuse concurrent requests immediately before launch; do not
queue. Release admission on clean, rejected and pre-launch failure; quarantine
the strict slot if supervisor cleanup cannot be confirmed. No change to the
multiprocess lab profile, verification engine, or authority model.
Check with real overlapping worker launches, recovered capacity after failure,
simulated unconfirmed cleanup, and process-filter inheritance after exec.
Run all 002 regressions. This is not a cross-interpreter or kernel aggregate
quota, production sandbox, or process-wide memory guarantee.
