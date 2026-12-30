"""Local transactional intent storage. The database belongs to the trusted host."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3
from .ledger import IntentLedger
from .models import ExecutionIntent, IntentState

class SQLiteIntentLedger(IntentLedger):
    """Serialize reservations and state transitions across connections/processes.

    A stranded PENDING record deliberately blocks retry after a crash. Only a
    trusted operator with external evidence may reconcile it.
    """
    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path == ":memory:":
            raise ValueError("A persistent path is required")
        with self._transaction() as db:
            db.execute("CREATE TABLE IF NOT EXISTS intents (key TEXT PRIMARY KEY, body TEXT NOT NULL)")

    @contextmanager
    def _transaction(self, write=True):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _load(self, db, key):
        row = db.execute("SELECT body FROM intents WHERE key=?", (key,)).fetchone()
        return ExecutionIntent.model_validate_json(row[0]) if row else None

    def _save(self, db, intent):
        db.execute("INSERT INTO intents VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET body=excluded.body",
                   (intent.idempotency_key, intent.model_dump_json()))

    def get(self, key):
        with self._transaction(False) as db:
            return self._load(db, key)

    def all_intents(self):
        with self._transaction(False) as db:
            return [ExecutionIntent.model_validate_json(r[0]) for r in db.execute("SELECT body FROM intents")]

    def begin_intent(self, request):
        from .ledger import make_idempotency_key
        key = make_idempotency_key(request)
        with self._transaction() as db:
            local = IntentLedger()
            existing = self._load(db, key)
            if existing:
                local._intents[key] = existing
            intent, decision = local.begin_intent(request)
            if intent:
                self._save(db, intent)
            return intent, decision

    def _transition(self, key, method, *args, **kwargs):
        with self._transaction() as db:
            intent = self._load(db, key)
            if not intent:
                raise KeyError(key)
            allowed = {IntentState.PENDING}
            if method == "reconcile":
                allowed = {IntentState.PENDING, IntentState.QUARANTINED}
            if intent.state not in allowed:
                raise ValueError("Invalid intent transition")
            local = IntentLedger()
            local._intents[key] = intent
            result = getattr(local, method)(key, *args, **kwargs)
            self._save(db, result)
            return result

    def mark_committed(self, key, external_ref=None):
        return self._transition(key, "mark_committed", external_ref)

    def mark_aborted(self, key, error):
        # An unproven abort is indistinguishable from an ambiguous commit.
        return self.mark_quarantined(key, error)

    def mark_quarantined(self, key, error):
        return self._transition(key, "mark_quarantined", error)

    def reconcile(self, key, *, present, external_ref=None, evidence=None):
        if not evidence:
            raise ValueError("Trusted external reconciliation evidence required")
        if present and not external_ref:
            raise ValueError("Confirmed present requires external reference")
        return self._transition(key, "reconcile", present=present, external_ref=external_ref)
