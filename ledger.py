"""Persist request fingerprints before side effects. Keep uncertain outcomes blocked."""

from contextlib import closing

import hashlib
import json
import sqlite3
import time


def request_key(ref):
    # Prefix is outside the public ID alphabet. Keep legacy rows recognizable.
    return "sha256:" + hashlib.sha256(ref.encode()).hexdigest()


UNCERTAIN = {
    "outcome_unknown",
    "verify_source",
    "verify_outcome",
    "copied_check_source",
    "io",
}


def binding(area, path):
    return hashlib.sha256(json.dumps([area, path]).encode()).hexdigest()


class Ledger:
    def __init__(self, state):
        p = state / "requests.sqlite"
        p.touch(mode=0o600, exist_ok=True)
        self.path = p
        self.db = sqlite3.connect(p, timeout=1)
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS requests(actor TEXT,id TEXT,ts INTEGER,hash TEXT,status TEXT,PRIMARY KEY(actor,id))"
        )

        fields = {r[1] for r in self.db.execute("PRAGMA table_info(requests)")}
        with self.db:
            for column in ("binding", "expected"):
                if column not in fields:
                    self.db.execute(f"ALTER TABLE requests ADD COLUMN {column} TEXT")

    def status(self, actor, ref):
        row = self.db.execute(
            "SELECT status,expected FROM requests WHERE actor=? AND id IN (?,?)",
            (actor, ref, request_key(ref)),
        ).fetchone()
        if not row:
            return {"error": "unknown_request", "retry": False}
        return {
            "status": row[0],
            "blocked": row[0] == "outcome_unknown",
            "can_reconcile": row[0] == "outcome_unknown" and bool(row[1]),
            "retry": False,
        }

    def expect(self, actor, ref, area, path, digest):
        # This callback is also used from a staging worker thread. Ensure a durable
        # expectation exists before publishing, without sharing SQLite connections.
        with closing(sqlite3.connect(self.path, timeout=2)) as db, db:
            changed = db.execute(
                "UPDATE requests SET binding=?, expected=? WHERE actor=? AND id=? "
                "AND status='outcome_unknown' AND expected IS NULL",
                (binding(area, path), digest, actor, request_key(ref)),
            ).rowcount
            if changed != 1:
                raise RuntimeError("request_not_pending")

    def matches(self, actor, ref, area, path):
        return bool(
            self.db.execute(
                "SELECT 1 FROM requests WHERE actor=? AND id=? AND binding=? "
                "AND status='outcome_unknown' AND expected IS NOT NULL",
                (actor, request_key(ref), binding(area, path)),
            ).fetchone()
        )

    def reconcile(self, actor, ref, area, path, digest):
        with self.db:
            changed = self.db.execute(
                "UPDATE requests SET status='complete', ts=? WHERE actor=? AND id=? "
                "AND binding=? AND expected=? AND status='outcome_unknown'",
                (
                    int(time.time()),
                    actor,
                    request_key(ref),
                    binding(area, path),
                    digest,
                ),
            ).rowcount
        return {**self.status(actor, ref), "verified": changed == 1}

    def begin(self, actor, ref, payload, destination=None):
        h = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        now = int(time.time())
        with self.db:
            self.db.execute(
                "DELETE FROM requests WHERE ts<? AND status IN ('complete','failed')",
                (now - 30 * 86400,),
            )
            row = self.db.execute(
                "SELECT hash,status FROM requests WHERE actor=? AND id IN (?,?)",
                (actor, ref, request_key(ref)),
            ).fetchone()
            if row:
                return {
                    "error": "duplicate" if h == row[0] else "request_conflict",
                    "previous": row[1],
                    "retry": False,
                }
            if destination:
                adapter = actor.removeprefix("document-")
                pending = self.db.execute(
                    "SELECT 1 FROM requests WHERE actor IN (?,?) AND binding=? AND status='outcome_unknown'",
                    (adapter, "document-" + adapter, binding(*destination)),
                ).fetchone()
                if pending:
                    return {"error": "outcome_unknown", "retry": False, "blocked": True}
            if self.db.execute("SELECT count(*) FROM requests").fetchone()[0] >= 50000:
                return {"error": "ledger_full"}
            self.db.execute(
                "INSERT INTO requests(actor,id,ts,hash,status) VALUES(?,?,?,?,?)",
                (actor, request_key(ref), now, h, "outcome_unknown"),
            )

    def done(self, actor, ref, result):
        if result.get("error") in UNCERTAIN:
            return
        with self.db:
            self.db.execute(
                "UPDATE requests SET status=? WHERE actor=? AND id IN (?,?) AND status='outcome_unknown'",
                (
                    "complete" if "error" not in result else "failed",
                    actor,
                    ref,
                    request_key(ref),
                ),
            )
