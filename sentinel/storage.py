"""SQLite persistence for events, detections, incidents, policy decisions and runtime state.

Writes are buffered and flushed in batches by the runtime loop. Each thread
gets its own connection (the API reads while the runtime writes).
"""
from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from .schema import EventType, SecurityEvent, utcnow

log = logging.getLogger("sentinel.storage")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, event_type TEXT NOT NULL, category TEXT NOT NULL,
  pid INTEGER, ppid INTEGER, uid INTEGER, process_name TEXT, source TEXT NOT NULL, target TEXT,
  priority INTEGER, metadata TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(timestamp);
CREATE INDEX IF NOT EXISTS ix_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS ix_events_pid ON events(pid);
CREATE INDEX IF NOT EXISTS ix_events_page ON events(timestamp DESC,event_id DESC);
CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY, status TEXT NOT NULL, severity TEXT NOT NULL, score REAL NOT NULL,
  title TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incident_events (
  incident_id TEXT NOT NULL, event_id TEXT NOT NULL, PRIMARY KEY (incident_id, event_id));
CREATE TABLE IF NOT EXISTS detections (
  detection_id TEXT PRIMARY KEY, incident_id TEXT, rule_id TEXT NOT NULL, severity TEXT NOT NULL,
  timestamp TEXT NOT NULL, confidence REAL NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS policy_decisions (
  decision_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, incident_id TEXT, action TEXT NOT NULL,
  executed INTEGER NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS runtime_state (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS response_workflows (
  incident_id TEXT PRIMARY KEY, attempt_id TEXT, attempted_at TEXT, state TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_response_attempted_at ON response_workflows(attempted_at);
CREATE INDEX IF NOT EXISTS ix_policy_incident_latest ON policy_decisions(incident_id,timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_evidence_policy_timestamp ON policy_decisions(timestamp DESC)
  WHERE json_extract(data,'$.rule_name')='evidence-policy';
"""

BASELINE_TYPES = {EventType.PROCESS_OBSERVED, EventType.USB_OBSERVED}


class Storage:
    def __init__(self, path: str | Path, store_baseline_events: bool = False, max_events: int = 200_000, *, max_pending: int = 10_000) -> None:
        self.path = str(Path(path).expanduser()) if str(path) != ":memory:" else ":memory:"
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.store_baseline = store_baseline_events
        self.max_events = max_events
        self.max_pending = max(1, max_pending)
        self._local = threading.local()
        self._shared: sqlite3.Connection | None = None
        self._lock = threading.RLock()
        self._pending: list[SecurityEvent] = []
        self.written = 0
        self.filtered = 0
        self.rejected = 0
        self.flush_errors = 0
        self.incident_write_errors = 0
        self.decision_write_errors = 0
        with self._lock:
            self._conn().executescript(SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        if self.path == ":memory:":  # single shared connection for in-memory DBs (tests)
            if self._shared is None:
                self._shared = sqlite3.connect(":memory:", check_same_thread=False)
                self._shared.row_factory = sqlite3.Row
            return self._shared
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=10)
            c.row_factory = sqlite3.Row
            try:
                c.execute("PRAGMA journal_mode=WAL")
            except sqlite3.DatabaseError:
                log.warning("WAL not supported at %s; using default journal", self.path)
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = c
        return c

    # ------------------------------------------------------------- writes
    def store_event(self, e: SecurityEvent) -> None:
        with self._lock:
            if not self.store_baseline and e.event_type in BASELINE_TYPES:
                self.filtered += 1
                return
            if len(self._pending) >= self.max_pending:
                self.rejected += 1
                raise BufferError("storage event buffer is full")
            self._pending.append(e)

    def flush(self) -> int:
        with self._lock:
            if not self._pending:
                return 0
            batch = self._pending
            try:
                c = self._conn()
                with c:
                    before = c.total_changes
                    c.executemany(
                        "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                        [(e.event_id, e.timestamp.isoformat(), e.event_type.value, e.category.value, e.pid, e.ppid,
                          e.uid, e.process_name, e.source, e.target,
                          int(e.priority) if e.priority is not None else None, json.dumps(e.metadata, default=str))
                         for e in batch])
                    inserted = c.total_changes - before
            except Exception:
                self.flush_errors += 1
                raise
            self._pending = []
            self.written += inserted
            return len(batch)

    def delivery_status(self) -> dict[str, int]:
        with self._lock:
            return {"pending": len(self._pending), "max_pending": self.max_pending, "written": self.written,
                    "filtered": self.filtered, "rejected": self.rejected, "flush_errors": self.flush_errors,
                    "incident_write_errors": self.incident_write_errors, "decision_write_errors": self.decision_write_errors}

    def prune_events(self) -> int:
        with self._lock:
            c = self._conn()
            n = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            if n <= self.max_events:
                return 0
            cur = c.execute(
                "DELETE FROM events WHERE event_id IN (SELECT event_id FROM events WHERE event_id NOT IN "
                "(SELECT event_id FROM incident_events) ORDER BY timestamp LIMIT ?)", (n - self.max_events,))
            c.commit()
            return cur.rowcount

    def save_incident(self, inc: dict[str, Any]) -> None:
        with self._lock:
            try:
                self.flush()  # evidence events must exist before linking
                c = self._conn()
                with c:
                    c.execute("INSERT OR REPLACE INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                              (inc["incident_id"], inc["status"], inc["severity"], (inc["score"] or {}).get("total", 0.0),
                               inc["title"], inc["created_at"], inc["updated_at"], json.dumps(inc, default=str)))
                    c.executemany("INSERT OR IGNORE INTO incident_events VALUES (?,?)",
                                  [(inc["incident_id"], eid) for eid in inc["event_ids"]])
                    for d in inc["detections"]:
                        c.execute("INSERT OR IGNORE INTO detections VALUES (?,?,?,?,?,?,?)",
                                  (d["detection_id"], inc["incident_id"], d["rule_id"], d["severity"], d["timestamp"],
                                   d["confidence"], json.dumps(d, default=str)))
            except Exception:
                self.incident_write_errors += 1
                raise

    def save_decision(self, d: dict[str, Any]) -> None:
        with self._lock:
            try:
                c = self._conn()
                with c:
                    c.execute("INSERT OR REPLACE INTO policy_decisions VALUES (?,?,?,?,?,?)",
                              (d["decision_id"], d["timestamp"], d["incident_id"], d["action"], int(d["executed"]),
                               json.dumps(d, default=str)))
                    if "evidence_review" in d:
                        # Retain a bounded rolling history and any decision referenced by a workflow.
                        c.execute(
                            "DELETE FROM policy_decisions WHERE decision_id IN (SELECT decision_id FROM policy_decisions "
                            "WHERE json_extract(data,'$.rule_name')='evidence-policy' AND decision_id NOT IN "
                            "(SELECT json_extract(data,'$.decision_id') FROM response_workflows) "
                            "ORDER BY timestamp DESC,decision_id DESC LIMIT -1 OFFSET 10000)")
            except Exception:
                self.decision_write_errors += 1
                raise

    def set_state(self, key: str, value: Any) -> None:
        with self._lock:
            c = self._conn()
            c.execute("INSERT OR REPLACE INTO runtime_state VALUES (?,?,?)",
                      (key, json.dumps(value, default=str), utcnow().isoformat()))
            c.commit()

    # ------------------------------------------------------------- reads
    @staticmethod
    def _event_row(r: sqlite3.Row) -> dict[str, Any]:
        d = dict(r)
        d["metadata"] = json.loads(d["metadata"])
        return d

    def events(self, limit: int = 100, event_type: str | None = None, category: str | None = None,
               pid: int | None = None, since: str | None = None, search: str | None = None) -> list[dict[str, Any]]:
        q, args = "SELECT * FROM events WHERE 1=1", []
        for col, val in (("event_type", event_type), ("category", category), ("pid", pid)):
            if val is not None:
                q += f" AND {col} = ?"
                args.append(val)
        if since:
            q += " AND timestamp >= ?"
            args.append(since)
        if search:
            q += " AND (target LIKE ? OR process_name LIKE ?)"
            args += [f"%{search}%", f"%{search}%"]
        q += " ORDER BY timestamp DESC LIMIT ?"
        args.append(max(1, min(limit, 1000)))
        with self._lock:
            return [self._event_row(r) for r in self._conn().execute(q, args)]

    def events_by_ids(self, ids: list[str]) -> list[dict[str, Any]]:
        if not ids:
            return []
        out = []
        with self._lock:
            for i in range(0, len(ids), 500):
                chunk = ids[i : i + 500]
                out += [self._event_row(r) for r in self._conn().execute(
                    f"SELECT * FROM events WHERE event_id IN ({','.join('?' * len(chunk))})", chunk)]
        return sorted(out, key=lambda e: e["timestamp"])

    def event_page(self, *, limit: int, event_type: str | None = None, source: str | None = None,
                   identity: tuple[int, int] | None = None, since: str | None = None, until: str | None = None,
                   before: tuple[str, str] | None = None) -> list[dict[str, Any]]:
        clauses, args = [], []
        for sql, value in (("event_type=?", event_type), ("source=?", source), ("timestamp>=?", since),
                           ("timestamp<=?", until)):
            if value is not None:
                clauses.append(sql)
                args.append(value)
        if before:
            clauses.append("(timestamp,event_id)<(?,?)")
            args.extend(before)
        if identity:
            clauses.append("""pid=? AND json_type(metadata,'$.starttime')='integer'
                AND json_extract(metadata,'$.starttime')=?
                AND coalesce(json_extract(metadata,'$.identity'),'exact') IN ('exact','pid+starttime')
                AND coalesce(json_extract(metadata,'$.identity_attribution'),'exact') IN ('exact','pid+starttime')
                AND (event_type IN ('process.created','process.observed','process.exited','privilege.change')
                     OR json_extract(metadata,'$.attribution')='identity_verified')""")
            args.extend(identity)
        query = "SELECT * FROM events"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY timestamp DESC,event_id DESC LIMIT ?"
        args.append(min(max(1, limit), 101))
        with self._lock:
            return [self._event_row(row) for row in self._conn().execute(query, args)]

    def operator_rollup(self) -> dict:
        with self._lock:
            conn = self._conn()
            active = dict(conn.execute("SELECT severity,count(*) FROM incidents WHERE status!='resolved' GROUP BY severity"))
            workflows = dict(conn.execute("SELECT state,count(*) FROM response_workflows GROUP BY state"))
            detections = [dict(row) for row in conn.execute(
                "SELECT rule_id,severity,incident_id,timestamp FROM detections ORDER BY timestamp DESC LIMIT 8")]
        return {"active_by_severity": active, "workflows": workflows, "recent_detections": detections}

    def incidents(self, status: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        q, args = "SELECT data FROM incidents", []
        if status:
            q += " WHERE status = ?"
            args.append(status)
        q += " ORDER BY updated_at DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [json.loads(r[0]) for r in self._conn().execute(q, args)]

    def incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn().execute("SELECT data FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        return json.loads(r[0]) if r else None

    def decisions(self, incident_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        q, args = "SELECT data FROM policy_decisions", []
        if incident_id:
            q += " WHERE incident_id = ?"
            args.append(incident_id)
        q += " ORDER BY timestamp DESC LIMIT ?"
        args.append(limit)
        with self._lock:
            return [json.loads(r[0]) for r in self._conn().execute(q, args)]

    def get_state(self, key: str) -> Any:
        with self._lock:
            r = self._conn().execute("SELECT value FROM runtime_state WHERE key = ?", (key,)).fetchone()
        return json.loads(r[0]) if r else None

    def response_workflow(self, incident_id: str) -> dict | None:
        with self._lock:
            row = self._conn().execute("SELECT data FROM response_workflows WHERE incident_id=?", (incident_id,)).fetchone()
            return json.loads(row[0]) if row else None

    def save_response_request(self, row: dict, *, capacity: int, max_attempts: int, rate_since: str) -> str:
        """Atomically retain denial or reserve one attempt per incident."""
        with self._lock:
            c = self._conn()
            with c:
                c.execute("BEGIN IMMEDIATE")
                prior = c.execute("SELECT attempt_id FROM response_workflows WHERE incident_id=?",
                                  (row["incident_id"],)).fetchone()
                if prior and prior[0] is not None:
                    return "already_processed"
                if prior is None and c.execute("SELECT count(*) FROM response_workflows").fetchone()[0] >= capacity:
                    return "capacity_reached"
                if row["attempt_id"] and c.execute(
                    "SELECT count(*) FROM response_workflows WHERE attempted_at>=?", (rate_since,)
                ).fetchone()[0] >= max_attempts:
                    return "rate_limited"
                c.execute("INSERT OR REPLACE INTO response_workflows VALUES (?,?,?,?,?)",
                          (row["incident_id"], row["attempt_id"], row["attempted_at"], row["state"], json.dumps(row)))
        return "recorded"

    def finish_response_attempt(self, row: dict) -> bool:
        with self._lock:
            c = self._conn()
            with c:
                changed = c.execute(
                    "UPDATE response_workflows SET state=?,data=? WHERE incident_id=? AND attempt_id=? AND state='attempting'",
                    (row["state"], json.dumps(row), row["incident_id"], row["attempt_id"]))
        return changed.rowcount == 1

    def recover_response_attempts(self, now: datetime) -> int:
        """Retain interrupted attempts as indeterminate. A reservation is never replayed."""
        with self._lock:
            c = self._conn()
            with c:
                c.execute("BEGIN IMMEDIATE")
                rows = c.execute("SELECT data FROM response_workflows WHERE state='attempting'").fetchall()
                for row in rows:
                    data = json.loads(row[0])
                    data.update(state="unconfirmed", outcome="interrupted_attempt", updated_at=now.isoformat())
                    c.execute("UPDATE response_workflows SET state=?,data=? WHERE incident_id=?",
                              (data["state"], json.dumps(data), data["incident_id"]))
        return len(rows)

    def counts(self) -> dict[str, int]:
        with self._lock:
            c = self._conn()
            return {t: c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                    for t in ("events", "incidents", "detections", "policy_decisions")}

    def close_thread_connection(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    def close(self) -> None:
        self.close_thread_connection()
        if self._shared is not None:
            self._shared.close()
            self._shared = None
