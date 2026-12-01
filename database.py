"""SQLite persistence and incident workflow for a small operations team."""

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from monitor import classify, fetch_page, validate_url


SCHEMA = """
BEGIN IMMEDIATE;
CREATE TABLE monitors (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
    url TEXT NOT NULL UNIQUE,
    failure_threshold INTEGER NOT NULL CHECK(failure_threshold BETWEEN 1 AND 10),
    failure_streak INTEGER NOT NULL DEFAULT 0 CHECK(failure_streak >= 0)
);
CREATE TABLE checks (
    id INTEGER PRIMARY KEY,
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE RESTRICT,
    checked_at TEXT NOT NULL,
    available INTEGER NOT NULL CHECK(available IN (0, 1)),
    status INTEGER,
    title TEXT NOT NULL,
    fingerprint TEXT,
    error TEXT,
    event TEXT NOT NULL
);
CREATE INDEX checks_monitor ON checks(monitor_id, id);
CREATE TABLE incidents (
    id INTEGER PRIMARY KEY,
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE RESTRICT,
    opened_at TEXT NOT NULL,
    acknowledged_at TEXT,
    note TEXT,
    closed_at TEXT
);
CREATE UNIQUE INDEX one_active_incident ON incidents(monitor_id) WHERE closed_at IS NULL;
PRAGMA user_version = 1;
COMMIT;
"""


def clean_text(value, maximum=120):
    value = value.strip()
    if not 1 <= len(value) <= maximum or any(not char.isprintable() for char in value):
        raise ValueError(f"Text must contain 1 to {maximum} printable characters")
    return value


def positive_id(value):
    if not 1 <= value <= 9223372036854775807:
        raise ValueError("ID must be a positive SQLite integer")
    return value


def threshold_value(value):
    if not 1 <= value <= 10:
        raise ValueError("Failure threshold must be between 1 and 10")
    return value


def initialize(path):
    target = Path(path).expanduser()
    # Exclusive creation prevents overwriting an existing database or unrelated file.
    with target.open("xb"):
        pass
    connection = None
    try:
        connection = sqlite3.connect(target)
        connection.executescript(SCHEMA)
    except BaseException:
        if connection is not None:
            connection.close()
        target.unlink()
        raise
    finally:
        if connection is not None:
            connection.close()


class IncidentDesk:
    def __init__(self, path):
        target = Path(path).expanduser().resolve()
        self.connection = sqlite3.connect(target.as_uri() + "?mode=rw", uri=True, timeout=5)
        self.connection.row_factory = sqlite3.Row
        try:
            self.connection.execute("PRAGMA foreign_keys = ON")
            if self.connection.execute("PRAGMA user_version").fetchone()[0] != 1:
                raise ValueError("Unsupported database. Run init with a new database filename")
            self.connection.execute("SELECT failure_streak FROM monitors LIMIT 0")
            self.connection.execute("SELECT event FROM checks LIMIT 0")
            self.connection.execute("SELECT closed_at FROM incidents LIMIT 0")
        except BaseException:
            self.connection.close()
            raise

    def close(self):
        self.connection.close()

    def monitor(self, monitor_id):
        positive_id(monitor_id)
        row = self.connection.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
        if row is None:
            raise ValueError(f"Monitor {monitor_id} does not exist")
        return row

    def monitors(self):
        return self.connection.execute("SELECT * FROM monitors ORDER BY id").fetchall()

    def add_monitor(self, name, url, threshold):
        name, url, threshold = clean_text(name), validate_url(url), threshold_value(threshold)
        with self.connection:
            cursor = self.connection.execute(
                "INSERT INTO monitors(name, url, failure_threshold) VALUES (?, ?, ?)", (name, url, threshold)
            )
        return cursor.lastrowid

    def update_monitor(self, monitor_id, name, url, threshold):
        name, url, threshold = clean_text(name), validate_url(url), threshold_value(threshold)
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            old = self.monitor(monitor_id)
            if old["url"] != url and self.connection.execute(
                "SELECT 1 FROM checks WHERE monitor_id = ? LIMIT 1", (monitor_id,)
            ).fetchone():
                raise ValueError("URL has check history. Add a separate monitor for the new URL")
            self.connection.execute("""
                UPDATE monitors SET name = ?, url = ?, failure_threshold = ?, failure_streak = 0 WHERE id = ?
            """, (name, url, threshold, monitor_id))

    def delete_monitor(self, monitor_id):
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            self.monitor(monitor_id)
            if self.connection.execute("SELECT 1 FROM checks WHERE monitor_id = ? LIMIT 1", (monitor_id,)).fetchone():
                raise ValueError("Monitor has check history. Deletion is blocked to preserve the audit trail")
            self.connection.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))

    def history(self, monitor_id):
        self.monitor(monitor_id)
        return self.connection.execute("SELECT * FROM checks WHERE monitor_id = ? ORDER BY id", (monitor_id,)).fetchall()

    def incidents(self, incident_id=None):
        if incident_id is not None:
            positive_id(incident_id)
        return self.connection.execute("""
            SELECT i.*, m.name,
              CASE WHEN i.closed_at IS NOT NULL THEN 'RESOLVED'
                   WHEN i.acknowledged_at IS NOT NULL THEN 'ACKNOWLEDGED' ELSE 'OPEN' END AS state
            FROM incidents i JOIN monitors m ON m.id = i.monitor_id
            WHERE (? IS NULL OR i.id = ?) ORDER BY i.id
        """, (incident_id, incident_id)).fetchall()

    def acknowledge(self, incident_id, note):
        positive_id(incident_id)
        note = clean_text(note, 240)
        with self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                raise ValueError(f"Incident {incident_id} does not exist")
            if row["closed_at"] is not None or row["acknowledged_at"] is not None:
                raise ValueError("Only an open, unacknowledged incident can be acknowledged")
            self.connection.execute("UPDATE incidents SET acknowledged_at = ?, note = ? WHERE id = ?",
                                    (datetime.now(timezone.utc).isoformat(), note, incident_id))

    def check(self, monitor_id, timeout):
        if not 0.1 <= timeout <= 30:
            raise ValueError("Timeout must be between 0.1 and 30 seconds")
        with self.connection:
            # Serialize checks and rule updates so incident creation is atomic.
            self.connection.execute("BEGIN IMMEDIATE")
            monitor = self.monitor(monitor_id)
            previous = self.connection.execute("SELECT * FROM checks WHERE monitor_id = ? ORDER BY id DESC LIMIT 1",
                                               (monitor_id,)).fetchone()
            result = fetch_page(monitor["url"], timeout)
            result["event"] = classify(previous, result)
            streak = 0 if result["available"] else monitor["failure_streak"] + 1
            self.connection.execute("UPDATE monitors SET failure_streak = ? WHERE id = ?", (streak, monitor_id))
            self.connection.execute("""
                INSERT INTO checks(monitor_id, checked_at, available, status, title, fingerprint, error, event)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (monitor_id, result["checked_at"], int(result["available"]), result["status"], result["title"],
                  result["fingerprint"], result["error"], result["event"]))
            active = self.connection.execute("SELECT id FROM incidents WHERE monitor_id = ? AND closed_at IS NULL",
                                             (monitor_id,)).fetchone()
            result["incident_action"] = "NONE"
            result["incident_id"] = active["id"] if active else None
            if result["available"] and active:
                self.connection.execute("UPDATE incidents SET closed_at = ? WHERE id = ?",
                                        (result["checked_at"], active["id"]))
                result["incident_action"] = "RESOLVED"
            elif not result["available"] and streak >= monitor["failure_threshold"] and active is None:
                cursor = self.connection.execute("INSERT INTO incidents(monitor_id, opened_at) VALUES (?, ?)",
                                                 (monitor_id, result["checked_at"]))
                result["incident_id"] = cursor.lastrowid
                result["incident_action"] = "OPENED"
            return result
