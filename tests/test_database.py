import contextlib
import io
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import cli
from database import IncidentDesk, initialize
from demo_server import DemoHandler
from test_fetch import running_server


ROOT = Path(__file__).resolve().parents[1]


def result(available, fingerprint="a"):
    return {"checked_at": "2026-12-01T12:00:00+00:00", "available": available,
            "status": 200 if available else 503, "title": "Operational" if available else "",
            "fingerprint": fingerprint if available else None,
            "error": None if available else "HTTP 503"}


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "desk.db"
        initialize(self.path)
        self.desk = IncidentDesk(self.path)
        self.addCleanup(self.desk.close)
        self.monitor_id = self.desk.add_monitor("Customer portal", "https://example.com/", 2)

    def check(self, available, fingerprint="a"):
        with patch("database.fetch_page", return_value=result(available, fingerprint)):
            return self.desk.check(self.monitor_id, 1)

    def test_monitor_crud_and_persistence(self):
        self.desk.update_monitor(self.monitor_id, "Renamed", "https://example.org/", 3)
        with contextlib.closing(IncidentDesk(self.path)) as reopened:
            row = reopened.monitor(self.monitor_id)
            self.assertEqual((row["name"], row["failure_threshold"]), ("Renamed", 3))
        self.desk.delete_monitor(self.monitor_id)
        self.assertEqual(self.desk.monitors(), [])

    def test_threshold_deduplicates_acknowledges_and_recovers(self):
        self.assertEqual(self.check(False)["incident_action"], "NONE")
        self.assertEqual(self.check(False)["incident_action"], "OPENED")
        self.desk.acknowledge(1, "Investigating the upstream service")
        self.assertEqual(self.desk.incidents()[0]["state"], "ACKNOWLEDGED")
        self.assertEqual(self.check(False)["incident_action"], "NONE")
        self.assertEqual(len(self.desk.incidents()), 1)
        self.assertEqual(self.check(True)["incident_action"], "RESOLVED")
        self.assertEqual(self.desk.incidents()[0]["state"], "RESOLVED")
        self.assertEqual(self.desk.monitor(self.monitor_id)["failure_streak"], 0)
        self.assertEqual(len(self.desk.history(self.monitor_id)), 4)

    def test_transient_failure_and_content_change_do_not_open_incidents(self):
        self.check(False)
        self.check(True)
        self.assertEqual(self.check(True, "b")["event"], "CONTENT_CHANGED")
        self.assertEqual(self.desk.incidents(), [])

    def test_streak_and_baseline_survive_reopening(self):
        self.check(False)
        with contextlib.closing(IncidentDesk(self.path)) as reopened:
            with patch("database.fetch_page", return_value=result(False)):
                self.assertEqual(reopened.check(self.monitor_id, 1)["incident_action"], "OPENED")

    def test_new_outage_creates_new_incident(self):
        for available in (False, False, True, False, False):
            self.check(available)
        self.assertEqual([row["state"] for row in self.desk.incidents()], ["RESOLVED", "OPEN"])

    def test_history_protected_from_url_reassignment_and_deletion(self):
        self.check(True)
        with self.assertRaisesRegex(ValueError, "history"):
            self.desk.delete_monitor(self.monitor_id)
        with self.assertRaisesRegex(ValueError, "history"):
            self.desk.update_monitor(self.monitor_id, "Changed", "https://example.org/", 2)
        self.desk.update_monitor(self.monitor_id, "Changed", "https://example.com/", 3)
        self.assertEqual(len(self.desk.history(self.monitor_id)), 1)

    def test_duplicate_url_and_bad_foreign_key_rejected(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.desk.add_monitor("Duplicate", "https://example.com/", 1)
        with self.assertRaises(sqlite3.IntegrityError), self.desk.connection:
            self.desk.connection.execute("INSERT INTO incidents(monitor_id, opened_at) VALUES (999, 'now')")

    def test_single_active_incident_constraint(self):
        self.check(False)
        self.check(False)
        with self.assertRaises(sqlite3.IntegrityError), self.desk.connection:
            self.desk.connection.execute("INSERT INTO incidents(monitor_id, opened_at) VALUES (?, 'now')",
                                         (self.monitor_id,))

    def test_sql_injection_is_saved_as_text(self):
        name = "Portal'); DROP TABLE monitors; --"
        item_id = self.desk.add_monitor(name, "https://example.org/", 2)
        self.assertEqual(self.desk.monitor(item_id)["name"], name)
        self.assertEqual(len(self.desk.monitors()), 2)

    def test_invalid_values_and_ids(self):
        for threshold in (0, -1, 11, 10**100):
            with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                self.desk.add_monitor("Portal", "https://example.org/", threshold)
        for name in ("", " ", "x" * 121, "bad\x1b[2J"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.desk.add_monitor(name, "https://example.org/", 2)
        for item_id in (0, -1, 999, 10**100):
            with self.subTest(item_id=item_id), self.assertRaises(ValueError):
                self.desk.monitor(item_id)
        for timeout in (0, -1, 31, float("nan"), float("inf")):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                self.desk.check(self.monitor_id, timeout)

    def test_ack_requires_open_incident_and_real_note(self):
        with self.assertRaises(ValueError):
            self.desk.acknowledge(999, "Checking")
        self.check(False)
        self.check(False)
        with self.assertRaises(ValueError):
            self.desk.acknowledge(1, " ")
        self.desk.acknowledge(1, "Checking")
        with self.assertRaises(ValueError):
            self.desk.acknowledge(1, "Again")
        self.check(True)
        with self.assertRaises(ValueError):
            self.desk.acknowledge(1, "Too late")

    def test_failed_transaction_rolls_back_history_streak_and_incident(self):
        self.desk.connection.execute("""CREATE TRIGGER reject_incident BEFORE INSERT ON incidents
                                       BEGIN SELECT RAISE(ABORT, 'simulated disk constraint'); END""")
        self.check(False)
        with self.assertRaises(sqlite3.IntegrityError):
            self.check(False)
        self.assertEqual(len(self.desk.history(self.monitor_id)), 1)
        self.assertEqual(self.desk.monitor(self.monitor_id)["failure_streak"], 1)
        self.assertEqual(self.desk.incidents(), [])

    def test_existing_file_is_never_overwritten(self):
        original = self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            initialize(self.path)
        self.assertEqual(self.path.read_bytes(), original)

    def test_control_sequences_escaped_in_output(self):
        with patch("database.fetch_page", return_value={**result(True), "title": "bad\x1b[2J"}):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(cli.main(["--db", str(self.path), "check", "--id", "1"]), 0)
        self.assertNotIn("\x1b", output.getvalue())
        self.assertIn("\\u001b", output.getvalue())

    def test_ctrl_c_is_clean_and_rolls_back(self):
        with patch("database.fetch_page", side_effect=KeyboardInterrupt), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["--db", str(self.path), "check", "--id", "1"]), 130)
        self.assertEqual(self.desk.history(1), [])


class CliTests(unittest.TestCase):
    def run_cli(self, folder, *args, code=0):
        completed = subprocess.run([sys.executable, "cli.py", *args], cwd=folder,
                                   capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, code, completed.stdout + completed.stderr)
        self.assertNotIn("Traceback", completed.stderr)
        return completed.stdout

    def test_all_readme_commands_from_fresh_source_folder(self):
        with tempfile.TemporaryDirectory() as folder, running_server(DemoHandler) as url:
            for filename in ("cli.py", "database.py", "monitor.py", "demo_server.py", "notifications.py"):
                shutil.copy2(ROOT / filename, Path(folder) / filename)
            self.run_cli(folder, "--help")
            self.run_cli(folder, "init")
            self.run_cli(folder, "monitor-add", "--name", "Service portal", "--url", url + "/", "--failures", "1")
            self.assertEqual(json.loads(self.run_cli(folder, "monitor-list"))[0]["name"], "Service portal")
            self.run_cli(folder, "monitor-update", "--id", "1", "--name", "Customer portal", "--url", url + "/", "--failures", "1")
            for event, code in (("BASELINE", 0), ("CONTENT_CHANGED", 0), ("UNAVAILABLE", 1)):
                self.assertIn(event, self.run_cli(folder, "check", "--id", "1", code=code))
            self.run_cli(folder, "incident-ack", "--id", "1", "--note", "Investigating")
            self.assertEqual(json.loads(self.run_cli(folder, "incident-list"))[0]["state"], "ACKNOWLEDGED")
            self.assertIn("RESOLVED", self.run_cli(folder, "check", "--id", "1"))
            self.assertEqual(json.loads(self.run_cli(folder, "incident-list"))[0]["state"], "RESOLVED")
            self.assertEqual(len(json.loads(self.run_cli(folder, "history", "--id", "1"))), 4)
            self.run_cli(folder, "monitor-delete", "--id", "1", code=2)
            self.run_cli(folder, "monitor-add", "--name", "Unused", "--url", url + "/unused")
            self.run_cli(folder, "monitor-delete", "--id", "2")
            self.run_cli(folder, "--db", "other.db", "init")
            self.assertEqual(json.loads(self.run_cli(folder, "--db", "other.db", "monitor-list")), [])

    def test_missing_corrupt_and_wrong_schema_databases(self):
        with tempfile.TemporaryDirectory() as folder:
            script = str(ROOT / "cli.py")
            for data in (None, b"not a database", b""):
                path = Path(folder) / "bad.db"
                if data is not None:
                    path.write_bytes(data)
                completed = subprocess.run([sys.executable, script, "--db", str(path), "monitor-list"],
                                           capture_output=True, text=True, timeout=10)
                self.assertEqual(completed.returncode, 2)
                self.assertNotIn("Traceback", completed.stderr)
                if data is None:
                    self.assertFalse(path.exists())

    def test_parser_and_database_errors_have_no_traceback(self):
        with tempfile.TemporaryDirectory() as folder:
            for filename in ("cli.py", "database.py", "monitor.py", "notifications.py"):
                shutil.copy2(ROOT / filename, Path(folder) / filename)
            self.run_cli(folder, "init")
            self.run_cli(folder, "init", code=2)
            for arguments in (("check", "--id", "abc"), ("check", "--id", "-1"),
                              ("check", "--id", "1", "--timeout", "nan"),
                              ("monitor-add", "--name", "Portal", "--url", "file:///etc/passwd"),
                              ("monitor-add", "--name", "Portal", "--url", "https://example.com", "--failures", "-1")):
                self.run_cli(folder, *arguments, code=2)

    def test_wrong_paths_leave_unrelated_files_untouched(self):
        with tempfile.TemporaryDirectory() as folder:
            unrelated = Path(folder) / "important.txt"
            unrelated.write_text("keep this", encoding="utf-8")
            for database_path, command in ((unrelated, "init"), (unrelated, "monitor-list"),
                                            (Path(folder), "monitor-list"),
                                            (Path(folder) / "missing-parent" / "desk.db", "init")):
                completed = subprocess.run([sys.executable, str(ROOT / "cli.py"), "--db", str(database_path), command],
                                           capture_output=True, text=True, timeout=10)
                self.assertEqual(completed.returncode, 2)
                self.assertNotIn("Traceback", completed.stderr)
            self.assertEqual(unrelated.read_text(encoding="utf-8"), "keep this")


if __name__ == "__main__":
    unittest.main()
