import contextlib
import io
import os
from pathlib import Path
import smtplib
import ssl
import tempfile
import unittest
from unittest.mock import patch

import cli
from database import IncidentDesk, initialize
from notifications import email_settings, send_incident_email
from test_database import result


ENVIRONMENT = {"LOGSENTINEL_SMTP_HOST": "smtp.example.com", "LOGSENTINEL_SMTP_USER": "student",
               "LOGSENTINEL_SMTP_PASSWORD": "fictional-test-password",
               "LOGSENTINEL_SMTP_FROM": "sender@example.com", "LOGSENTINEL_SMTP_TO": "recipient@example.com"}


class NotificationTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.path = Path(self.folder.name) / "desk.db"
        initialize(self.path)
        self.desk = IncidentDesk(self.path)
        self.addCleanup(self.desk.close)
        self.desk.add_monitor("Customer portal", "https://example.com/", 1)
        self.environment = patch.dict(os.environ, ENVIRONMENT, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def run_cli(self, *arguments):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return cli.main(["--db", str(self.path), *arguments])

    def test_missing_config_prevents_check_before_network_or_database_mutation(self):
        with patch.dict(os.environ, {}, clear=True), patch("database.fetch_page") as fetch:
            self.assertEqual(self.run_cli("check", "--id", "1", "--email"), 2)
            fetch.assert_not_called()
        self.assertEqual(self.desk.history(1), [])

    def test_invalid_addresses_ports_and_host_rejected(self):
        for key, value in (("TO", "a@@example.com"), ("TO", "x@example.com\r\nBcc: bad@example.com"),
                           ("FROM", "no-domain"), ("PORT", "0"), ("PORT", "abc"), ("HOST", "bad host")):
            with self.subTest(key=key, value=value), patch.dict(os.environ, {"LOGSENTINEL_SMTP_" + key: value}):
                with self.assertRaises(ValueError):
                    email_settings()

    def test_tls_login_and_message_submission(self):
        incident = {"id": 1, "name": "Customer portal", "opened_at": "2026-12-01T12:00:00Z",
                    "acknowledged_at": None, "closed_at": None}
        with patch("notifications.smtplib.SMTP_SSL") as smtp:
            send_incident_email(incident, email_settings())
            options = smtp.call_args.kwargs
            self.assertEqual(options["context"].verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(options["context"].check_hostname)
            server = smtp.return_value.__enter__.return_value
            server.login.assert_called_once_with("student", "fictional-test-password")
            message = server.send_message.call_args.args[0]
            self.assertEqual(message["To"], "recipient@example.com")
            self.assertIn("OPEN", message["Subject"])
            self.assertNotIn("fictional-test-password", message.as_string())

    def test_provider_error_is_redacted(self):
        incident = {"id": 1, "name": "Portal", "opened_at": "now", "acknowledged_at": None, "closed_at": None}
        with patch("notifications.smtplib.SMTP_SSL", side_effect=smtplib.SMTPException("private provider details")):
            with self.assertRaises(ValueError) as caught:
                send_incident_email(incident, email_settings())
            self.assertNotIn("private provider details", str(caught.exception))

    def test_opening_and_recovery_send_once_each_but_repeated_failure_does_not(self):
        with patch("cli.send_incident_email") as send:
            for available, code in ((False, 1), (False, 1), (True, 0)):
                with patch("database.fetch_page", return_value=result(available)):
                    self.assertEqual(self.run_cli("check", "--id", "1", "--email"), code)
            self.assertEqual(send.call_count, 2)
            self.assertIsNotNone(send.call_args.args[0]["closed_at"])

    def test_failed_email_preserves_incident_and_manual_retry_works(self):
        with patch("database.fetch_page", return_value=result(False)), \
                patch("cli.send_incident_email", side_effect=ValueError("Email failed")):
            self.assertEqual(self.run_cli("check", "--id", "1", "--email"), 2)
        self.assertEqual(len(self.desk.history(1)), 1)
        self.assertEqual(self.desk.incidents()[0]["state"], "OPEN")
        with patch("cli.send_incident_email") as send:
            self.assertEqual(self.run_cli("incident-email", "--id", "1"), 0)
            send.assert_called_once()
            self.assertEqual(self.run_cli("incident-email", "--id", "999"), 2)

    def test_email_is_opt_in(self):
        with patch.dict(os.environ, {}, clear=True), patch("database.fetch_page", return_value=result(False)), \
                patch("cli.send_incident_email") as send:
            self.assertEqual(self.run_cli("check", "--id", "1"), 1)
            send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
