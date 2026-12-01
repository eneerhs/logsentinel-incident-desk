"""Argument-based interface to LogSentinel Incident Desk."""

import argparse
import json
import sqlite3
import sys
from contextlib import closing

from database import IncidentDesk, initialize
from notifications import email_settings, send_incident_email


def build_parser():
    parser = argparse.ArgumentParser(description="SQLite website monitor and incident desk for operations teams.")
    parser.add_argument("--db", default="incident-desk.db", help="Database path, placed BEFORE the command")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create a NEW, empty SQLite database")
    commands.add_parser("monitor-list", help="Read saved monitors")
    commands.add_parser("incident-list", help="Read open, acknowledged, and resolved incidents")
    for action in ("monitor-add", "monitor-update"):
        command = commands.add_parser(action, help="Create monitor" if action.endswith("add") else "Update monitor")
        if action.endswith("update"):
            command.add_argument("--id", type=int, required=True)
        command.add_argument("--name", required=True)
        command.add_argument("--url", required=True)
        command.add_argument("--failures", type=int, default=2, help="Consecutive failures before incident, 1..10")
    for action in ("monitor-delete", "history", "check", "incident-email"):
        command = commands.add_parser(action)
        command.add_argument("--id", type=int, required=True,
                             help="Incident ID" if action == "incident-email" else "Monitor ID")
        if action == "check":
            command.add_argument("--timeout", type=float, default=5, help="Network-operation timeout, 0.1..30 seconds")
            command.add_argument("--email", action="store_true", help="Email incident opening/recovery using SMTP environment settings")
    command = commands.add_parser("incident-ack", help="Acknowledge an open incident and record an operator note")
    command.add_argument("--id", type=int, required=True, help="Incident ID")
    command.add_argument("--note", required=True, help="1..240 printable characters")
    return parser


def print_rows(rows):
    # Escape terminal control sequences from page titles, error text, and saved input.
    print(json.dumps([dict(row) for row in rows], indent=2, ensure_ascii=True))


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        if args.command == "init":
            initialize(args.db)
            print("Created empty incident database.")
            return 0
        with closing(IncidentDesk(args.db)) as desk:
            if args.command == "monitor-list":
                print_rows(desk.monitors())
            elif args.command == "monitor-add":
                item_id = desk.add_monitor(args.name, args.url, args.failures)
                print(f"Created monitor {item_id}.")
            elif args.command == "monitor-update":
                desk.update_monitor(args.id, args.name, args.url, args.failures)
                print(f"Updated monitor {args.id}. Failure streak reset.")
            elif args.command == "monitor-delete":
                desk.delete_monitor(args.id)
                print(f"Deleted monitor {args.id}.")
            elif args.command == "history":
                print_rows(desk.history(args.id))
            elif args.command == "incident-list":
                print_rows(desk.incidents())
            elif args.command == "incident-ack":
                desk.acknowledge(args.id, args.note)
                print(f"Acknowledged incident {args.id}.")
            elif args.command == "incident-email":
                settings = email_settings()
                rows = desk.incidents(args.id)
                if not rows:
                    raise ValueError(f"Incident {args.id} does not exist")
                send_incident_email(rows[0], settings)
                print("EMAIL: accepted by SMTP server.")
            elif args.command == "check":
                settings = email_settings() if args.email else None
                result = desk.check(args.id, args.timeout)
                detail = result["title"] if result["available"] else result["error"]
                print(f"CHECK: {result['event']} {json.dumps(detail, ensure_ascii=True)}")
                print(f"INCIDENT: {result['incident_action']}")
                if args.email and result["incident_action"] in ("OPENED", "RESOLVED"):
                    send_incident_email(desk.incidents(result["incident_id"])[0], settings)
                    print("EMAIL: accepted by SMTP server.")
                return 0 if result["available"] else 1
        return 0
    except sqlite3.IntegrityError:
        print("error: Database constraint rejected this operation. URLs must be unique and referenced records must remain.",
              file=sys.stderr)
        return 2
    except (ValueError, OSError, sqlite3.Error) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Stopped. Any unfinished database transaction is rolled back.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
