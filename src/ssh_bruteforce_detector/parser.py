"""Turn sshd log lines into events."""

import re
from dataclasses import dataclass
from datetime import datetime

# Two timestamp styles exist in the wild:
#   classic syslog:  "Dec 11 02:14:07 host sshd[123]: ..."
#   newer rsyslog / journald short-iso:  "2026-12-11T02:14:07.123456+05:00 host sshd[123]: ..."
SYSLOG_TS = r"(?P<syslog>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})"
ISO_TS = r"(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)"
PREFIX = rf"^(?:{SYSLOG_TS}|{ISO_TS})\s+\S+\s+sshd(?:-session)?\[\d+\]:\s"

IP = r"(?P<ip>[0-9a-fA-F:.]+)"

# order matters: first match wins
PATTERNS = [
    ("fail", re.compile(PREFIX + rf"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S*) from {IP}")),
    ("fail", re.compile(PREFIX + rf"Invalid user (?P<user>\S*) from {IP}")),
    ("fail", re.compile(PREFIX + rf"Connection closed by (?:authenticating|invalid) user (?P<user>\S*) {IP} port \d+ \[preauth\]")),
    ("success", re.compile(PREFIX + rf"Accepted \S+ for (?P<user>\S+) from {IP}")),
]


@dataclass
class Event:
    time: datetime
    kind: str        # "fail" or "success"
    user: str
    ip: str
    line: str
    rule: int = 0    # which pattern matched, used for de-duplication


def _parse_time(m, year):
    if m.group("iso"):
        ts = m.group("iso").replace("Z", "+00:00")
        # drop timezone so all times compare the same way
        return datetime.fromisoformat(ts).replace(tzinfo=None)
    # syslog has no year, and can have a double space for single-digit days
    raw = " ".join(m.group("syslog").split())
    return datetime.strptime(f"{year} {raw}", "%Y %b %d %H:%M:%S")


def parse_line(line, year):
    """Return an Event, or None if the line isn't an sshd auth line we care about."""
    # note: one attempt can log 2 lines ("Invalid user x" then
    # "Failed password for invalid user x"). Detector removes those duplicates.
    for rule, (kind, rx) in enumerate(PATTERNS):
        m = rx.search(line)
        if m:
            user = m.group("user") or "(empty)"
            return Event(_parse_time(m, year), kind, user, m.group("ip").rstrip("."), line.rstrip("\n"), rule)
    return None
