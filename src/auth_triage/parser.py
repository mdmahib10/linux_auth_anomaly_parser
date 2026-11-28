from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import re
from typing import Optional


@dataclass
class AuthEvent:
    timestamp: datetime
    host: str
    service: str
    event_type: str
    user: Optional[str] = None
    source_ip: Optional[str] = None
    command: Optional[str] = None
    raw_line: str = ""


HEADER_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<service>sshd|sudo)(?:\[\d+\])?:\s+(?P<msg>.+)$"
)
SSH_ACCEPTED_RE = re.compile(
    r"^Accepted\s+\S+\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
SSH_FAILED_RE = re.compile(
    r"^Failed\s+\S+\s+for\s+(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
SUDO_CMD_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=\S+\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
SUDO_FAIL_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*.*authentication failure.*\buser=(?P<target_user>\S+)"
)


def parse_line(line: str) -> Optional[AuthEvent]:
    cleaned = line.strip()
    if not cleaned:

        return None

    header_match = HEADER_RE.match(cleaned)
    
    if not header_match:
        return None

    
    ts = datetime.fromisoformat(header_match.group("ts"))
    
    host = header_match.group("host")
    service = header_match.group("service")
    msg = header_match.group("msg")

    if service == "sshd":
        if m := SSH_ACCEPTED_RE.match(msg):
            return AuthEvent(
                timestamp=ts,
                host=host,
                service=service,
                event_type="accepted_login",
                user=m.group("user"),
                source_ip=m.group("ip"),
                raw_line=cleaned,
            )
        if m := SSH_FAILED_RE.match(msg):
            return AuthEvent(
                timestamp=ts,
                host=host,
                service=service,
                event_type="failed_login",
                user=m.group("user"),
                source_ip=m.group("ip"),
                raw_line=cleaned,
            )

    if service == "sudo":
        if m := SUDO_CMD_RE.match(msg):
            return AuthEvent(
                timestamp=ts,
                host=host,
                service=service,
                event_type="sudo_command",
                user=m.group("user"),
                command=m.group("cmd").strip(),
                raw_line=cleaned,
            )
        if m := SUDO_FAIL_RE.match(msg):
            return AuthEvent(
                timestamp=ts,
                host=host,
                service=service,
                event_type="sudo_failure",
                user=m.group("user"),
                raw_line=cleaned,
            )

    return AuthEvent(
        timestamp=ts,
        host=host,
        service=service,
        event_type="other",
        raw_line=cleaned,
    )


def parse_file(path: str) -> list[AuthEvent]:
    events: list[AuthEvent] = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            event = parse_line(line)
            if event is not None:
                events.append(event)
    return events
