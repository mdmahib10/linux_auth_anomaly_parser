from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from typing import Iterable

from auth_triage.parser import AuthEvent


@dataclass
class Alert:
    rule_name: str
    severity: str
    summary: str
    events: list[AuthEvent]

def detect_ssh_bruteforce(
    events: Iterable[AuthEvent],
    threshold: int = 5,
    window_seconds: int = 120,
) -> list[Alert]:
    alerts: list[Alert] = []
    window = timedelta(seconds=window_seconds)
    by_ip: dict[str, deque[AuthEvent]] = defaultdict(deque)
    alerted_ips: set[str] = set()

    for event in events:
        if event.event_type != "failed_login" or not event.source_ip:
            continue

        ip = event.source_ip
        bucket = by_ip[ip]
        bucket.append(event)

        while bucket and (event.timestamp - bucket[0].timestamp) > window:
            bucket.popleft()
 
        if len(bucket) >= threshold and ip not in alerted_ips:
            alerted_ips.add(ip)
            alerts.append(
                Alert(
                    rule_name="ssh_bruteforce",
                    severity="high",
                    summary=f"{len(bucket)} failed SSH logins from {ip} within {window_seconds}s",
                    events=list(bucket),
                )
            )

    return alerts

RISKY_COMMANDS = {
    "/bin/su",
    "/usr/bin/su",
    "/usr/bin/sudo",
    "/bin/chmod",
    "/usr/bin/chmod",
    "/bin/chown",
    "/usr/bin/chown",
    "/bin/systemctl",
    "/usr/bin/systemctl",
}


def detect_sudo_anomalies(
    events: Iterable[AuthEvent],
    failure_threshold: int = 2,
) -> list[Alert]:
    alerts: list[Alert] = []
    failures_by_user: dict[str, list[AuthEvent]] = defaultdict(list)

    for event in events:
        if event.event_type == "sudo_failure":
            user = event.user or "unknown"
            failures_by_user[user].append(event)
            if len(failures_by_user[user]) == failure_threshold:
                alerts.append(
                    Alert(
                        rule_name="sudo_auth_failures",
                        severity="medium",
                        summary=f"{failure_threshold}+ sudo authentication failures for user '{user}'",
                        events=list(failures_by_user[user]),
                    )
                )

        elif event.event_type == "sudo_command" and event.command:
            executable = event.command.split()[0]
            if executable in RISKY_COMMANDS:
                alerts.append(
                    Alert(
                        rule_name="risky_sudo_command",
                        severity="medium",
                        summary=f"Risky sudo command '{event.command}' run by '{event.user or 'unknown'}'",
                        events=[event],
                    )
                )

    return alerts

def detect_off_hours_logins(
    events: Iterable[AuthEvent],
    start_hour: int = 0,
    end_hour: int = 6,
) -> list[Alert]:
    alerts: list[Alert] = []

    for event in events:
        if event.event_type != "accepted_login":
            continue

        hour = event.timestamp.hour
        is_off_hours = (
            start_hour <= hour < end_hour
            if start_hour <= end_hour
            else (hour >= start_hour or hour < end_hour)
        )

        if is_off_hours:
            alerts.append(
                Alert(
                    rule_name="off_hours_login",
                    severity="low",
                    summary=(
                        f"Off-hours login by '{event.user or 'unknown'}' "
                        f"from {event.source_ip or 'unknown'} at {event.timestamp.isoformat()}"
                    ),
                    events=[event],
                )
            )

    return alerts


def run_all_detectors(events: Iterable[AuthEvent]) -> list[Alert]:
    event_list = list(events)
    alerts: list[Alert] = []
    alerts.extend(detect_ssh_bruteforce(event_list))
    alerts.extend(detect_sudo_anomalies(event_list))
    alerts.extend(detect_off_hours_logins(event_list))
    return alerts
