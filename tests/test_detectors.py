from datetime import datetime, timezone

from auth_triage.detectors import (
    detect_off_hours_logins,
    detect_ssh_bruteforce,
    detect_sudo_anomalies,
    run_all_detectors,
)
from auth_triage.parser import AuthEvent, parse_file


def _make_event(
    event_type: str,
    hour: int = 10,
    minute: int = 0,
    second: int = 0,
    service: str = "sshd",
    user: str = "alice",
    source_ip: str | None = "192.168.1.10",
    command: str | None = None,
) -> AuthEvent:
    return AuthEvent(
        timestamp=datetime(2026, 11, 26, hour, minute, second, tzinfo=timezone.utc),
        host="devbox",
        service=service,
        event_type=event_type,
        user=user,
        source_ip=source_ip,
        command=command,
    )


def test_parse_sample_log():
    events = parse_file("samples/sample_auth.log")
    assert len(events) == 9
    assert events[0].event_type == "accepted_login"
    assert events[1].event_type == "sudo_command"


def test_ssh_bruteforce_triggers_once_within_window():
    events = [
        _make_event("failed_login", minute=1, second=i, source_ip="203.0.113.45")
        for i in range(6)
    ]
    alerts = detect_ssh_bruteforce(events, threshold=5, window_seconds=120)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "ssh_bruteforce"


def test_risky_sudo_command_detected():
    events = [
        _make_event(
            "sudo_command",
            service="sudo",
            source_ip=None,
            command="/usr/bin/chmod 777 /tmp/test",
        )
    ]
    alerts = detect_sudo_anomalies(events)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "risky_sudo_command"


def test_off_hours_login_detected():
    events = [_make_event("accepted_login", hour=3, minute=15)]
    alerts = detect_off_hours_logins(events, start_hour=0, end_hour=6)
    assert len(alerts) == 1
    assert alerts[0].rule_name == "off_hours_login"


def test_run_all_detectors_on_sample_log():
    events = parse_file("samples/sample_auth.log")
    alerts = run_all_detectors(events)
    rule_names = {alert.rule_name for alert in alerts}
    assert "ssh_bruteforce" in rule_names
    assert "off_hours_login" in rule_names
