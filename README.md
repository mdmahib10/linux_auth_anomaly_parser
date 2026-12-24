# Linux Auth & Sudo Anomaly Parser (`auth_triage`)

A zero-dependency Python CLI that parses Linux `sshd` and `sudo` authentication telemetry into normalized `AuthEvent` records and flags common triage anomalies.

## Detection Rules

- **SSH brute-force (`ssh_bruteforce`):** Sliding time-window burst detection for repeated failed logins from the same source IP.
- **Sudo anomalies (`sudo_auth_failures`, `risky_sudo_command`):** Tracks repeated authentication failures per user and flags privileged commands (`su`, `sudo`, `chmod`, `chown`, `systemctl`).
- **Off-hours logins (`off_hours_login`):** Flags successful SSH logins during a configurable quiet window (default `00:00–06:00`).

## Setup & Usage

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Run against the sample log:

```bash
auth-triage --input samples/sample_auth.log --format text
auth-triage --input samples/sample_auth.log --format json
```

## Testing

```bash
pytest -v
```

## Notes & Limitations

- Expects ISO-8601 timestamps and `sshd`/`sudo` headers; raw `systemd` journald exports or legacy syslog lines may require format normalization before parsing.
- Do not commit sanitized/raw production logs; keep local exports in scratch paths outside the repository.
