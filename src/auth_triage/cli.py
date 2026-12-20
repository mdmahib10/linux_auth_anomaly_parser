from __future__ import annotations
import argparse
from dataclasses import asdict
import json
from typing import Optional
from auth_triage.detectors import Alert, run_all_detectors
from auth_triage.parser import parse_file


def format_alerts_text(alerts: list[Alert]) -> str:
    if not alerts:
        return "No anomalies detected."

    lines: list[str] = []
    for idx, alert in enumerate(alerts, start=1):
        lines.append(
            f"[{idx}] [{alert.severity.upper()}] {alert.rule_name}: {alert.summary}"
        )
        for ev in alert.events:
            if ev.raw_line:
                lines.append(f"    evidence: {ev.raw_line}")
    return "\n".join(lines)


def format_alerts_json(alerts: list[Alert]) -> str:
    payload = []
    for alert in alerts:
        item = asdict(alert)
        for ev in item["events"]:
            ev["timestamp"] = ev["timestamp"].isoformat()
        payload.append(item)
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auth-triage",
        description="Parse Linux auth/sudo logs and report security anomalies.",
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to the auth or journal export log file",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    events = parse_file(args.input)
    alerts = run_all_detectors(events)

    if args.format == "json":
        print(format_alerts_json(alerts))
    else:
        print(format_alerts_text(alerts))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
