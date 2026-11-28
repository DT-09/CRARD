#!/usr/bin/env python3
"""Local-first CRA Article 14 casework pack generator.

This tool organises evidence and calculates statutory reporting milestones.
It does not decide legal reportability, submit to ENISA, monitor continuously,
or replace a qualified product-security/legal decision-maker.
Python 3.10+, standard library only.
"""
from __future__ import annotations

import argparse
import calendar
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0"
ALLOWED_EVENT_TYPES = {"actively_exploited_vulnerability", "severe_product_security_incident"}
ALLOWED_DECISIONS = {"UNASSESSED", "REVIEW_REQUIRED", "ESCALATED", "NOT_REPORTABLE_BY_APPROVED_REVIEW", "REPORTABLE_BY_APPROVED_REVIEW"}


def parse_time(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp is required.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp: {value}") from exc
    if parsed.tzinfo is None:
        raise ValueError("Timestamps must include a timezone, preferably UTC.")
    return parsed.astimezone(timezone.utc)


def add_calendar_month(value: datetime) -> datetime:
    """Add one calendar month, clamping to the last valid day when needed."""
    year = value.year + (1 if value.month == 12 else 0)
    month = 1 if value.month == 12 else value.month + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return value.replace(year=year, month=month, day=day)


def deadline_pack(event_type: str, awareness_at: str, corrective_measure_at: str | None = None,
                  seventy_two_hour_notification_at: str | None = None) -> dict[str, str | None]:
    """Calculate Article 14 milestones from the relevant awareness/notification events."""
    if event_type not in ALLOWED_EVENT_TYPES:
        raise ValueError(f"event_type must be one of {sorted(ALLOWED_EVENT_TYPES)}")
    awareness = parse_time(awareness_at)
    early = awareness + timedelta(hours=24)
    main = awareness + timedelta(hours=72)
    final = None
    if event_type == "actively_exploited_vulnerability" and corrective_measure_at:
        final = (parse_time(corrective_measure_at) + timedelta(days=14)).isoformat()
    elif event_type == "severe_product_security_incident" and seventy_two_hour_notification_at:
        final = add_calendar_month(parse_time(seventy_two_hour_notification_at)).isoformat()
    return {
        "awareness_at_utc": awareness.isoformat(),
        "early_warning_due_utc": early.isoformat(),
        "main_notification_due_utc": main.isoformat(),
        "final_report_due_utc": final,
        "final_report_trigger": (
            "14 days after corrective/mitigating measure is available"
            if event_type == "actively_exploited_vulnerability"
            else "1 month after the 72-hour incident notification"
        ),
        "note": "Planning calculation only. Confirm the applicable legal trigger and current official guidance."
    }


def validate_case(case: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    required = ("case_id", "manufacturer", "product", "event_type", "awareness_at", "decision")
    for key in required:
        if not case.get(key):
            errors.append(f"Missing required field: {key}")
    if case.get("event_type") and case["event_type"] not in ALLOWED_EVENT_TYPES:
        errors.append("Unsupported event_type.")
    if case.get("decision") and case["decision"] not in ALLOWED_DECISIONS:
        errors.append("Unsupported decision.")
    if case.get("awareness_at"):
        try:
            parse_time(case["awareness_at"])
        except ValueError as exc:
            errors.append(str(exc))
    for field in ("corrective_measure_at", "seventy_two_hour_notification_at"):
        if case.get(field):
            try:
                parse_time(case[field])
            except ValueError as exc:
                errors.append(f"{field}: {exc}")
    if case.get("decision") in {"REPORTABLE_BY_APPROVED_REVIEW", "NOT_REPORTABLE_BY_APPROVED_REVIEW"}:
        if not case.get("reviewer") or not case.get("reviewed_at"):
            errors.append("An approved reviewer and reviewed_at timestamp are required for a recorded reporting decision.")
    return errors


def build_case_pack(case: dict[str, Any]) -> dict[str, Any]:
    errors = validate_case(case)
    if errors:
        raise ValueError("; ".join(errors))
    deadlines = deadline_pack(
        case["event_type"], case["awareness_at"],
        case.get("corrective_measure_at"), case.get("seventy_two_hour_notification_at")
    )
    evidence = case.get("evidence", [])
    if not isinstance(evidence, list):
        raise ValueError("evidence must be a list.")
    evidence_register = []
    for item in evidence:
        if not isinstance(item, dict) or not item.get("description"):
            raise ValueError("Each evidence item must be an object with a description.")
        evidence_register.append({
            "description": str(item["description"]),
            "reference": str(item.get("reference", "")),
            "collected_at": item.get("collected_at"),
            "sha256": item.get("sha256"),
            "owner": item.get("owner", "")
        })
    created = datetime.now(timezone.utc).isoformat()
    pack = {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": created,
        "case": {
            "case_id": case["case_id"],
            "manufacturer": case["manufacturer"],
            "product": case["product"],
            "event_type": case["event_type"],
            "awareness_at": case["awareness_at"],
            "decision": case["decision"],
            "reviewer": case.get("reviewer"),
            "reviewed_at": case.get("reviewed_at"),
            "summary": case.get("summary", ""),
            "affected_versions": case.get("affected_versions", []),
            "known_exploitation_evidence": case.get("known_exploitation_evidence", ""),
            "product_impact_assessment": case.get("product_impact_assessment", ""),
            "mitigations": case.get("mitigations", []),
            "customer_communications": case.get("customer_communications", [])
        },
        "deadlines": deadlines,
        "evidence_register": evidence_register,
        "action_checklist": [
            {"task": "Preserve original alert, source and timestamps", "status": "OPEN"},
            {"task": "Confirm product/component relationship and affected versions", "status": "OPEN"},
            {"task": "Assess exploitability and product impact with a qualified reviewer", "status": "OPEN"},
            {"task": "Record approved reportability decision and rationale", "status": "OPEN"},
            {"task": "Prepare required notification information", "status": "OPEN"},
            {"task": "Submit through the official CRA Single Reporting Platform if required", "status": "OPEN"},
            {"task": "Record submission receipt and follow-up milestones", "status": "OPEN"}
        ],
        "limitations": [
            "This pack is an operational record, not legal advice or a legal reportability determination.",
            "Deadlines are calculated from supplied timestamps; incorrect awareness or trigger timestamps produce incorrect results.",
            "The tool does not submit reports, contact authorities, monitor continuously or provide on-call coverage.",
            "A vulnerability database match is not proof of product impact or active exploitation.",
            "Do not place secrets, credentials or unnecessary personal data in this file."
        ]
    }
    canonical = json.dumps(pack, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pack["integrity"] = {"sha256_of_pack_before_integrity_field": hashlib.sha256(canonical).hexdigest()}
    return pack


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a CRA Article 14 operational case pack from a JSON case file.")
    parser.add_argument("case_file", type=Path)
    parser.add_argument("--output", type=Path, default=Path("cra-case-pack.json"))
    args = parser.parse_args()
    try:
        case = json.loads(args.case_file.read_text(encoding="utf-8"))
        pack = build_case_pack(case)
        args.output.write_text(json.dumps(pack, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.exit(2, f"error: {exc}\n")
    print(f"Created {args.output}; case={pack['case']['case_id']}; decision={pack['case']['decision']}")
    print("This is a preparation record, not a submission or legal determination.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
