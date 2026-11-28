import unittest
from datetime import datetime, timezone
from engine.cra_casework import build_case_pack, deadline_pack, parse_time, validate_case


class DeadlineTests(unittest.TestCase):
    def test_vulnerability_deadlines(self):
        result = deadline_pack("actively_exploited_vulnerability", "2026-11-28T10:00:00Z",
                               corrective_measure_at="2026-11-30T10:00:00Z")
        self.assertEqual(result["early_warning_due_utc"], "2026-11-29T10:00:00+00:00")
        self.assertEqual(result["main_notification_due_utc"], "2026-12-01T10:00:00+00:00")
        self.assertEqual(result["final_report_due_utc"], "2026-12-14T10:00:00+00:00")

    def test_incident_final_deadline_uses_72_hour_notification(self):
        result = deadline_pack("severe_product_security_incident", "2026-11-28T10:00:00Z",
                               seventy_two_hour_notification_at="2026-12-01T10:00:00Z")
        self.assertEqual(result["final_report_due_utc"], "2026-12-31T10:00:00+00:00")

    def test_naive_timestamp_rejected(self):
        with self.assertRaises(ValueError):
            parse_time("2026-11-28T10:00:00")

    def test_invalid_event_rejected(self):
        with self.assertRaises(ValueError):
            deadline_pack("ordinary_bug", "2026-11-28T10:00:00Z")


class CasePackTests(unittest.TestCase):
    def base_case(self):
        return {
            "case_id": "CRARD-DEMO-001",
            "manufacturer": "Example Devices GmbH",
            "product": "Example Gateway",
            "event_type": "actively_exploited_vulnerability",
            "awareness_at": "2026-11-28T10:00:00Z",
            "decision": "REVIEW_REQUIRED",
            "summary": "Synthetic demonstration case",
            "evidence": [{"description": "Synthetic vendor advisory", "reference": "DEMO-REF-01"}]
        }

    def test_builds_pack_with_integrity_and_checklist(self):
        pack = build_case_pack(self.base_case())
        self.assertEqual(pack["case"]["case_id"], "CRARD-DEMO-001")
        self.assertEqual(len(pack["action_checklist"]), 7)
        self.assertEqual(len(pack["integrity"]["sha256_of_pack_before_integrity_field"]), 64)
        self.assertEqual(pack["deadlines"]["final_report_due_utc"], None)

    def test_approved_decision_requires_reviewer(self):
        case = self.base_case()
        case["decision"] = "REPORTABLE_BY_APPROVED_REVIEW"
        self.assertTrue(any("reviewer" in e for e in validate_case(case)))

    def test_approved_decision_with_reviewer_passes(self):
        case = self.base_case()
        case.update(decision="REPORTABLE_BY_APPROVED_REVIEW", reviewer="Qualified reviewer",
                    reviewed_at="2026-11-28T11:00:00Z")
        self.assertEqual(validate_case(case), [])

    def test_missing_evidence_description_rejected(self):
        case = self.base_case()
        case["evidence"] = [{"reference": "NO-DESCRIPTION"}]
        with self.assertRaises(ValueError):
            build_case_pack(case)


if __name__ == "__main__":
    unittest.main()
