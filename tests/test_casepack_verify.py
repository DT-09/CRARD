import copy
import unittest

from engine.cra_casework import build_case_pack
from engine.casepack_verify import verify_pack


class CasePackVerificationTests(unittest.TestCase):
    def make_pack(self):
        return build_case_pack({
            "case_id": "VERIFY-DEMO-001",
            "manufacturer": "Synthetic Manufacturer",
            "product": "Synthetic Connected Product",
            "event_type": "actively_exploited_vulnerability",
            "awareness_at": "2026-11-28T10:00:00Z",
            "decision": "REVIEW_REQUIRED",
            "evidence": [{"description": "Synthetic advisory"}],
        })

    def test_generated_pack_verifies(self):
        valid, message = verify_pack(self.make_pack())
        self.assertTrue(valid, message)

    def test_modified_case_content_fails(self):
        pack = self.make_pack()
        pack["case"]["product"] = "Changed Product"
        valid, message = verify_pack(pack)
        self.assertFalse(valid)
        self.assertIn("INTEGRITY FAILURE", message)

    def test_modified_evidence_fails(self):
        pack = self.make_pack()
        pack["evidence_register"][0]["description"] = "Altered evidence"
        self.assertFalse(verify_pack(pack)[0])

    def test_missing_digest_fails(self):
        pack = self.make_pack()
        del pack["integrity"]
        self.assertFalse(verify_pack(pack)[0])

    def test_malformed_digest_fails(self):
        pack = self.make_pack()
        pack["integrity"]["sha256_of_pack_before_integrity_field"] = "not-a-hash"
        self.assertFalse(verify_pack(pack)[0])


if __name__ == "__main__":
    unittest.main()
