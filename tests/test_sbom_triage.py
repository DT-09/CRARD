import json, pathlib, tempfile, unittest
from tools.sbom_triage import load_sbom

class SbomTests(unittest.TestCase):
    def write(self, payload):
        f=tempfile.NamedTemporaryFile(mode="w",suffix=".json",delete=False)
        json.dump(payload,f); f.close(); return pathlib.Path(f.name)
    def test_cyclonedx_purl_component(self):
        p=self.write({"bomFormat":"CycloneDX","components":[{"name":"demo","version":"1.0","purl":"pkg:pypi/demo@1.0"}]})
        try:
            _, comps, skipped=load_sbom(p)
            self.assertEqual(comps[0]["package"]["purl"],"pkg:pypi/demo@1.0")
            self.assertEqual(skipped,0)
        finally: p.unlink()
    def test_rejects_non_cyclonedx(self):
        p=self.write({"spdxVersion":"SPDX-2.3"})
        try:
            with self.assertRaises(ValueError): load_sbom(p)
        finally: p.unlink()
    def test_ignores_components_without_identity(self):
        p=self.write({"bomFormat":"CycloneDX","components":[{"name":"unknown"}]})
        try:
            _, comps, skipped=load_sbom(p)
            self.assertEqual(comps,[])
            self.assertEqual(skipped,1)
        finally: p.unlink()
if __name__=="__main__": unittest.main()
