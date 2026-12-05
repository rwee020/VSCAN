import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from backend.app.vulnerabilities.cve_extractor import extract_record, extract_directory


class TestCveExtractor(unittest.TestCase):
    def setUp(self):
        self.record = {
            "dataVersion": "5.2",
            "cveMetadata": {"cveId": "CVE-2024-0519", "state": "PUBLISHED", "dateUpdated": "2024-02-01"},
            "containers": {
                "cna": {
                    "providerMetadata": {"shortName": "test", "orgId": "unused"},
                    "descriptions": [{"lang": "en", "value": "not for matching"}],
                    "affected": [
                        {"vendor": "Google", "product": "Chrome", "packageURL": "unused",
                         "modules": ["unused"], "cpes": ["cpe:/a:google:chrome:1.0"],
                         "defaultStatus": "unknown", "platforms": ["Windows"],
                         "versions": [{"version": "1.0", "lessThan": "2.0", "status": "affected",
                                       "versionType": "custom", "changes": [{"at": "1.5", "status": "unaffected"}]},
                                      {"version": "2.0", "status": "unaffected"}]},
                        {"packageName": "xz", "collectionURL": "https://github.com/tukaani-project/xz",
                         "versions": [{"version": "5.6.0", "status": "affected"}]},
                        {"vendor": None, "product": "Unknown", "versions": [], "cpes": []},
                    ],
                    "cpeApplicability": [{"nodes": [{"operator": "AND", "negate": False,
                        "cpeMatch": [{"criteria": "cpe:2.3:o:example:os:*:*:*:*:*:*:*:*", "vulnerable": False,
                                      "versionStartIncluding": "1.0", "versionEndExcluding": "2.0"}]}]}],
                    "configurations": [{"lang": "en", "value": "Special configuration"}],
                },
                "adp": [{"providerMetadata": {"shortName": "first"}},
                        {"affected": [{"vendor": "google", "product": "chrome"}]}],
            },
        }

    def test_selected_fields_and_source_unchanged(self):
        before = deepcopy(self.record)
        result = extract_record(self.record)
        cna = result["containers"]["cna"]
        self.assertEqual(self.record, before)
        self.assertNotIn("descriptions", cna)
        self.assertEqual(cna["providerMetadata"], {"shortName": "test"})
        product = cna["affected"][0]
        self.assertEqual(product["cpes"], before["containers"]["cna"]["affected"][0]["cpes"])
        self.assertNotIn("packageURL", product)
        self.assertNotIn("modules", product)
        self.assertEqual(product["versions"], before["containers"]["cna"]["affected"][0]["versions"])
        self.assertNotIn("cpe_part", product)
        self.assertNotIn("version_parse_status", product)
        self.assertEqual(result["containers"]["adp"][1]["affected"][0]["product"], "chrome")

    def test_package_only_and_null_values(self):
        affected = extract_record(self.record)["containers"]["cna"]["affected"]
        self.assertEqual(affected[1]["packageName"], "xz")
        self.assertEqual(affected[1]["collectionURL"], "https://github.com/tukaani-project/xz")
        self.assertNotIn("vendor", affected[1])
        self.assertIsNone(affected[2]["vendor"])
        self.assertEqual(affected[2]["versions"], [])
        self.assertEqual(affected[2]["cpes"], [])

    def test_applicability_and_configuration_preserved(self):
        cna = extract_record(self.record)["containers"]["cna"]
        original = self.record["containers"]["cna"]
        for key in ("cpeApplicability", "configurations"):
            self.assertEqual(cna[key], original[key])
        self.assertIs(cna["cpeApplicability"][0]["nodes"][0]["cpeMatch"][0]["vulnerable"], False)

    def test_directory_one_json(self):
        with tempfile.TemporaryDirectory() as root:
            inp, out = Path(root)/"input", Path(root)/"output"
            inp.mkdir()
            (inp/"CVE-2024-0519.json").write_text(json.dumps(self.record), encoding="utf-8")
            self.assertEqual(extract_directory(inp, out), {"files": 1, "products": 4, "errors": 0})
            self.assertEqual([p.name for p in out.iterdir()], ["cve_matching.json"])
            self.assertEqual(json.loads((out/"cve_matching.json").read_text(encoding="utf-8")), [extract_record(self.record)])

    def test_invalid_file_does_not_publish_partial_output(self):
        with tempfile.TemporaryDirectory() as root:
            inp, out = Path(root)/"input", Path(root)/"output"
            inp.mkdir()
            (inp/"CVE-2024-0519.json").write_text(json.dumps(self.record), encoding="utf-8")
            (inp/"CVE-2024-0520.json").write_text("invalid JSON", encoding="utf-8")
            with self.assertRaises(ValueError):
                extract_directory(inp, out)
            self.assertFalse((out/"cve_matching.json").exists())


if __name__ == "__main__":
    unittest.main()
