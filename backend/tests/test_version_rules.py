import json
import unittest
from copy import deepcopy
from pathlib import Path

from backend.app.vulnerabilities.cve_consolidator import consolidate_records
from backend.app.vulnerabilities.version_rules import normalize_version_rule


DATA_PATH = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "cve_analyzed"
    / "cve_analyzed.json"
)


class VersionRulesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with DATA_PATH.open(encoding="utf-8") as file:
            cls.document = json.load(file)

    def test_special_version_rules_are_normalized(self):
        result = consolidate_records(self.document)
        products = {
            (entry["cve_id"], product["product_identity"]["product"]): product
            for entry in result["cves"]
            for product in entry["products"]
        }
        expected = {
            ("CVE-2023-4863", "Chrome"): [
                ("116.0.5845.187", "range"),
            ],
            ("CVE-2023-4863", "libwebp"): [
                ("1.3.2", "range"),
            ],
            ("CVE-2023-46805", "ICS"): [
                ("9.1R18", "exact"),
                ("22.6R2", "exact"),
            ],
            ("CVE-2023-46805", "IPS"): [
                ("9.1R18", "exact"),
                ("22.6R1", "exact"),
            ],
            ("CVE-2024-0519", "Chrome"): [
                ("120.0.6099.224", "range"),
            ],
        }

        for key, expected_versions in expected.items():
            with self.subTest(key=key):
                versions = products[key]["vulnerability_conditions"]["versions"]
                self.assertEqual(len(versions), len(expected_versions))
                for version, (version_end, version_kind) in zip(
                    versions,
                    expected_versions,
                ):
                    self.assertEqual(version["version_end"], version_end)
                    self.assertEqual(version["version_status"], "affected")
                    self.assertEqual(version["version_kind"], version_kind)
                    if version_kind == "range":
                        self.assertIsNone(version["version_start"])
                        self.assertIsNone(version["start_inclusive"])
                        self.assertFalse(version["end_inclusive"])
                        self.assertEqual(
                            version["version_interpretation"],
                            "inferred_upper_bound",
                        )
                    else:
                        self.assertEqual(version["version_start"], version_end)
                        self.assertTrue(version["start_inclusive"])
                        self.assertTrue(version["end_inclusive"])
                        self.assertNotIn("version_interpretation", version)

    def test_non_special_version_rules_are_preserved(self):
        result = consolidate_records(self.document)
        products = [
            product
            for entry in result["cves"]
            for product in entry["products"]
        ]
        url_product = next(
            product
            for product in products
            if product["product_identity"]["product"] == "office"
            and product["vulnerability_conditions"]["versions"][0]["version_end"]
            == "https://aka.ms/OfficeSecurityReleases"
        )
        various_product = next(
            product
            for product in products
            if product["product_identity"]["product"]
            == "Ryzen™ 3000 Series Desktop Processors “Matisse” AM4"
        )
        general_exact = next(
            product
            for product in products
            if product["product_identity"]["product"] is None
            and product["vulnerability_conditions"]["versions"][0]["version_end"]
            == "5.6.0"
        )
        general_range = next(
            product
            for product in products
            if product["product_identity"]["product"] == "linux_kernel"
        )

        self.assertEqual(
            url_product["vulnerability_conditions"]["versions"][0]["version_kind"],
            "unresolved",
        )
        self.assertEqual(
            various_product["vulnerability_conditions"]["versions"][0]["version_kind"],
            "unresolved",
        )
        self.assertEqual(
            general_exact["vulnerability_conditions"]["versions"][0]["version_kind"],
            "exact",
        )
        self.assertEqual(
            general_range["vulnerability_conditions"]["versions"][0]["version_kind"],
            "range",
        )
        for product in (url_product, various_product, general_exact, general_range):
            for version in product["vulnerability_conditions"]["versions"]:
                self.assertNotIn("version_interpretation", version)

    def test_normalize_version_rule_rejects_uncertain_conditions(self):
        parsed = {
            "version_kind": "unresolved",
            "version_start": "1.2.3",
            "start_inclusive": True,
            "version_end": "1.2.3",
            "end_inclusive": False,
            "version_status": "affected",
            "version_type": "custom",
            "version_source": "affected",
            "changes": [],
        }
        cases = [
            {
                "version": "1.2.3",
                "lessThan": "1.2.3",
                "lessThanOrEqual": "1.2.3",
                "status": "affected",
            },
            {
                "version": "1.2.3",
                "lessThan": "1.2.3",
            },
            {
                "version": "1.2.3",
                "lessThan": "1.2.3",
                "status": "affected",
                "changes": [{"at": "1.2.3"}],
            },
            {
                "version": "https://example.com",
                "lessThan": "https://example.com",
                "status": "affected",
            },
            {
                "version": "various",
                "lessThan": "various",
                "status": "affected",
            },
            {
                "version": "All",
                "lessThan": "All",
                "status": "affected",
            },
            {
                "version": "",
                "lessThan": "",
                "status": "affected",
            },
            {
                "version": "1.*",
                "lessThan": "1.*",
                "status": "affected",
            },
        ]

        for affected_rule in cases:
            with self.subTest(affected_rule=affected_rule):
                before = deepcopy(affected_rule)
                self.assertEqual(
                    normalize_version_rule(parsed, affected_rule),
                    parsed,
                )
                self.assertEqual(affected_rule, before)


if __name__ == "__main__":
    unittest.main()
