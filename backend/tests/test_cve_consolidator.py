import csv
import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.app.vulnerabilities.cve_consolidator import (
    consolidate_records,
    group_by_product,
    write_reports,
)


DATA_PATH = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "cve_analyzed"
    / "cve_analyzed.json"
)


class ConsolidatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with DATA_PATH.open(encoding="utf-8") as file:
            cls.document = json.load(file)

    def test_existing_analyzer_data_is_consolidated_without_mutation(self):
        before = deepcopy(self.document)
        result = consolidate_records(self.document)

        self.assertEqual(self.document, before)
        self.assertEqual(len(result["cves"]), 10)
        products = [
            product
            for entry in result["cves"]
            for product in entry["products"]
        ]
        self.assertEqual(len(products), 70)

        for original_entry, consolidated_entry in zip(
            self.document["cves"],
            result["cves"],
        ):
            self.assertEqual(
                consolidated_entry["cpe_applicability"],
                original_entry["cpe_applicability"],
            )
            for original_product, consolidated_product in zip(
                original_entry["products"],
                consolidated_entry["products"],
            ):
                self.assertEqual(
                    {
                        key: value
                        for key, value in consolidated_product.items()
                        if key not in {
                            "normalized_identity",
                            "vulnerability_conditions",
                        }
                    },
                    {
                        key: value
                        for key, value in original_product.items()
                        if key != "vulnerability_conditions"
                    },
                )
                self.assertEqual(
                    consolidated_product.get("affected"),
                    original_product.get("affected"),
                )

    def test_aliases_and_original_identity(self):
        result = consolidate_records(self.document)
        products = [
            product
            for entry in result["cves"]
            for product in entry["products"]
        ]
        python_product = next(
            product
            for product in products
            if product["product_identity"]["vendor"]
            == "Python Software Foundation"
        )
        linux_product = next(
            product
            for product in products
            if product["product_identity"] == {
                "part": None,
                "vendor": "Linux",
                "product": "Kernel",
            }
        )

        self.assertEqual(
            python_product["normalized_identity"]["vendor"],
            "python",
        )
        self.assertEqual(
            linux_product["normalized_identity"]["product"],
            "linux_kernel",
        )
        self.assertEqual(
            python_product["product_identity"]["vendor"],
            "Python Software Foundation",
        )
        self.assertEqual(
            linux_product["product_identity"]["product"],
            "Kernel",
        )

    def test_complete_sources_versions_and_conditions_are_preserved(self):
        result = consolidate_records(self.document)
        products = [
            product
            for entry in result["cves"]
            for product in entry["products"]
        ]
        multi_source = next(
            product for product in products if len(product["sources"]) > 1
        )
        original = next(
            product
            for entry in self.document["cves"]
            for product in entry["products"]
            if product["product_identity"] == multi_source["product_identity"]
        )

        self.assertEqual(multi_source["sources"], original["sources"])
        self.assertEqual(
            multi_source["vulnerability_conditions"],
            original["vulnerability_conditions"],
        )
        self.assertEqual(
            multi_source["product_constraints"],
            original["product_constraints"],
        )

    def test_group_by_product_preserves_all_conditions_and_context(self):
        result = consolidate_records(self.document)
        before = deepcopy(result)
        grouped = group_by_product(result)

        self.assertEqual(result, before)
        self.assertEqual(grouped["summary"], self.document["summary"])
        self.assertEqual(len(grouped["cve_context"]), 10)
        self.assertEqual(len(grouped["vendors"]), 9)
        self.assertEqual(
            sum(
                len(vendor["products"])
                for vendor in grouped["vendors"].values()
            ),
            38,
        )
        conditions = [
            condition
            for vendor in grouped["vendors"].values()
            for product in vendor["products"].values()
            for vulnerability in product["vulnerabilities"].values()
            for condition in vulnerability["conditions"]
        ]
        conditions.extend(
            item["condition"] for item in grouped["unresolved_products"]
        )
        self.assertEqual(len(conditions), 70)
        self.assertEqual(
            sum(
                len(condition["vulnerability_conditions"]["versions"])
                for condition in conditions
            ),
            75,
        )
        self.assertEqual(len(grouped["unresolved_products"]), 2)

        original_context = next(
            entry
            for entry in self.document["cves"]
            if entry["cve_id"] == "CVE-2024-21413"
        )
        self.assertEqual(
            grouped["cve_context"]["CVE-2024-21413"],
            {
                key: value
                for key, value in original_context.items()
                if key != "products"
            },
        )
        self.assertEqual(
            grouped["cve_context"]["CVE-2024-21413"]["cpe_applicability"],
            original_context["cpe_applicability"],
        )

    def test_group_by_product_classifies_vendor_product_and_cve(self):
        result = consolidate_records(self.document)
        grouped = group_by_product(result)

        redhat = grouped["vendors"]["redhat"]["products"]
        self.assertIn("enterprise_linux", redhat)
        self.assertIn("openshift", redhat)
        self.assertIn(
            "CVE-2024-3094",
            redhat["enterprise_linux"]["vulnerabilities"],
        )
        self.assertIn(
            "CVE-2024-6387",
            redhat["enterprise_linux"]["vulnerabilities"],
        )

        microsoft = grouped["vendors"]["microsoft"]["products"]
        self.assertEqual(len(microsoft), 7)
        self.assertIn("office", microsoft)
        self.assertIn("365_apps", microsoft)
        self.assertIn("office_long_term_servicing_channel", microsoft)

        chrome_conditions = (
            grouped["vendors"]["google"]["products"]["chrome"]["vulnerabilities"]
            ["CVE-2024-0519"]["conditions"]
        )
        expected_chrome_conditions = [
            product
            for entry in result["cves"]
            if entry["cve_id"] == "CVE-2024-0519"
            for product in entry["products"]
            if product["normalized_identity"]["vendor"] == "google"
            and product["normalized_identity"]["product"] == "chrome"
        ]
        self.assertEqual(len(chrome_conditions), 2)
        self.assertEqual(chrome_conditions, expected_chrome_conditions)
        self.assertEqual(
            {
                source["source_container"]
                for condition in chrome_conditions
                for source in condition["sources"]
            },
            {"cna", "adp[0]"},
        )

    def test_group_by_product_keeps_unresolved_conditions(self):
        result = consolidate_records(self.document)
        grouped = group_by_product(result)

        unresolved = grouped["unresolved_products"]
        self.assertEqual(len(unresolved), 2)
        self.assertEqual(
            {item["cve_id"] for item in unresolved},
            {"CVE-2024-3094", "CVE-2024-6387"},
        )
        for item in unresolved:
            identity = item["condition"]["normalized_identity"]
            self.assertIsNone(identity["vendor"])
            self.assertIsNone(identity["product"])
        expected_unresolved = [
            product
            for entry in result["cves"]
            if entry["cve_id"] in {"CVE-2024-3094", "CVE-2024-6387"}
            for product in entry["products"]
            if not product["normalized_identity"]["vendor"]
            or not product["normalized_identity"]["product"]
        ]
        self.assertEqual(
            [item["condition"] for item in unresolved],
            expected_unresolved,
        )

    def test_write_reports_has_89_version_rows(self):
        result = consolidate_records(self.document)
        before = deepcopy(result)
        with TemporaryDirectory() as directory:
            json_path = Path(directory) / "consolidated.json"
            csv_path = Path(directory) / "consolidated.csv"
            write_reports(result, json_path, csv_path)

            with json_path.open(encoding="utf-8") as file:
                written = json.load(file)
            with csv_path.open(encoding="utf-8-sig", newline="") as file:
                rows = list(csv.DictReader(file))

        self.assertEqual(written, group_by_product(result))
        self.assertEqual(result, before)
        self.assertEqual(len(rows), 89)
        self.assertEqual(
            list(rows[0]),
            [
                "cve_id",
                "source_container",
                "identity_source",
                "part",
                "vendor",
                "product",
                "package_name",
                "version_kind",
                "version_start",
                "start_inclusive",
                "version_end",
                "end_inclusive",
                "version_status",
                "version_interpretation",
                "version_type",
                "default_status",
            ],
        )
        chrome_row = next(
            row
            for row in rows
            if row["cve_id"] == "CVE-2023-4863"
            and row["product"] == "chrome"
        )
        self.assertEqual(
            chrome_row["version_interpretation"],
            "inferred_upper_bound",
        )


if __name__ == "__main__":
    unittest.main()
