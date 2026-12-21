from __future__ import annotations

from copy import deepcopy
import unittest

from backend.app.matching.version_matcher import (
    compare_versions,
    match_version_condition,
    match_version_rule,
)


def numeric_condition(
    *,
    version_kind: str,
    version_start: str | None = None,
    start_inclusive: bool | None = None,
    version_end: str | None = None,
    end_inclusive: bool | None = None,
    version_status: str = "affected",
    default_status: str | None = None,
    version_type: str = "custom",
    version_interpretation: str | None = None,
    changes: list[dict[str, str]] | None = None,
) -> dict:
    rule = {
        "version_kind": version_kind,
        "version_start": version_start,
        "start_inclusive": start_inclusive,
        "version_end": version_end,
        "end_inclusive": end_inclusive,
        "version_status": version_status,
        "version_type": version_type,
        "changes": changes or [],
    }
    if version_interpretation is not None:
        rule["version_interpretation"] = version_interpretation
    return {
        "normalized_identity": {"vendor": "google", "product": "chrome"},
        "vulnerability_conditions": {
            "versions": [rule],
            "default_status": default_status,
        },
    }


class TestCompareVersions(unittest.TestCase):
    def test_numeric_comparison(self):
        self.assertEqual(compare_versions("9.10", "9.2"), 1)
        self.assertEqual(compare_versions("9.2", "9.10"), -1)
        self.assertIsNone(compare_versions("1.2", "1.2.0"))
        self.assertEqual(compare_versions("2.0", "1.99"), 1)

    def test_unsupported_comparison(self):
        self.assertIsNone(compare_versions("1.2-beta", "1.2"))
        self.assertIsNone(compare_versions("1.2", "v1.2"))


class TestVersionMatcher(unittest.TestCase):
    def test_exact(self):
        condition = numeric_condition(
            version_kind="exact",
            version_start="120.0.6099.224",
            start_inclusive=True,
            version_end="120.0.6099.224",
            end_inclusive=True,
        )
        self.assertEqual(
            match_version_condition("120.0.6099.224", condition)["version_kind"],
            "exact",
        )
        self.assertEqual(
            match_version_condition("120.0.6099.224", condition)["version_status"],
            "affected",
        )

    def test_range_boundaries(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.1",
            end_inclusive=False,
        )
        self.assertEqual(
            match_version_condition("120.0", condition)["version_status"],
            "affected",
        )
        self.assertEqual(
            match_version_condition("120.1", condition)["version_status"],
            "unknown",
        )

        equal_condition = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.0",
            end_inclusive=True,
        )
        self.assertEqual(
            match_version_condition("120.0", equal_condition)["version_status"],
            "affected",
        )

    def test_zero_lower_bound(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="0",
            start_inclusive=True,
            version_end="120.0.6099.224",
            end_inclusive=False,
        )
        self.assertEqual(
            match_version_condition("0", condition)["version_status"],
            "affected",
        )
        self.assertEqual(
            match_version_condition("119.9", condition)["version_status"],
            "affected",
        )

    def test_all_and_unresolved(self):
        all_condition = numeric_condition(
            version_kind="all",
            version_status="unaffected",
        )
        self.assertEqual(
            match_version_condition("999.0", all_condition)["version_kind"],
            "all",
        )
        self.assertEqual(
            match_version_condition("999.0", all_condition)["version_status"],
            "unaffected",
        )

        unresolved = numeric_condition(version_kind="unresolved")
        self.assertEqual(
            match_version_condition("120.0", unresolved)["version_kind"],
            "unresolved",
        )

    def test_default_status_when_no_range_matches(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.1",
            end_inclusive=False,
            default_status="unaffected",
        )
        result = match_version_condition("121.0", condition)
        self.assertFalse(result["matched"])
        self.assertEqual(result["version_status"], "unaffected")

    def test_missing_and_unsupported_versions_are_unknown(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.1",
            end_inclusive=False,
        )
        self.assertEqual(
            match_version_condition(None, condition)["version_status"],
            "unknown",
        )
        self.assertEqual(
            match_version_condition("120.1-beta", condition)["version_status"],
            "unknown",
        )

    def test_different_products_and_version_types_use_numeric_comparison(self):
        condition = numeric_condition(
            version_kind="exact",
            version_start="1.2",
            start_inclusive=True,
            version_end="1.2",
            end_inclusive=True,
        )
        condition["normalized_identity"] = {
            "vendor": "microsoft",
            "product": "365 apps",
        }
        self.assertEqual(
            match_version_condition("1.2", condition)["version_kind"],
            "exact",
        )

        condition = numeric_condition(
            version_kind="exact",
            version_start="1.2",
            start_inclusive=True,
            version_end="1.2",
            end_inclusive=True,
            version_type="semver",
        )
        self.assertEqual(
            match_version_condition("1.2", condition)["version_kind"],
            "exact",
        )

        condition["normalized_identity"] = {
            "vendor": "python",
            "product": "python",
        }
        self.assertEqual(
            match_version_condition("1.2", condition)["version_kind"],
            "exact",
        )

    def test_changes_are_unknown_and_inferred_upper_bound_is_matched(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.1",
            end_inclusive=False,
            changes=[{"at": "120.0.1", "status": "unaffected"}],
        )
        self.assertEqual(
            match_version_condition("120.0", condition)["version_kind"],
            "unresolved",
        )

        condition = numeric_condition(
            version_kind="range",
            version_end="120.1",
            end_inclusive=False,
            version_interpretation="inferred_upper_bound",
        )
        result = match_version_condition("120.0", condition)
        self.assertTrue(result["matched"])
        self.assertEqual(result["version_kind"], "range")
        self.assertEqual(result["version_status"], "affected")

    def test_url_version_is_unknown(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="0",
            start_inclusive=True,
            version_end="https://example.com/version",
            end_inclusive=False,
        )
        self.assertEqual(
            match_version_condition("120.0", condition)["version_kind"],
            "unresolved",
        )

    def test_cna_and_adp_are_evaluated_independently(self):
        cna = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.1",
            end_inclusive=False,
        )
        cna["sources"] = [{"source_container": "cna"}]
        adp = numeric_condition(
            version_kind="range",
            version_start="0",
            start_inclusive=True,
            version_end="120.0",
            end_inclusive=False,
        )
        adp["sources"] = [{"source_container": "adp[0]"}]

        self.assertEqual(
            match_version_condition("119.9", cna)["version_status"],
            "unknown",
        )
        self.assertEqual(
            match_version_condition("119.9", adp)["version_status"],
            "affected",
        )

    def test_direct_rule_match(self):
        rule = {
            "version_kind": "range",
            "version_start": "9.2",
            "start_inclusive": True,
            "version_end": "9.10",
            "end_inclusive": True,
            "version_status": "affected",
            "version_type": "custom",
            "changes": [],
        }
        condition = {
            "normalized_identity": {"vendor": "google", "product": "chrome"}
        }
        self.assertTrue(
            match_version_rule("9.10", rule, condition)["matched"]
        )

    def test_mixed_version_kinds_are_marked_mixed(self):
        condition = numeric_condition(
            version_kind="exact",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.0",
            end_inclusive=True,
        )
        condition["vulnerability_conditions"]["versions"].append(
            {
                "version_kind": "range",
                "version_start": "119.0",
                "start_inclusive": True,
                "version_end": "121.0",
                "end_inclusive": False,
                "version_status": "affected",
                "version_type": "custom",
                "changes": [],
            }
        )
        result = match_version_condition("120.0", condition)
        self.assertEqual(result["version_kind"], "mixed")
        self.assertTrue(result["matched"])
        self.assertEqual(result["version_status"], "affected")

    def test_invalid_ranges_are_unknown(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="120.1",
            start_inclusive=True,
            version_end="120.0",
            end_inclusive=True,
        )
        self.assertEqual(
            match_version_condition("120.0", condition)["version_kind"],
            "unresolved",
        )

        condition = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.0",
            end_inclusive=False,
        )
        self.assertEqual(
            match_version_condition("120.0", condition)["version_kind"],
            "unresolved",
        )

        condition = numeric_condition(
            version_kind="range",
            version_start="3.12",
            start_inclusive=True,
            version_end="3.12.0",
            end_inclusive=True,
        )
        self.assertEqual(
            match_version_condition("3.12", condition)["version_kind"],
            "unresolved",
        )

    def test_special_formats_are_unknown(self):
        for version in ("22.6R2", "8.5p1", "https://example.com/version", "various"):
            with self.subTest(version=version):
                self.assertIsNone(compare_versions(version, "1.0"))

                condition = numeric_condition(
                    version_kind="range",
                    version_start="0",
                    start_inclusive=True,
                    version_end="120.0",
                    end_inclusive=False,
                )
                self.assertEqual(
                    match_version_condition(version, condition)["version_kind"],
                    "unresolved",
                )

    def test_original_condition_is_not_modified(self):
        condition = numeric_condition(
            version_kind="range",
            version_start="120.0",
            start_inclusive=True,
            version_end="120.1",
            end_inclusive=False,
        )
        original = deepcopy(condition)
        match_version_condition("120.0", condition)
        self.assertEqual(condition, original)


if __name__ == "__main__":
    unittest.main()
