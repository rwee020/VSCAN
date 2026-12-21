from __future__ import annotations

from copy import deepcopy

import pytest

from backend.app.matching.result_evaluator import evaluate_version_results


@pytest.mark.parametrize(
    ("condition_results", "expected"),
    [
        ([{"status": "affected"}, {"status": "affected"}], "affected"),
        ([{"status": "affected"}, {"status": "unknown"}], "affected"),
        ([{"status": "affected"}, {"status": "unaffected"}], "conflict"),
        ([{"status": "unaffected"}, {"status": "unaffected"}], "unaffected"),
        ([{"status": "unaffected"}, {"status": "unknown"}], "unknown"),
        ([{"status": "unknown"}, {"status": "unknown"}], "unknown"),
        ([{"status": "affected"}], "affected"),
        (
            [
                {"status": "unknown"},
                {"status": "unaffected"},
                {"status": "unknown"},
                {"status": "unaffected"},
            ],
            "unknown",
        ),
        ([], "unknown"),
        ([{"status": "invalid"}], "unknown"),
        ([{"status": ["affected"]}], "unknown"),
        (
            [
                {"status": "affected", "matched": False},
                {"status": "unknown", "matched": True},
            ],
            "affected",
        ),
        (
            [
                {
                    "status": "affected",
                    "version_interpretation": "inferred_upper_bound",
                }
            ],
            "affected",
        ),
    ],
)
def test_evaluate_version_results(condition_results, expected):
    assert evaluate_version_results(condition_results) == expected


def test_result_is_independent_of_order():
    results = [
        {"status": "affected"},
        {"status": "unaffected"},
        {"status": "unknown"},
    ]

    assert evaluate_version_results(results) == "conflict"
    assert evaluate_version_results(list(reversed(results))) == "conflict"


def test_original_condition_results_are_not_modified():
    condition_results = [
        {"status": "affected", "sources": [{"source_container": "cna"}]},
        {"status": "unaffected", "sources": [{"source_container": "adp"}]},
    ]
    original = deepcopy(condition_results)

    evaluate_version_results(condition_results)

    assert condition_results == original
