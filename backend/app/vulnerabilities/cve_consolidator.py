"""串接 Analyzer 完整資料與保守的漏洞名稱正規化。"""

from __future__ import annotations

import argparse
import csv
import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

from backend.app.vulnerabilities.aliases import (
    resolve_product_alias,
    resolve_vendor_alias,
)
from backend.app.vulnerabilities.version_rules import normalize_version_rule


REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_INPUT = REPO_ROOT / "backend" / "data" / "cve_analyzed" / "cve_analyzed.json"
DEFAULT_JSON_OUTPUT = (
    REPO_ROOT / "backend" / "data" / "cve_consolidated" / "cve_consolidated.json"
)
DEFAULT_CSV_OUTPUT = (
    REPO_ROOT / "backend" / "data" / "cve_consolidated" / "cve_consolidated.csv"
)
CSV_FIELDS = (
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
)


def normalize_product(product: Mapping[str, Any]) -> dict[str, Any]:
    """複製單筆 Analyzer product，僅新增正規化名稱。"""
    result = deepcopy(product)
    identity = product.get("product_identity") or {}
    original_vendor = identity.get("vendor")
    original_product = identity.get("product")
    result["normalized_identity"] = {
        "part": identity.get("part"),
        "vendor": resolve_vendor_alias(original_vendor),
        "product": resolve_product_alias(original_vendor, original_product),
    }
    affected = product.get("affected")
    affected_versions = (
        affected.get("versions", []) if isinstance(affected, Mapping) else []
    )
    vulnerability_conditions = result.get("vulnerability_conditions")
    if isinstance(vulnerability_conditions, Mapping):
        versions = vulnerability_conditions.get("versions")
        if isinstance(versions, list):
            for index, version_rule in enumerate(versions):
                affected_rule = (
                    affected_versions[index]
                    if isinstance(affected_versions, list)
                    and index < len(affected_versions)
                    else {}
                )
                if isinstance(version_rule, Mapping) and isinstance(
                    affected_rule, Mapping
                ):
                    versions[index] = normalize_version_rule(
                        version_rule,
                        affected_rule,
                    )
    return result


def consolidate_records(document: Mapping[str, Any]) -> dict[str, Any]:
    """複製 Analyzer 輸出並為所有 products 新增 normalized_identity。"""
    result = deepcopy(document)
    for entry in result.get("cves", []):
        entry["products"] = [
            normalize_product(product) for product in entry.get("products", [])
        ]
    return result


def group_by_product(document: Mapping[str, Any]) -> dict[str, Any]:
    """依正規化廠商、產品及 CVE 分組，保留所有原始條件。"""
    result: dict[str, Any] = {
        "vendors": {},
        "unresolved_products": [],
        "cve_context": {},
    }
    if "summary" in document:
        result["summary"] = deepcopy(document["summary"])

    for entry in document.get("cves", []):
        cve_id = entry.get("cve_id")
        result["cve_context"][cve_id] = {
            key: deepcopy(value)
            for key, value in entry.items()
            if key != "products"
        }
        for product in entry.get("products", []):
            identity = product.get("normalized_identity") or {}
            vendor = identity.get("vendor")
            product_name = identity.get("product")
            if not vendor or not product_name:
                result["unresolved_products"].append(
                    {
                        "cve_id": cve_id,
                        "condition": deepcopy(product),
                    }
                )
                continue

            vendor_group = result["vendors"].setdefault(
                vendor,
                {"products": {}},
            )
            product_group = vendor_group["products"].setdefault(
                product_name,
                {"vulnerabilities": {}},
            )
            vulnerability = product_group["vulnerabilities"].setdefault(
                cve_id,
                {"conditions": []},
            )
            vulnerability["conditions"].append(deepcopy(product))
    return result


def _csv_rows(cve_id: str, product: Mapping[str, Any]):
    identity = product["normalized_identity"]
    vulnerability = product.get("vulnerability_conditions") or {}
    versions = vulnerability.get("versions") or [{}]
    source_containers = [
        source.get("source_container")
        for source in product.get("sources", [])
        if source.get("source_container") is not None
    ]
    source_container = "; ".join(source_containers) or None
    base = {
        "cve_id": cve_id,
        "source_container": source_container,
        "identity_source": product.get("identity_source"),
        "part": identity.get("part"),
        "vendor": identity.get("vendor"),
        "product": identity.get("product"),
        "package_name": vulnerability.get("package_name"),
        "default_status": vulnerability.get("default_status"),
    }
    for version in versions:
        yield {
            **base,
            "version_kind": version.get("version_kind"),
            "version_start": version.get("version_start"),
            "start_inclusive": version.get("start_inclusive"),
            "version_end": version.get("version_end"),
            "end_inclusive": version.get("end_inclusive"),
            "version_status": version.get("version_status"),
            "version_interpretation": version.get("version_interpretation"),
            "version_type": version.get("version_type"),
        }


def write_reports(
    result: Mapping[str, Any],
    json_path: Path,
    csv_path: Path,
) -> None:
    """輸出完整 JSON 與依版本條件展開的人工檢查 CSV。"""
    json_path.parent.mkdir(parents=True, exist_ok=True)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with json_path.open("w", encoding="utf-8") as file:
        json.dump(group_by_product(result), file, ensure_ascii=False, indent=2)
        file.write("\n")
    with csv_path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for entry in result.get("cves", []):
            for product in entry.get("products", []):
                writer.writerows(_csv_rows(entry.get("cve_id"), product))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_file", type=Path, nargs="?", default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_JSON_OUTPUT)
    parser.add_argument("--csv-output", type=Path, default=DEFAULT_CSV_OUTPUT)
    args = parser.parse_args()
    if len({
        path.resolve()
        for path in (args.input_file, args.output, args.csv_output)
    }) != 3:
        parser.error("Input, JSON output and CSV output must have distinct paths")

    with args.input_file.open(encoding="utf-8-sig") as file:
        result = consolidate_records(json.load(file))
    write_reports(result, args.output, args.csv_output)
    print(f"JSON output: {args.output}")
    print(f"CSV output: {args.csv_output}")


if __name__ == "__main__":
    main()
