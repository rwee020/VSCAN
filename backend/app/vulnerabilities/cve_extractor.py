"""Extract only CVE List fields relevant to software matching.

Keep CVE List's nested structure and original field names. No classification,
normalization, matching, version comparison, network or database operations.
"""
from __future__ import annotations

import argparse
import json
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

METADATA_FIELDS = ("cveId", "state", "datePublished", "dateUpdated")
PRODUCT_FIELDS = (
    "vendor", "product", "packageName", "collectionURL",
    "platforms", "cpes", "defaultStatus",
)
VERSION_FIELDS = ("version", "lessThan", "lessThanOrEqual", "status", "versionType", "changes")
CONTAINER_FIELDS = ("cpeApplicability", "configurations")


def _pick(source: Mapping[str, Any], fields: tuple[str, ...]) -> dict[str, Any]:
    # Missing fields remain absent. Explicit null and empty lists stay unchanged.
    return {key: deepcopy(source[key]) for key in fields if key in source}


def _object(value: Any, location: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{location} must be an object")
    return value


def _array(value: Any, location: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{location} must be an array")
    return value


def _extract_product(item: Mapping[str, Any]) -> dict[str, Any]:
    product = _pick(item, PRODUCT_FIELDS)
    if "versions" in item:
        versions = item["versions"]
        product["versions"] = None if versions is None else [
            _pick(_object(version, "versions[]"), VERSION_FIELDS)
            for version in _array(versions, "versions")
        ]
    return product


def _extract_container(container: Mapping[str, Any]) -> dict[str, Any]:
    result = _pick(container, CONTAINER_FIELDS)
    if "providerMetadata" in container:
        provider = container["providerMetadata"]
        result["providerMetadata"] = None if provider is None else _pick(
            _object(provider, "providerMetadata"), ("shortName",)
        )
    if "affected" in container:
        affected = container["affected"]
        result["affected"] = None if affected is None else [
            _extract_product(_object(item, "affected[]"))
            for item in _array(affected, "affected")
        ]
    return result


def extract_record(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a reduced CVE record, preserving product and version positions."""
    data = _object(data, "record")
    meta = _object(data.get("cveMetadata"), "cveMetadata")
    cve_id = meta.get("cveId")
    if not isinstance(cve_id, str) or not cve_id.startswith("CVE-"):
        raise ValueError("Missing or invalid cveMetadata.cveId")
    result = {"cveMetadata": _pick(meta, METADATA_FIELDS), "containers": {}}
    containers = _object(data.get("containers", {}), "containers")
    if "cna" in containers:
        result["containers"]["cna"] = _extract_container(_object(containers["cna"], "cna"))
    if "adp" in containers:
        # Do not skip empty containers: original adp indexes must stay stable.
        result["containers"]["adp"] = [
            _extract_container(_object(item, "adp[]"))
            for item in _array(containers["adp"], "adp")
        ]
    return result


def extract_directory(input_dir: Path, output_dir: Path) -> dict[str, int]:
    """Write one JSON array; abort on input errors rather than publish partial data."""
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input folder not found: {input_dir}")
    files = sorted(input_dir.glob("CVE-*.json"))
    if not files:
        raise ValueError(f"No CVE-*.json files in {input_dir}")
    records = []
    errors = []
    products = 0
    for path in files:
        try:
            with path.open(encoding="utf-8-sig") as file:
                record = extract_record(json.load(file))
            if record["cveMetadata"]["cveId"] != path.stem:
                raise ValueError("File name and CVE ID do not match")
            containers = record["containers"]
            sources = [containers.get("cna", {})] + containers.get("adp", [])
            count = sum(len(container.get("affected") or []) for container in sources)
            products += count
            records.append(record)
            print(f"[OK] {path.name}: products={count}")
        except (ValueError, TypeError, OSError) as error:
            errors.append(f"{path.name}: {error}")
            print(f"[ERROR] {errors[-1]}")
    if errors:
        raise ValueError(f"{len(errors)} input file(s) failed; no new output written")
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "cve_matching.json"
    with output.open("w", encoding="utf-8") as file:
        json.dump(records, file, ensure_ascii=False, indent=2)
        file.write("\n")
    print(f"[OUTPUT] {output}")
    return {"files": len(records), "products": products, "errors": 0}


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract CVE List fields needed for matching")
    parser.add_argument("input_dir", type=Path)
    parser.add_argument("--output", type=Path, default=Path("backend/data/cve_matching"))
    args = parser.parse_args()
    try:
        print(extract_directory(args.input_dir, args.output))
    except (ValueError, OSError) as error:
        parser.exit(1, f"[ERROR] {error}\n")


if __name__ == "__main__":
    main()
