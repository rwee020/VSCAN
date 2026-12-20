"""預覽 Analyzer 產品名稱的正規化與 Alias 對照，不修改原始 JSON。"""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
from typing import Any

from backend.app.vulnerabilities.aliases import (
    resolve_product_alias,
    resolve_vendor_alias,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = REPO_ROOT / "backend" / "data" / "cve_analyzed" / "cve_analyzed.json"
DEFAULT_OUTPUT = REPO_ROOT / "backend" / "data" / "cve_analyzed" / "aliases_preview.csv"
FIELDS = (
    "cve_id",
    "identity_source",
    "part",
    "original_vendor",
    "original_product",
    "normalized_vendor",
    "normalized_product",
)


def build_rows(document: dict[str, Any]) -> list[dict[str, Any]]:
    """每個 Analyzer product 產生一筆名稱對照資料。"""
    rows = []
    for entry in document.get("cves", []):
        for product in entry.get("products", []):
            identity = product.get("product_identity") or {}
            original_vendor = identity.get("vendor")
            original_product = identity.get("product")
            rows.append({
                "cve_id": entry.get("cve_id"),
                "identity_source": product.get("identity_source"),
                "part": identity.get("part"),
                "original_vendor": original_vendor,
                "original_product": original_product,
                "normalized_vendor": resolve_vendor_alias(original_vendor),
                "normalized_product": resolve_product_alias(
                    original_vendor,
                    original_product,
                ),
            })
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="預覽漏洞產品名稱正規化與 Alias")
    parser.add_argument("--input", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    with args.input.open(encoding="utf-8") as f:
        document = json.load(f)

    rows = build_rows(document)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    print(f"處理產品：{len(rows)} 筆")
    print(f"CSV 報表：{args.output.resolve()}")


if __name__ == "__main__":
    main()
