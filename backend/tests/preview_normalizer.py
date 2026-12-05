"""對 Registry-only JSON 產生比對報表，不修改原始 JSON。

在 VSCAN 根目錄執行：
python -m backend.tests.preview_normalizer "C:\\path\\vscan_software_v3.json"
"""

import argparse
import csv
import json
from pathlib import Path

from backend.app.inventory.normalizer import normalize_record


def main() -> None:
    parser = argparse.ArgumentParser(description="預覽 VSCAN Registry 正規化結果")
    parser.add_argument("json_file", type=Path, help="vscan_software_v3.json 路徑")
    parser.add_argument("--output", type=Path, help="輸出 CSV 路徑（預設與 JSON 同目錄）")
    args = parser.parse_args()

    with args.json_file.open(encoding="utf-8-sig") as f:
        document = json.load(f)

    if document.get("schema_version") != "3.0" or not isinstance(document.get("software"), list):
        raise ValueError("請提供 schema_version=3.0 且包含 software 陣列的 JSON")

    rows = [normalize_record(item) for item in document["software"]]
    output = args.output or args.json_file.with_name("normalizer_preview.csv")
    fields = [
        "name", "search_name", "publisher",
        "normalized_publisher", "version", "architecture", "language",
        "registry_source", "registry_key", "product_code", "software_type", "type_rule"
    ]

    with output.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows({key: row.get(key) for key in fields} for row in rows)

    print(f"處理紀錄：{len(rows)} 筆")
    print(f"CSV 報表：{output.resolve()}")
    print("\n名稱清理預覽（前 10 筆）：")
    for row in rows[:10]:
        print(f"  {row.get('name')} -> {row['search_name']}")


if __name__ == "__main__":
    main()
