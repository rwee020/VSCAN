import json
import math
import re
from datetime import datetime
from typing import Any


class SoftwareJsonValidationError(ValueError):
    pass


_SUMMARY_KEYS = ("total", "hklm64", "hklm32", "hkcu")
_REGISTRY_SOURCES = {
    "HKLM64": "hklm64",
    "HKLM32": "hklm32",
    "HKCU": "hkcu",
}
_PRODUCT_CODE_PATTERN = re.compile(r"\{[0-9A-Fa-f-]{36}\}")
_SOFTWARE_KEYS = (
    "name",
    "version",
    "publisher",
    "registry_source",
    "registry_key",
    "product_code",
)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise SoftwareJsonValidationError("JSON 不可包含重複欄位名稱。")
        result[key] = value
    return result


def _reject_non_finite_constant(value: str):
    raise SoftwareJsonValidationError(f"JSON 不可包含 {value}。")


def _validate_jsonb_values(value: Any) -> None:
    if isinstance(value, str):
        index = 0
        while index < len(value):
            codepoint = ord(value[index])
            if codepoint == 0:
                raise SoftwareJsonValidationError(
                    "JSON 含有 PostgreSQL JSONB 不支援的 NUL 字元。"
                )
            if 0xD800 <= codepoint <= 0xDBFF:
                if index + 1 >= len(value) or not (
                    0xDC00 <= ord(value[index + 1]) <= 0xDFFF
                ):
                    raise SoftwareJsonValidationError(
                        "JSON 含有 PostgreSQL JSONB 不支援的 Unicode 字元。"
                    )
                index += 2
                continue
            if 0xDC00 <= codepoint <= 0xDFFF:
                raise SoftwareJsonValidationError(
                    "JSON 含有 PostgreSQL JSONB 不支援的 Unicode 字元。"
                )
            index += 1
    elif isinstance(value, dict):
        for key, item in value.items():
            _validate_jsonb_values(key)
            _validate_jsonb_values(item)
    elif isinstance(value, list):
        for item in value:
            _validate_jsonb_values(item)
    elif isinstance(value, float) and not math.isfinite(value):
        raise SoftwareJsonValidationError("JSON 不可包含非有限數值。")


def _validate_scanned_at(value: Any) -> None:
    if not isinstance(value, str) or not value:
        raise SoftwareJsonValidationError("scanned_at 必須是含時區的 ISO 8601 字串。")
    try:
        timestamp = datetime.fromisoformat(
            value[:-1] + "+00:00" if value.endswith("Z") else value
        )
    except ValueError as error:
        raise SoftwareJsonValidationError(
            "scanned_at 必須是含時區的 ISO 8601 字串。"
        ) from error
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise SoftwareJsonValidationError("scanned_at 必須包含時區。")


def _validate_summary(summary: Any, software: list[Any]) -> None:
    if not isinstance(summary, dict):
        raise SoftwareJsonValidationError("summary 必須是 Object。")
    for key in _SUMMARY_KEYS:
        if key not in summary:
            raise SoftwareJsonValidationError(f"summary 缺少必要欄位：{key}。")
        count = summary[key]
        if type(count) is not int or count < 0:
            raise SoftwareJsonValidationError(
                f"summary.{key} 必須是非負整數。"
            )

    actual_counts = {key: 0 for key in _SUMMARY_KEYS}
    actual_counts["total"] = len(software)
    for item in software:
        source = item.get("registry_source")
        if source in _REGISTRY_SOURCES:
            actual_counts[_REGISTRY_SOURCES[source]] += 1
    for key, actual in actual_counts.items():
        if summary[key] != actual:
            raise SoftwareJsonValidationError(
                f"summary.{key} 為 {summary[key]}，但 software 實際數量為 {actual}。"
            )


def _validate_software(software: Any) -> None:
    if not isinstance(software, list):
        raise SoftwareJsonValidationError("software 必須是 Array。")

    for index, item in enumerate(software):
        prefix = f"software[{index}]"
        if not isinstance(item, dict):
            raise SoftwareJsonValidationError(f"{prefix} 必須是 Object。")
        for key in _SOFTWARE_KEYS:
            if key not in item:
                raise SoftwareJsonValidationError(f"{prefix} 缺少必要欄位：{key}。")

        if not isinstance(item["name"], str) or not item["name"]:
            raise SoftwareJsonValidationError(f"{prefix}.name 必須是非空字串。")
        for key in ("version", "publisher"):
            if item[key] is not None and not isinstance(item[key], str):
                raise SoftwareJsonValidationError(
                    f"{prefix}.{key} 必須是字串或 null。"
                )
        registry_source = item["registry_source"]
        if (
            not isinstance(registry_source, str)
            or registry_source not in _REGISTRY_SOURCES
        ):
            raise SoftwareJsonValidationError(
                f"{prefix}.registry_source 必須是 HKLM64、HKLM32 或 HKCU。"
            )
        if not isinstance(item["registry_key"], str) or not item["registry_key"]:
            raise SoftwareJsonValidationError(
                f"{prefix}.registry_key 必須是非空字串。"
            )
        product_code = item["product_code"]
        if product_code is not None and (
            not isinstance(product_code, str)
            or _PRODUCT_CODE_PATTERN.fullmatch(product_code) is None
        ):
            raise SoftwareJsonValidationError(
                f"{prefix}.product_code 必須是符合格式的產品代碼或 null。"
            )


def parse_software_json(content: bytes | str) -> dict[str, Any]:
    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as error:
            raise SoftwareJsonValidationError("檔案必須使用 UTF-8 編碼。") from error
    elif isinstance(content, str):
        text = content.removeprefix("\ufeff")
    else:
        raise SoftwareJsonValidationError("JSON 檔案內容必須是 UTF-8 位元組或字串。")

    try:
        data = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except SoftwareJsonValidationError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as error:
        raise SoftwareJsonValidationError("檔案不是合法 JSON。") from error

    _validate_jsonb_values(data)
    if not isinstance(data, dict):
        raise SoftwareJsonValidationError("JSON 最外層必須是 Object。")
    if data.get("schema_version") != "3.0" or not isinstance(
        data.get("schema_version"), str
    ):
        raise SoftwareJsonValidationError(
            "schema_version 必須是字串「3.0」。"
        )
    if "scanned_at" not in data:
        raise SoftwareJsonValidationError("缺少必要欄位：scanned_at。")
    _validate_scanned_at(data["scanned_at"])
    if "summary" not in data:
        raise SoftwareJsonValidationError("缺少必要欄位：summary。")
    if "software" not in data:
        raise SoftwareJsonValidationError("缺少必要欄位：software。")
    _validate_software(data["software"])
    _validate_summary(data["summary"], data["software"])
    return data
