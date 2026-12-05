"""VSCAN Registry 軟體資料正規化（不連線資料庫、不修改輸入）。

只處理文字格式；不推斷產品身分、不合併軟體、不變更版本。
"""

from __future__ import annotations

import re
import json
import unicodedata
from pathlib import Path
from collections.abc import Mapping
from typing import Any

_RULES_PATH = Path(__file__).with_name("software_type_rules.json")

# 只移除廠商名稱尾端的法律形式後綴；不要用在軟體名稱上。
_LEGAL_SUFFIXES = frozenset({
    "inc", "incorporated", "corp", "corporation", "llc", "ltd", "limited"
})

# 統一常見 Unicode 連字號，避免同一字詞因不同破折號而不一致。
_DASH_TRANSLATION = str.maketrans({
    "\u2010": "-",  # hyphen
    "\u2011": "-",  # nonbreaking hyphen
    "\u2012": "-",  # figure dash
    "\u2013": "-",  # en dash
    "\u2014": "-",  # em dash
    "\u2212": "-",  # minus sign
})

# 只供候選搜尋使用，不能作為同一產品的唯一判斷依據。
# 保留 +、# 等有意義的產品名稱符號，例如 C++、C#。
_SEARCH_SEPARATORS = re.compile(r"[\s\-_.:/\\()\[\]{},;]+")
_PUBLISHER_PUNCTUATION = re.compile(r"[,.，。]+")


def _normalize_text(value: str | None) -> str | None:
    """Unicode NFKC + casefold + 空白統一，保留中文與識別性符號。"""
    if value is None:
        return None
    if not isinstance(value, str):
        raise TypeError("軟體名稱與廠商名稱必須是字串或 null")

    text = unicodedata.normalize("NFKC", value)
    text = text.casefold().translate(_DASH_TRANSLATION)
    text = " ".join(text.split())
    return text or None

def remove_version(name: str | None, version: str | None) -> str | None:
    if name is None:
        return None

    normalized_version = _normalize_text(version)

    if not normalized_version:
        return name

    # Registry 版本必須包含至少兩段數字
    if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", normalized_version):
        return name

    # 找出名稱尾端的版本，允許後面有架構標記
    match = re.search(
        r"(?:\s+-\s+|\s+)"
        r"(?P<name_version>[0-9]+(?:\.[0-9]+)+)"
        r"(?P<architecture>\s*\((?:x64|x86|64-bit|32-bit|arm64)\))?\s*$",
        name,
    )

    if match is None:
        return name

    name_parts = match.group("name_version").split(".")
    registry_parts = normalized_version.split(".")

    # 名稱版本不可比 Registry 版本更長
    if len(name_parts) > len(registry_parts):
        return name

    # 必須從第一段開始逐段相同
    if name_parts != registry_parts[:len(name_parts)]:
        return name

    # 移除版本，但保留 x64、x86 等架構標記
    remaining = (
        name[:match.start()]
        + (match.group("architecture") or "")
    ).strip()

    return remaining or name

_ARCHITECTURE_PATTERN = re.compile(
    r"(?<!\w)(?:\(\s*(?P<wrapped>x86_64|amd64|arm64|x64|x86|64-bit|32-bit)\s*\)"
    r"|(?P<plain>x86_64|amd64|arm64|x64|x86|64-bit|32-bit))(?!\w)",
    re.IGNORECASE
)

def remove_architecture(name: str | None) -> tuple[str | None, str | None]:
    if not name:
        return name, None

    matches = list(_ARCHITECTURE_PATTERN.finditer(name))

    # 避免一次辨識到多個架構而造成誤刪
    if len(matches) != 1:
        return name, None

    match = matches[0]

    architecture = (match.group("wrapped") or match.group("plain")).lower()

    aliases = {
        "64-bit": "x64",
        "amd64": "x64",
        "x86_64": "x64",
        "32-bit": "x86",
    }

    architecture = aliases.get(architecture, architecture)

    cleaned_name = (
        name[:match.start()] + " " + name[match.end():]
    )

    cleaned_name = " ".join(cleaned_name.split())

    return cleaned_name or name, architecture


_LANGUAGE_PATTERN = re.compile(
    r"(?:\s+-\s+(?P<plain>zh-tw|zh-cn|en-us|en-gb|ja-jp|ko-kr)"
    r"|\s*\(\s*(?P<wrapped>zh-tw|zh-cn|en-us|en-gb|ja-jp|ko-kr)\s*\))\s*$",
    re.IGNORECASE
)


def remove_language(name: str | None) -> tuple[str | None, str | None]:
    if not name:
        return name, None

    match = _LANGUAGE_PATTERN.search(name)

    if match is None:
        return name, None

    language = (
        match.group("plain") or match.group("wrapped")
    ).lower()

    cleaned_name = name[:match.start()].strip()

    if not cleaned_name:
        return name, None

    return cleaned_name, language

def classify_software(row) -> tuple[str, str]:
    """根據 JSON 規則分類，不修改原始資料。"""

    with _RULES_PATH.open("r", encoding="utf-8") as file:
        config = json.load(file)

    for rule in config["rules"]:
        field_value = row.get(rule["field"])
        text = "" if field_value is None else str(field_value).strip().casefold()

        operator = rule["operator"]
        expected = str(rule.get("value", "")).casefold()

        if operator == "is_empty":
            matched = not text
        elif operator == "starts_with":
            matched = text.startswith(expected)
        elif operator == "ends_with":
            matched = text.endswith(expected)
        elif operator == "contains":
            matched = expected in text
        else:
            raise ValueError(f"不支援的分類規則：{operator}")

        if matched:
            return rule["software_type"], rule["name"]

    default = config["default"]
    return default["software_type"], default["name"]



def normalize_name(name: str | None) -> str | None:
    """保守清理產品名稱，不移除 Add-in、SDK、Runtime、WebView2 等識別詞。"""
    return _normalize_text(name)


def make_search_name(name: str | None, version: str | None) -> str | None:
    """產生較寬鬆的搜尋字串；不應拿它直接認定兩筆軟體相同。"""
    text = normalize_name(name)
    if text is None:
        return None

    text = remove_version(text, version)

    text, _ = remove_architecture(text)
    text, _ = remove_language(text)

    text = _SEARCH_SEPARATORS.sub(" ", text)
    return text.strip() or None


def normalize_publisher(publisher: str | None) -> str | None:
    """清理廠商名稱，僅移除結尾常見法律後綴。"""
    text = _normalize_text(publisher)
    if text is None:
        return None

    words = _PUBLISHER_PUNCTUATION.sub(" ", text).split()

    while len(words) > 1:
        # 處理 Example Co., Ltd.，不單獨刪除 Co/Company。
        if len(words) > 2 and words[-2:] == ["co", "ltd"]:
            words = words[:-2]
        elif words[-1] in _LEGAL_SUFFIXES:
            words.pop()
        else:
            break

    return " ".join(words) or None


def normalize_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """保留所有 Registry 欄位，新增正規化結果，不改動原始物件。"""
    text = normalize_name(record.get("name"))

    text, architecture = remove_architecture(text)
    _, language = remove_language(text)

    result = {
        **record,
        "search_name": make_search_name(record.get("name"), record.get("version")),
        "architecture": architecture,
        "language": language,
        "normalized_publisher": normalize_publisher(record.get("publisher")),
    }

    software_type, type_rule = classify_software(result)

    result["software_type"] = software_type
    result["type_rule"] = type_rule

    return result
