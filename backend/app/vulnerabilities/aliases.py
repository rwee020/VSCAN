"""保守的漏洞名稱正規化與已知 Alias 查詢。"""

from __future__ import annotations

import unicodedata


VENDOR_ALIASES = {
    "python software foundation": "python",
    "palo alto networks": "paloaltonetworks",
}

PRODUCT_ALIASES = {
    ("linux", "kernel"): "linux_kernel",
}


def _comparison_name(name: str) -> str:
    """僅在 Alias 比對時將底線視為空白。"""
    return " ".join(name.replace("_", " ").split())


def normalize_name(name: str | None) -> str | None:
    """執行基本文字正規化，保留產品識別符號與底線。"""
    if name is None:
        return None
    if not isinstance(name, str):
        raise TypeError("名稱必須是字串或 null")

    text = unicodedata.normalize("NFKC", name).casefold()
    return " ".join(text.split()) or None


def resolve_vendor_alias(vendor: str | None) -> str | None:
    """正規化廠商名稱，並套用已知廠商 Alias。"""
    normalized = normalize_name(vendor)
    if normalized is None:
        return None
    return VENDOR_ALIASES.get(_comparison_name(normalized), normalized)


def resolve_product_alias(vendor: str | None, product: str | None) -> str | None:
    """正規化廠商與產品名稱，並套用已知產品 Alias。"""
    normalized_vendor = resolve_vendor_alias(vendor)
    normalized_product = normalize_name(product)
    if normalized_product is None:
        return None
    if normalized_vendor is None:
        return normalized_product
    return PRODUCT_ALIASES.get(
        (normalized_vendor, _comparison_name(normalized_product)),
        normalized_product,
    )
