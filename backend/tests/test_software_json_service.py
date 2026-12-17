import json

import pytest

from backend.app.services import software_json_service


def software_item(**overrides):
    item = {
        "name": "Example Software",
        "version": "1.2.3",
        "publisher": "Example Publisher",
        "registry_source": "HKLM64",
        "registry_key": "{01234567-89ab-cdef-0123-456789abcdef}",
        "product_code": "{01234567-89ab-cdef-0123-456789abcdef}",
    }
    item.update(overrides)
    return item


def document(software=None, **overrides):
    software = [software_item()] if software is None else software
    summary = {"total": len(software), "hklm64": 0, "hklm32": 0, "hkcu": 0}
    for item in software:
        source = item.get("registry_source")
        summary_key = (
            {"HKLM64": "hklm64", "HKLM32": "hklm32", "HKCU": "hkcu"}.get(source)
            if isinstance(source, str)
            else None
        )
        if summary_key is not None:
            summary[summary_key] += 1
    value = {
        "schema_version": "3.0",
        "scanned_at": "2026-12-17T04:07:15.1234567+08:00",
        "summary": summary,
        "software": software,
    }
    value.update(overrides)
    return value


def encode(value):
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def test_parses_valid_v3_document_and_returns_full_original_data():
    value = document()

    result = software_json_service.parse_software_json(encode(value))

    assert result == value


def test_parses_utf8_bom():
    value = document()

    result = software_json_service.parse_software_json(
        b"\xef\xbb\xbf" + encode(value)
    )

    assert result == value


@pytest.mark.parametrize(
    "content, expected_reason",
    [
        (b"{broken", "合法 JSON"),
        (encode([1, 2]), "最外層"),
        (encode(document(schema_version="2.0")), "schema_version"),
        (encode(document(schema_version=3.0)), "schema_version"),
        (encode({key: value for key, value in document().items() if key != "summary"}), "summary"),
        (encode(document(software=[{"name": "x"}])), "缺少必要欄位"),
        (
            encode(document([software_item(name=123)])),
            "name 必須是非空字串",
        ),
        (
            encode(document([software_item(version=1)])),
            "version 必須是字串或 null",
        ),
        (
            encode(document([software_item(registry_source="HKLM") ])),
            "registry_source",
        ),
        (
            encode(document([software_item(registry_source=[])])),
            "registry_source",
        ),
        (
            encode(document([software_item(product_code="not-a-guid")])),
            "product_code",
        ),
        (
            encode(document(summary={"total": 2, "hklm64": 1, "hklm32": 0, "hkcu": 0})),
            "summary.total",
        ),
        (
            b'{"schema_version":"3.0","schema_version":"3.0"}',
            "重複",
        ),
        (
            encode(document())[:-1] + b',"unexpected":NaN}',
            "NaN",
        ),
        (
            encode(document(scanned_at="2026-12-17T04:07:15")),
            "時區",
        ),
        (
            encode(document()).replace(b"Example Software", b"Example\\u0000Software"),
            "NUL",
        ),
    ],
)
def test_rejects_invalid_v3_documents(content, expected_reason):
    with pytest.raises(
        software_json_service.SoftwareJsonValidationError,
        match=expected_reason,
    ):
        software_json_service.parse_software_json(content)


def test_accepts_nullable_software_fields():
    value = document([software_item(version=None, publisher=None, product_code=None)])

    assert software_json_service.parse_software_json(encode(value)) == value


def test_accepts_empty_software_array_with_zero_summary():
    value = document(software=[])

    parsed = software_json_service.parse_software_json(encode(value))

    assert parsed["software"] == []
    assert parsed["summary"]["total"] == 0


def test_summary_counts_must_be_nonnegative_integers_not_booleans():
    value = document()
    value["summary"]["total"] = True

    with pytest.raises(
        software_json_service.SoftwareJsonValidationError,
        match="summary.total",
    ):
        software_json_service.parse_software_json(encode(value))
