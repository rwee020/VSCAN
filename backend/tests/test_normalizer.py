
from copy import deepcopy
import unittest

from backend.app.inventory.normalizer import (
    normalize_name,
    normalize_publisher,
    remove_version,
    remove_architecture,
    remove_language,
    make_search_name,
    normalize_inventory,
    normalize_record,
)


class TestNormalizer(unittest.TestCase):

    # 1. 測試基本名稱正規化
    def test_normalize_name(self):
        self.assertEqual(
            normalize_name("  Google   Chrome  "),
            "google chrome"
        )
        self.assertEqual(
            normalize_name("PostgreSQL 18 "),
            "postgresql 18"
        )
        self.assertEqual(
            normalize_name("英雄聯盟"),
            "英雄聯盟"
        )

    # 2. 測試 Unicode 與空值
    def test_unicode_and_null(self):
        self.assertEqual(
            normalize_name("Ｇｏｏｇｌｅ Chrome"),
            "google chrome"
        )
        self.assertIsNone(normalize_name(None))
        self.assertIsNone(normalize_name("   "))

    # 3. 測試特殊產品名稱不能被破壞
    def test_preserve_product_identity(self):
        self.assertEqual(
            normalize_name("Microsoft Visual C++"),
            "microsoft visual c++"
        )
        self.assertEqual(
            normalize_name("Microsoft Edge WebView2"),
            "microsoft edge webview2"
        )
        self.assertEqual(
            normalize_name("Microsoft Teams Meeting Add-in"),
            "microsoft teams meeting add-in"
        )

    # 4. 測試廠商名稱正規化
    def test_normalize_publisher(self):
        cases = {
            "Google LLC": "google",
            "Microsoft Corporation": "microsoft",
            "Ivanti, Inc.": "ivanti",
            "Discord Inc.": "discord",
            "NVIDIA Corporation": "nvidia",
            "Python Software Foundation": "python",
            "Riot Games, Inc.": "riot games",
            "The Qt Company Ltd": "the qt company",
            "Realtek Semiconductor Corp.": "realtek semiconductor",
        }

        for publisher, expected in cases.items():
            with self.subTest(publisher=publisher):
                self.assertEqual(
                    normalize_publisher(publisher),
                    expected
                )

    # 5. 測試完整版本移除
    def test_remove_exact_version(self):
        self.assertEqual(
            remove_version(
                "nvidia app 11.0.4.526",
                "11.0.4.526"
            ),
            "nvidia app"
        )

        self.assertEqual(
            remove_version(
                "nvidia physx system software 9.23.1019",
                "9.23.1019"
            ),
            "nvidia physx system software"
        )

    # 6. 測試部分版本移除
    def test_remove_partial_version(self):
        self.assertEqual(
            remove_version(
                "ivanti secure access client 22.8",
                "22.8.44527"
            ),
            "ivanti secure access client"
        )

        self.assertEqual(
            remove_version(
                "microsoft visual c++ redistributable - 14.51.36247",
                "14.51.36247.0"
            ),
            "microsoft visual c++ redistributable"
        )

    # 7. 測試不能錯誤移除版本
    def test_preserve_nonmatching_version(self):
        cases = [
            ("python 3.14.7 (64-bit)", "3.14.7150.0"),
            ("example 22.8", "22.80.44527"),
            ("postgresql 18", "18.6-1"),
            ("microsoft 365", "16.0.20625.20142"),
        ]

        for name, version in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    remove_version(name, version),
                    name
                )

    # 8. 測試 search_name 的完整處理流程
    def test_make_search_name(self):
        self.assertEqual(
            make_search_name(
                "NVIDIA App 11.0.4.526",
                "11.0.4.526"
            ),
            "nvidia app"
        )

        self.assertEqual(
            make_search_name(
                "Ivanti Secure Access Client 22.8",
                "22.8.44527"
            ),
            "ivanti secure access client"
        )

        self.assertEqual(
            make_search_name(
                "Python 3.14.7",
                "3.14.7150.0"
            ),
            "python"
        )
        self.assertEqual(
            make_search_name(
                "Python 3.14.7 (64-bit)",
                "3.14.7150.0"
            ),
            "python"
        )
        self.assertEqual(
            make_search_name(
                "Python 3.14.7 Core Interpreter",
                "3.14.7150.0"
            ),
            "python core interpreter"
        )
        self.assertEqual(
            make_search_name(
                "Python 3.14.7 Documentation",
                "3.14.7150.0"
            ),
            "python documentation"
        )
        self.assertEqual(
            make_search_name(
                "Python Launcher",
                "3.14.7150.0"
            ),
            "python launcher"
        )
        self.assertEqual(
            make_search_name(
                "Microsoft OneNote - zh-tw",
                "16.0.20625.20142"
            ),
            "microsoft onenote"
        )

    # 9. 測試原始 Registry 資料不能被修改
    def test_normalize_record(self):
        record = {
            "name": "NVIDIA App 11.0.4.526",
            "version": "11.0.4.526",
            "publisher": "NVIDIA Corporation",
            "registry_source": "HKLM64"
        }

        result = normalize_record(record)

        self.assertEqual(
            result["search_name"],
            "nvidia app"
        )
        self.assertEqual(
            result["normalized_publisher"],
            "nvidia"
        )

        # 原始欄位保持不變
        self.assertEqual(
            record["name"],
            "NVIDIA App 11.0.4.526"
        )
        self.assertEqual(
            result["version"],
            "11.0.4.526"
        )
        self.assertEqual(
            result["registry_source"],
            "HKLM64"
        )
        self.assertIsNone(result["language"])
        self.assertIsNone(result["architecture"])
        # 測試 Microsoft OneNote 語言處理
        record = {
            "name": "Microsoft OneNote - zh-tw",
            "version": "16.0.20625.20142",
            "publisher": "Microsoft Corporation"
        }

        result = normalize_record(record)

        self.assertEqual(result["search_name"], "microsoft onenote")
        self.assertEqual(result["language"], "zh-tw")

    def test_chinese_name_aliases(self):
        cases = {
            "Microsoft 365 Apps 企業版":
                "microsoft 365 apps for enterprise",
            "Microsoft Edge WebView2 執行階段":
                "microsoft edge webview2 runtime",
            "NVIDIA 圖形驅動程式":
                "nvidia graphics driver",
            "未定義的中文名稱": "未定義的中文名稱",
        }

        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(normalize_name(name), expected)

        for name, expected in {
            "Microsoft 365 Apps 企業版 - zh-tw":
                "microsoft 365 apps for enterprise",
            "NVIDIA 圖形驅動程式 581.34":
                "nvidia graphics driver",
        }.items():
            with self.subTest(name=name):
                self.assertEqual(
                    make_search_name(name, "581.34"),
                    expected,
                )

    def test_preserve_original_optional_fields(self):
        record = {
            "name": "Example Software",
            "publisher": "Example Publisher",
            "version": "1.2.3",
            "architecture": "x86",
            "language": "ja-jp",
        }
        original = deepcopy(record)

        result = normalize_record(record)

        self.assertEqual(record, original)
        self.assertEqual(result["architecture"], "x86")
        self.assertEqual(result["language"], "ja-jp")

    def test_normalize_inventory(self):
        raw_json = {
            "software": [
                {
                    "name": "NVIDIA App 11.0.4.526",
                    "version": "11.0.4.526",
                    "publisher": "NVIDIA Corporation",
                },
                {
                    "name": "Microsoft OneNote - zh-tw",
                    "version": "16.0.20625.20142",
                    "publisher": "Microsoft Corporation",
                },
            ],
        }
        original = deepcopy(raw_json)

        result = normalize_inventory(raw_json)

        self.assertEqual(raw_json, original)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]["search_name"], "nvidia app")
        self.assertEqual(result[1]["search_name"], "microsoft onenote")
        self.assertEqual(result[1]["language"], "zh-tw")

    def test_normalize_empty_inventory(self):
        raw_json = {"software": []}

        self.assertEqual(normalize_inventory(raw_json), [])

    # 10. 測試移除架構標記
    def test_remove_architecture(self):

        cases = [
            ("python 3.14.7 (64-bit)", "python 3.14.7", "x64"),
            ("visual c++ x64 redistributable", "visual c++ redistributable", "x64"),
            ("visual c++ x86 redistributable", "visual c++ redistributable", "x86"),
            ("example arm64", "example", "arm64"),
            ("example x86_64", "example", "x64"),
            ("microsoft 365", "microsoft 365", None),
            ("windows win32", "windows win32", None),
        ]

        for name, expected_name, expected_arch in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    remove_architecture(name),
                    (expected_name, expected_arch)
                )

    # 11. 測試移除語言標記
    def test_remove_language(self):
        cases = [
            ("microsoft 365 - zh-tw", "microsoft 365", "zh-tw"),
            ("microsoft onenote - en-us", "microsoft onenote", "en-us"),
            ("example (ja-jp)", "example", "ja-jp"),
            ("microsoft 365 apps 企業版", "microsoft 365 apps 企業版", None),
            ("google chrome", "google chrome", None),
        ]

        for name, expected_name, expected_language in cases:
            with self.subTest(name=name):
                self.assertEqual(
                    remove_language(name),
                    (expected_name, expected_language)
                )
if __name__ == "__main__":
    unittest.main()
