import unittest
from copy import deepcopy

from backend.app.vulnerabilities.aliases import (
    normalize_name,
    resolve_product_alias,
    resolve_vendor_alias,
)


class AliasTests(unittest.TestCase):
    def test_normalize_name(self):
        self.assertEqual(normalize_name("  Ｐｙｔｈｏｎ   Software  "), "python software")
        self.assertEqual(normalize_name("Straße"), "strasse")
        self.assertEqual(normalize_name("Linux_Kernel"), "linux_kernel")
        self.assertEqual(normalize_name("Microsoft Visual C++"), "microsoft visual c++")
        self.assertIsNone(normalize_name(None))
        self.assertIsNone(normalize_name(""))
        self.assertIsNone(normalize_name("   "))

    def test_resolve_vendor_alias(self):
        self.assertEqual(
            resolve_vendor_alias("  Python Software Foundation  "),
            "python",
        )
        self.assertEqual(
            resolve_vendor_alias("Palo Alto Networks"),
            "paloaltonetworks",
        )
        self.assertEqual(
            resolve_vendor_alias("Palo_Alto_Networks"),
            "paloaltonetworks",
        )
        self.assertEqual(resolve_vendor_alias("Example Vendor"), "example vendor")
        self.assertIsNone(resolve_vendor_alias(None))

    def test_resolve_product_alias(self):
        self.assertEqual(resolve_product_alias("Linux", "Kernel"), "linux_kernel")
        self.assertEqual(resolve_product_alias("linux", "kernel"), "linux_kernel")
        self.assertEqual(resolve_product_alias("Linux", "Other Product"), "other product")
        self.assertEqual(resolve_product_alias(None, "Other_Product"), "other_product")
        self.assertIsNone(resolve_product_alias("Linux", None))

    def test_alias_resolution_does_not_modify_input(self):
        vendor = "  Linux  "
        product = "  Kernel  "
        before = deepcopy((vendor, product))
        self.assertEqual(resolve_product_alias(vendor, product), "linux_kernel")
        self.assertEqual((vendor, product), before)


if __name__ == "__main__":
    unittest.main()
