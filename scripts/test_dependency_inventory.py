import tempfile
from pathlib import Path
import unittest

from dependency_inventory import notice_files, npm_name


class InventoryTests(unittest.TestCase):
    def test_preserves_scoped_and_nested_package_names(self):
        self.assertEqual(npm_name("node_modules/@scope/pkg"), "@scope/pkg")
        self.assertEqual(npm_name("node_modules/parent/node_modules/child"), "child")

    def test_collects_notices_and_hashes_without_unrelated_content(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "LICENSE-MIT").write_text("synthetic license © 東京", encoding="utf-8")
            (root / "source.rs").write_text("not a license")
            notices = notice_files(root)
            self.assertEqual(len(notices), 1)
            self.assertEqual(notices[0]["text"], "synthetic license © 東京")
            self.assertEqual(len(notices[0]["sha256"]), 64)

    def test_declared_license_cannot_read_outside_package(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package = root / "package"
            package.mkdir()
            (root / "private.txt").write_text("must not be collected")
            self.assertEqual(notice_files(package, "../private.txt"), [])


if __name__ == "__main__":
    unittest.main()
