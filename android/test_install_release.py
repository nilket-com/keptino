"""Checks for the trust inputs to setup.sh --apk. No device or signing key is used."""
import contextlib
import importlib.util
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("install_release", Path(__file__).with_name("install-release.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class PrebuiltInstallTests(unittest.TestCase):
    def test_checkout_cannot_supply_the_signing_directory_pin_or_lineage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checkout = root / "checkout"
            checkout.mkdir()
            outside = root / "signing"
            outside.mkdir()
            link = root / "link"
            link.symlink_to(checkout, target_is_directory=True)
            argv = ["install-release.py", "--sdk", str(root), "--serial", "test", "--apk", "app.apk"]
            with (patch.object(installer, "ANDROID", checkout / "android"), patch("sys.argv", argv),
                  patch.object(installer, "install") as install):
                for signing in (checkout, link):
                    with self.subTest(signing=signing), patch.dict(os.environ, KEPTINO_SIGNING_DIR=str(signing)):
                        with self.assertRaisesRegex(ValueError, "outside the checkout"):
                            installer.main()
                with patch.dict(os.environ, KEPTINO_SIGNING_DIR=str(outside)):
                    for name in ("release.sha256", "release.lineage"):
                        path = outside / name
                        path.symlink_to(checkout / name)
                        with self.subTest(name=name), self.assertRaisesRegex(ValueError, "outside the checkout"):
                            installer.main()
                        path.unlink()
                install.assert_not_called()
                with patch.dict(os.environ, KEPTINO_SIGNING_DIR=str(root / "unconfigured")):
                    installer.main()
                    install.assert_called_once()

    def test_reports_the_pin_that_matched_the_apk(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "download.apk"
            source.write_bytes(b"test")
            pin = root / "release.sha256"
            with (patch.object(installer, "certificate") as signer,
                  patch.object(installer, "manifest", return_value=(1, False)),
                  patch.object(installer, "history", return_value=None),
                  patch.object(installer, "installed", return_value=False),
                  patch.object(installer, "install_verified") as install):
                for digest, label in [(installer.PUBLISHER_PIN, "built-in publisher pin"), ("a" * 64, str(pin))]:
                    if digest != installer.PUBLISHER_PIN:
                        pin.write_text(digest)
                    signer.return_value = digest
                    with self.subTest(label=label), contextlib.redirect_stdout(io.StringIO()) as output:
                        installer.install_prebuilt(source, root, [], "0", "37", root, root)
                        self.assertIn(label, output.getvalue())
                self.assertEqual(install.call_count, 2)
                signer.return_value = installer.PUBLISHER_PIN
                with self.assertRaisesRegex(ValueError, "differs from the pinned"):
                    installer.install_prebuilt(source, root, [], "0", "37", root, root)
                self.assertEqual(install.call_count, 2)


if __name__ == "__main__":
    unittest.main()
