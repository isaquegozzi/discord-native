"""Offline tests for the local issuer launcher; never uses OAuth credentials."""

import importlib.util
from pathlib import Path
import os
import stat
import tempfile
import unittest

MODULE = Path(__file__).with_name("native-issuer-local.py")
spec = importlib.util.spec_from_file_location("native_issuer_local", MODULE)
assert spec and spec.loader
local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local)


class LocalIssuerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.root.chmod(0o700)

    def private(self, name: str, text: str) -> Path:
        target = self.root / name
        local.create_private_file(target, text.encode())
        return target

    def test_safe_oauth_file_parsed_without_shell_expansion(self):
        text = "SERVICE_OAUTH_CLIENT_ID=123456789012345678\nSERVICE_OAUTH_CLIENT_SECRET=test_$NOT_EXPANDED=literal\n"
        credentials = local.read_oauth(self.private("oauth.env", text))
        self.assertEqual(credentials["SERVICE_OAUTH_CLIENT_SECRET"], "test_$NOT_EXPANDED=literal")

    def test_unexpected_keys_and_duplicates_are_rejected(self):
        for text in (
            "SERVICE_OAUTH_CLIENT_ID=123\nOTHER=evil\nSERVICE_OAUTH_CLIENT_SECRET=ok\n",
            "SERVICE_OAUTH_CLIENT_ID=123\nSERVICE_OAUTH_CLIENT_ID=456\nSERVICE_OAUTH_CLIENT_SECRET=ok\n",
            "SERVICE_OAUTH_CLIENT_ID=wrong\nSERVICE_OAUTH_CLIENT_SECRET=ok\n",
        ):
            path = self.root / "oauth.env"
            path.write_text(text)
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                local.read_oauth(path)

    def test_symlinks_and_open_permissions_are_refused(self):
        path = self.private("pin.hex", "a" * 64 + "\n")
        alias = self.root / "alias.hex"
        alias.symlink_to(path)
        with self.assertRaises(ValueError):
            local.read_hex(alias)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            local.read_hex(path)

    def test_zero_or_invalid_authority_identifiers_are_refused(self):
        for value in ("0" * 64, "a" * 63, "G" * 64):
            path = self.root / "issuer-public.hex"
            path.write_text(value)
            path.chmod(0o600)
            with self.assertRaises(ValueError):
                local.read_hex(path)

    def test_private_files_and_directory_mode(self):
        path = self.private("oauth.env", "SERVICE_OAUTH_CLIENT_ID=\n")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        local.private_directory(self.root)
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            local.private_directory(self.root)


if __name__ == "__main__":
    unittest.main()
