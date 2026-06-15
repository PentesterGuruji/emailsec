"""Tests for emailsec."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from emailsec import cli, dns


def _mock_resolve_txt(records: dict[str, list[str]]):
    """Return a side-effect function for emailsec.dns.resolve_txt."""

    def resolve_txt(name: str, nameservers: list[str] | None = None) -> list[str]:
        key = name.lower().rstrip(".")
        return records.get(key, [])

    return resolve_txt


class TestCli(unittest.TestCase):
    @patch("emailsec.dns.resolve_txt")
    def test_apex_domain(self, mock_resolve: MagicMock):
        mock_resolve.side_effect = _mock_resolve_txt(
            {
                "example.com": ["v=spf1 -all"],
                "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:a@b.com"],
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            original_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                code = cli.main(["example.com"])
                self.assertEqual(code, 0)
                output_file = Path(tmpdir) / "example.com_dmarc-spf-check.txt"
                self.assertTrue(output_file.exists())
                content = output_file.read_text()
                self.assertIn("SPF (example.com): Present", content)
                self.assertIn("DMARC (example.com): Present", content)
            finally:
                os.chdir(original_cwd)

    @patch("emailsec.dns.resolve_txt")
    def test_subdomain(self, mock_resolve: MagicMock):
        mock_resolve.side_effect = _mock_resolve_txt(
            {
                "sub.example.com": [],
                "_dmarc.sub.example.com": [],
                "example.com": ["v=spf1 -all"],
                "_dmarc.example.com": ["v=DMARC1; p=reject"],
            }
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            original_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                code = cli.main(["sub.example.com"])
                self.assertEqual(code, 0)
                output_file = Path(tmpdir) / "sub.example.com_dmarc-spf-check.txt"
                content = output_file.read_text()
                self.assertIn("SPF (sub.example.com): Not Present", content)
                self.assertIn("DMARC (sub.example.com): Present (via _dmarc.example.com)", content)
                self.assertIn("SPF (organizational domain example.com): Present", content)
                self.assertIn("DMARC (organizational domain example.com): Present (via _dmarc.example.com)", content)
            finally:
                os.chdir(original_cwd)

    @patch("emailsec.dns.resolve_txt")
    def test_missing_records(self, mock_resolve: MagicMock):
        mock_resolve.side_effect = _mock_resolve_txt({})
        with tempfile.TemporaryDirectory() as tmpdir:
            original_cwd = os.getcwd()
            os.chdir(tmpdir)
            try:
                code = cli.main(["example.com"])
                self.assertEqual(code, 0)
                output_file = Path(tmpdir) / "example.com_dmarc-spf-check.txt"
                content = output_file.read_text()
                self.assertIn("SPF (example.com): Not Present", content)
                self.assertIn("DMARC (example.com): Not Present", content)
            finally:
                os.chdir(original_cwd)


if __name__ == "__main__":
    unittest.main()
