import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mailroute_validator import cli, dns, smtp


class CliTests(unittest.TestCase):
    def test_domain_and_idna(self):
        self.assertEqual(cli.parse_domain("EXAMPLE.COM"), "example.com")
        self.assertEqual(cli.parse_domain("jobs@пример.рф"), "xn--e1afmkfd.xn--p1ai")
        self.assertIsNone(cli.parse_domain("bad..local@example.com"))

    @patch.object(dns, "lookup_batch")
    @patch.object(smtp, "smtp_probe")
    def test_dns_default_and_cached_second_run(self, probe, batch):
        batch.return_value = {
            "example.com": dns.dns_result("mx_present", ["mx.example.com"], ttl=300),
            "example.net": dns.dns_result("null_mx", ["."], ttl=300),
        }
        cases = [{"value": "owner@example.com"}, {"value": "example.net"},
                 {"value": "other@example.com"}]
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache.json"
            first = cli.validate(cases, cache)
            second = cli.validate(cases, cache)
        self.assertEqual(first["summary"]["dns_domains_queried"], 2)
        self.assertEqual(second["summary"]["dns_cache_hits"], 2)
        self.assertEqual([r["mailbox_status"] for r in first["results"]],
                         ["mx_only", "domain_rejected", "mx_only"])
        batch.assert_called_once()
        probe.assert_not_called()

    @patch.object(cli.time, "sleep")
    @patch.object(dns, "lookup_batch")
    @patch.object(smtp, "smtp_probe")
    def test_smtp_opt_in_and_shared_mx_limit(self, probe, batch, sleep):
        batch.return_value = {
            "example.com": dns.dns_result("mx_present", ["mx.example.org"], ttl=300),
            "example.net": dns.dns_result("mx_present", ["mx.example.org"], ttl=300),
        }
        probe.return_value = smtp.classify_rcpt(250, "2.1.5 OK")
        cases = [{"value": "first@example.com"},
                 {"value": "second@example.com", "source": "https://example.com/contact"},
                 {"value": "first@example.net", "source": "https://example.net/contact"}]
        with tempfile.TemporaryDirectory() as tmp:
            report = cli.validate(cases, Path(tmp) / "cache.json", smtp_enabled=True)
        self.assertEqual([r["smtp_reason"] for r in report["results"]],
                         ["source_required", "recipient_accepted", "domain_or_shared_mx_limit"])
        probe.assert_called_once_with("second@example.com", "mx.example.org", 8)

    @patch.object(dns, "lookup_batch")
    @patch.object(smtp, "smtp_probe")
    def test_dns_denial_never_starts_smtp(self, probe, batch):
        batch.return_value = {
            "example.com": dns.dns_result("mx_present", ["mx.example.com"], ttl=300),
            "example.org": dns.dns_result("dns_unknown", detail="5,Access is denied"),
        }
        cases = [{"value": "contact@example.com", "source": "https://example.com/contact"},
                 {"value": "contact@example.org", "source": "https://example.org/contact"}]
        with tempfile.TemporaryDirectory() as tmp:
            report = cli.validate(cases, Path(tmp) / "cache.json", smtp_enabled=True)
        self.assertTrue(report["summary"]["network_access_denied"])
        probe.assert_not_called()

    def test_csv_semicolon(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.csv"
            path.write_text("email;source\ncontact@example.com;https://example.com/contact\n", encoding="utf-8")
            self.assertEqual(cli.read_input(path), [{"value": "contact@example.com",
                                                   "source": "https://example.com/contact"}])


if __name__ == "__main__":
    unittest.main()
