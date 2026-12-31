import unittest
import json
import tempfile
import subprocess
from pathlib import Path
from unittest.mock import patch
from mailroute_validator.dns import email_domain, classify, fresh
from mailroute_validator import dns


class EmailDnsTests(unittest.TestCase):
    def test_syntax(self):
        self.assertEqual(email_domain("hr@example.com"), "example.com")
        self.assertEqual(email_domain("jobs@пример.рф"), "xn--e1afmkfd.xn--p1ai")
        for value in ("invalid", "a..b@example.com", "a@bad-.com", "a@localhost", "@example.com", "x@example.com;bad"):
            self.assertIsNone(email_domain(value))

    def test_dns_results(self):
        self.assertEqual(classify({"mx": ["mx.example.com"]})["status"], "mx_present")
        self.assertEqual(classify({"mx": ["."]})["status"], "null_mx")
        self.assertEqual(classify({"mx": [".", "mx.example.com"]})["status"], "dns_unknown")
        self.assertEqual(classify({"error": "DNS_ERROR_RCODE_NAME_ERROR"})["status"], "nxdomain")
        self.assertEqual(classify({"error": "DNS_INFO_NO_RECORDS"})["status"], "no_mx")
        self.assertEqual(classify({"error": "DNS_ERROR_RCODE_SERVER_FAILURE"})["status"], "dns_unknown")
        self.assertEqual(classify({"mx": []})["status"], "no_mx")
        result = classify({"mx": ["a-backup.example.com", "z-primary.example.com"], "mx_records": [
            {"host": "a-backup.example.com", "priority": 20}, {"host": "z-primary.example.com", "priority": 10}]})
        self.assertEqual(result["mx"], ["z-primary.example.com", "a-backup.example.com"])

    def test_cache(self):
        result = classify({"mx": ["mx.example.com"]}, now=100)
        self.assertTrue(fresh(result, 101))
        self.assertFalse(fresh(result, 100 + 7 * 86400))
        unknown = classify({"error": "TIMEOUT"}, now=100)
        self.assertFalse(fresh(unknown, 3700))

    def test_real_ttl_and_implicit_routes(self):
        explicit = classify({"mx": ["mx.example.com."], "mx_records": [
            {"host": "mx.example.com.", "priority": 10, "ttl": 80}], "alias_ttls": [20]}, now=100)
        self.assertEqual(explicit["ttl"], 20)
        self.assertTrue(fresh(explicit, 119))
        self.assertFalse(fresh(explicit, 120))
        raw = {"domain": "example.com", "mx": [], "fallback": [{"address": "8.8.8.8", "ttl": 25}]}
        result = classify(raw, now=100)
        self.assertEqual((result["status"], result["ttl"]), ("implicit_mx", 25))
        self.assertEqual(classify({**raw, "fallback": [{"address": "127.0.0.1", "ttl": 25}]})["status"], "no_mx")
        self.assertEqual(classify({**raw, "fallback_error": "5,Microsoft.DnsClient"})["status"], "dns_unknown")
        self.assertFalse(fresh({"status": "mx_present", "checked": 100}, 101))
        malformed = classify({"mx": ["."], "mx_records": [{"host": ".", "priority": 1, "ttl": 99}]})
        self.assertEqual(malformed["status"], "dns_unknown")

    @patch.object(dns.subprocess, "run")
    def test_batch_parsing_and_denial(self, run):
        payload = [{"domain": "example.com", "mx": ["mx.example.com"], "mx_records": [
            {"host": "mx.example.com", "priority": 10, "ttl": 60}]},
            {"domain": "example.net", "error": "5,Microsoft.DnsClient"}]
        run.return_value = subprocess.CompletedProcess([], 0, stdout="\n".join(map(json.dumps, payload)).encode(), stderr=b"")
        result = dns.lookup_batch(["example.com", "example.net", "example.org", "example.com"])
        self.assertEqual([x["status"] for x in result.values()], ["mx_present", "dns_unknown", "not_checked_access_denied"])
        run.assert_called_once()

    @patch.object(dns.subprocess, "run")
    def test_batch_timeout_preserves_finished_rows(self, run):
        row = json.dumps({"domain": "example.com", "mx": ["."], "mx_records": [
            {"host": ".", "priority": 0, "ttl": 60}]}).encode()
        run.side_effect = subprocess.TimeoutExpired("powershell", 1, output=row)
        result = dns.lookup_batch(["example.com", "example.org"])
        self.assertEqual(result["example.com"]["status"], "null_mx")
        self.assertEqual(result["example.org"]["status"], "dns_unknown")

    @patch.object(dns, "lookup_batch")
    def test_shared_cache_and_batch_dedup(self, batch):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            domains = ["example.com", "example.net", "example.com", "example.org"]
            batch.return_value = {d: dns.dns_result("mx_present", ["mx.example.com"], ttl=300) for d in set(domains)}
            resolver = dns.DomainResolver(domains, path)
            for d in domains:
                resolver.get(d)
            self.assertEqual((resolver.queries, resolver.batches), (3, 1))
            second = dns.DomainResolver(domains, path)
            for d in domains:
                second.get(d)
            self.assertEqual((second.queries, second.cached), (0, 3))
            batch.assert_called_once()

    @patch.object(dns, "lookup_batch")
    def test_no_new_batch_after_denial(self, batch):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cache.json"
            batch.return_value = {"example.com": dns.dns_result("dns_unknown", detail="5,Access is denied"),
                                  "example.net": {"status": "not_checked_access_denied"}}
            resolver = dns.DomainResolver(["example.com", "example.net", "example.org"], path, batch_size=2)
            resolver.get("example.com")
            self.assertEqual(resolver.get("example.org")["status"], "not_checked_access_denied")
            batch.assert_called_once()
            self.assertFalse(path.exists())

if __name__ == "__main__":
    unittest.main()
