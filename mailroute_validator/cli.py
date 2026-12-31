"""Command-line and Python API for local mail routing diagnostics."""
import argparse
import collections
import csv
import json
import sys
import time
from pathlib import Path

from . import __version__, dns, smtp


def parse_domain(value):
    """Return canonical ASCII domain for an email address or bare domain."""
    value = value.strip()
    return dns.email_domain(value if "@" in value else "check@" + value)


def read_input(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        sample = stream.read(4096)
        stream.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(stream, dialect=dialect)
        if not ({"email", "domain"} & set(reader.fieldnames or [])):
            raise ValueError("CSV must have an email or domain column (optional: source).")
        return [{"value": (r.get("email") or r.get("domain") or "").strip(),
                 "source": (r.get("source") or "").strip()} for r in reader]


def validate(records, cache_path, *, smtp_enabled=False, refresh=False,
             batch_size=dns.BATCH_SIZE, timeout=8, progress=None):
    """Inspect known addresses/domains; never send mail or guess recipients."""
    records = list(records)
    if not 1 <= batch_size <= 24 or not 3 <= timeout <= 20:
        raise ValueError("batch_size must be 1..24 and timeout 3..20 seconds")
    cache_path = Path(cache_path)
    resolver = dns.DomainResolver(
        [parse_domain(row["value"]) for row in records], cache_path,
        refresh=refresh, batch_size=batch_size,
        cache_ok=lambda item: smtp.usable_cache(item, smtp_enabled), progress=progress,
    )
    mx_seen, domain_seen = set(), set()
    blocked = False
    results = []
    for row in records:
        value = row["value"].strip()
        domain = parse_domain(value)
        item = resolver.get(domain) if domain else {}
        status = item.get("status", "invalid_syntax")
        hosts = item.get("mx", [])
        if not domain:
            outcome = smtp.result("invalid_syntax", reason="invalid_input")
        elif status in {"nxdomain", "null_mx"}:
            outcome = smtp.result("domain_rejected", item.get("detail", ""))
        elif status not in {"mx_present", "implicit_mx"}:
            outcome = smtp.result("dns_unconfirmed", item.get("detail", ""))
        elif not smtp_enabled or "@" not in value:
            outcome = smtp.result("mx_only", "Mail routing found; recipient not checked")
        elif blocked or resolver.denied:
            outcome = smtp.result("smtp_not_checked", reason="network_access_denied")
        elif not smtp.is_source_url(row.get("source", "")):
            outcome = smtp.result("smtp_not_checked", reason="source_required")
        elif not hosts or (len(hosts) > 1 and len(item.get("mx_preferences", {})) != len(hosts)):
            outcome = smtp.result("smtp_not_checked", reason="primary_mx_unknown")
        elif domain in domain_seen or hosts[0].rstrip(".").lower() in mx_seen:
            outcome = smtp.result("smtp_not_checked", reason="domain_or_shared_mx_limit")
        else:
            mx = hosts[0].rstrip(".").lower()
            domain_seen.add(domain)
            mx_seen.add(mx)
            outcome = smtp.smtp_probe(value, mx, timeout)
            blocked = outcome["smtp_reason"] == "network_access_denied"
            time.sleep(1)
        results.append({"input": value, "domain": domain, "dns_status": status,
                        "mx_hosts": hosts, "dns_checked": item.get("checked"),
                        "dns_ttl": item.get("ttl"), **outcome})
    return {
        "results": results,
        "summary": {
            "inputs": len(results),
            "dns_statuses": dict(collections.Counter(r["dns_status"] for r in results)),
            "mailbox_statuses": dict(collections.Counter(r["mailbox_status"] for r in results)),
            "dns_domains_queried": resolver.queries,
            "dns_batches": resolver.batches,
            "dns_cache_hits": resolver.cached,
            "smtp_attempts": sum(bool(r["smtp_stage"]) for r in results),
            "smtp_rcpt_attempts": sum(r["smtp_stage"] == "rcpt" for r in results),
            "network_access_denied": resolver.denied or blocked,
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("values", nargs="*", help="Known email addresses or DNS domains")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--input", type=Path, help="CSV: email/domain and optional source columns")
    parser.add_argument("--output", type=Path, help="JSON report (default: stdout)")
    parser.add_argument("--cache", type=Path, default=Path(".mailroute-cache.json"))
    parser.add_argument("--refresh", action="store_true", help="Ignore application DNS cache")
    parser.add_argument("--batch-size", type=int, choices=range(1, 25), default=dns.BATCH_SIZE,
                        metavar="1..24")
    parser.add_argument("--smtp", action="store_true",
                        help="Opt in to bounded envelope probes of authorized recipients only")
    parser.add_argument("--source", default="", help="Known source URL for positional recipient input")
    parser.add_argument("--timeout", type=int, choices=range(3, 21), default=8, metavar="3..20")
    parser.add_argument("--quiet", action="store_true", help="Suppress progress on stderr")
    args = parser.parse_args(argv)
    paths = [p.resolve() for p in (args.input, args.output, args.cache) if p]
    if len(set(paths)) != len(paths):
        parser.error("Input, output and cache paths must differ")
    if not args.values and not args.input:
        parser.error("Provide at least one address/domain or --input")
    try:
        records = [{"value": value, "source": args.source} for value in args.values]
        if args.input:
            records.extend(read_input(args.input))
        report = validate(records, args.cache, smtp_enabled=args.smtp, refresh=args.refresh,
                          batch_size=args.batch_size, timeout=args.timeout,
                          progress=None if args.quiet else lambda msg: print(msg, file=sys.stderr))
        if args.output:
            dns.atomic_json(args.output, report)
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"mailroute: {exc}\n")
