# MailRoute Validator

**Local email-domain screening that explains what it knows — and what it doesn't.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Windows](https://img.shields.io/badge/Platform-Windows-0078D4?logo=windows&logoColor=white)](#requirements)
[![Dependencies](https://img.shields.io/badge/Runtime%20dependencies-0-22A06B)](#requirements)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Tests](https://github.com/Sdravstvuite/mailroute-validator/actions/workflows/tests.yml/badge.svg)](https://github.com/Sdravstvuite/mailroute-validator/actions/workflows/tests.yml)

Validate email **syntax and mail routing**, investigate SMTP responses, and process contact lists without sending a single message. MailRoute is a lightweight Python tool that uses Windows' configured DNS resolver, handles ambiguous network responses conservatively, and keeps validation data local.

> A working MX record is not a working mailbox. Even a successful SMTP recipient response is not a delivery guarantee.

## What makes it different

| Feature | Behavior |
|---|---|
| DNS batching | Up to 12 unique domains in one resolver process by default |
| TTL-aware cache | Reuse DNS results across commands; honor record and alias TTLs |
| Mail routing | MX priority, Null MX, and implicit public A/AAAA routes |
| SMTP diagnostics | Opt-in RCPT-only checks with stage, reply code, enhanced status, and reason |
| Conservative decisions | Separate rejected recipients from policy, reputation and network errors |
| Local-first | No validation API, no account credentials, no test messages |

## Quick start

**Requirements:** Windows with Windows PowerShell and `Resolve-DnsName`, Python 3.10+. No third-party Python runtime packages.

```powershell
git clone https://github.com/Sdravstvuite/mailroute-validator.git
cd mailroute-validator
python -m mailroute_validator --help
```

Check domain routing:

```powershell
python -m mailroute_validator example.com
```

Check a contact list locally, saving a machine-readable report:

```powershell
python -m mailroute_validator --input contacts.csv --output report.json
```

Input CSV format (`email` or `domain`, optional `source`):

```csv
email,source
contact@example.com,https://example.com/contact
```

The example addresses are placeholders; replace them only with addresses you are authorized to validate. DNS is the default. SMTP envelope diagnostics can be explicitly enabled with `--smtp` for known, authorized recipient addresses with a source URL.

```powershell
python -m mailroute_validator --input contacts.csv --smtp --output report.json
```

The source URL records provenance but is not fetched and does not prove authorization.

Optional local installation:

```powershell
python -m pip install .
mailroute --help
```

## Reading the result

An illustrative DNS-only result:

```json
{
  "input": "contact@example.com",
  "domain": "example.com",
  "dns_status": "mx_present",
  "mx_hosts": ["mx.example.com"],
  "mailbox_status": "mx_only",
  "smtp_code": "",
  "smtp_stage": "",
  "smtp_reason": "",
  "enhanced_status": "",
  "detail": "Mail routing found; recipient not checked"
}
```

| Status | Meaning |
|---|---|
| `invalid_syntax` | Input does not match the supported address/domain syntax |
| `domain_rejected` | NXDOMAIN or explicit Null MX |
| `dns_unconfirmed` | DNS or mail routing is inconclusive |
| `mx_only` | Mail route exists; recipient is not checked |
| `smtp_accepted_unconfirmed` | Recipient accepted or forwarded; mailbox existence remains unproven |
| `smtp_recipient_rejected` | An explicit permanent recipient-not-found response |
| `smtp_unknown` | Temporary failure, policy rejection, or uncertain response |
| `smtp_not_checked` | Probe was not performed, e.g. shared MX limit or missing source |

The full JSON document includes aggregate status counts, batches, DNS cache hits, and SMTP attempts.

## Architecture

```mermaid
flowchart TD
    A[Known addresses or domains] --> B[Syntax and domain normalization]
    B --> C[Unique domains and TTL cache]
    C --> D[Windows DNS / batched resolver]
    D --> E{Mail route found?}
    E -->|No or uncertain| F[Rejected or inconclusive]
    E -->|Yes| G{SMTP opted in?}
    G -->|No| H[MX-only result]
    G -->|Yes, known recipient| I[Bounded envelope diagnostic]
    I --> J[Accepted / rejected / unknown]
    F --> K[JSON report]
    H --> K
    J --> K
```

The DNS phase uses the configured system resolver. It stops making DNS requests after an access denial. An SMTP probe is limited to one domain and one primary MX host per run, with a pause between probes, public IP validation, no message content, no authentication, and no retry after a refusal.

## Performance and accuracy

An offline benchmark of 12 synthetic DNS responses on Windows measured process overhead: **4.823 s** with one PowerShell process per domain versus **0.406 s** with one batch (11.9× faster). This measures local process startup and parsing, not real DNS or SMTP latency.

Accuracy is deliberately not expressed as a universal percentage. Catch-all servers, forwarding, greylisting, sender restrictions, and delayed checks can obscure mailbox existence. DNS routing and recipient acceptance are independent signals. The tool does not generate test recipients or attempt to infer private mailboxes.

## Configuration

| Option | Default | Description |
|---|---|---|
| `--input` | — | Read CSV |
| `--output` | stdout | Write a JSON report |
| `--cache` | `.mailroute-cache.json` | Local TTL-aware DNS cache |
| `--refresh` | off | Ignore application cache (not system DNS cache) |
| `--batch-size` | 12 | Unique domains per DNS process (1–24) |
| `--smtp` | off | Explicitly opt in to SMTP diagnostics |
| `--source` | — | Source URL for positional recipient input |
| `--timeout` | 8 | SMTP socket operation timeout in seconds (3–20) |
| `--quiet` | off | Suppress progress messages on stderr |

## Development

```powershell
python -B -m unittest discover -s tests -v
```

Tests use mocks and temporary caches rather than querying real recipients. They cover DNS record handling, negative cache behavior, TTL expiry, protocol stage classification, shared-MX limits, and access-denial handling.

**Scope:** Windows-first alpha; ASCII dot-atom local parts and IDNA domains are supported. Quoted local parts and SMTPUTF8 local parts are not supported. SMTP diagnostics can be blocked or unavailable on normal networks; the tool reports uncertainty instead of trying to bypass restrictions. No automated delivery or catch-all address generation is provided.

## Standards and references

- [RFC 5321](https://www.rfc-editor.org/rfc/rfc5321) — SMTP and implicit MX routing
- [RFC 7505](https://www.rfc-editor.org/rfc/rfc7505) — Null MX
- [IANA SMTP enhanced status codes](https://www.iana.org/assignments/smtp-enhanced-status-codes/smtp-enhanced-status-codes.xhtml)
- [python-email-validator](https://github.com/JoshData/python-email-validator) and [dnspython](https://dnspython.readthedocs.io/en/latest/resolver-caching.html) — reference approaches to DNS checks and caching

## License

MailRoute Validator is released under the [MIT License](LICENSE).
