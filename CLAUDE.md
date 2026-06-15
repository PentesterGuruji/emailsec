# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project overview

`emailsec` is a minimal Python 3.9+ CLI tool for checking SPF and DMARC record presence during penetration tests and security assessments. It is dependency-light (only `dnspython`) and optimized for clean terminal screenshots.

## Common commands

Install in editable mode:

```bash
python3 -m pip install -e .
```

Run the tool against a domain:

```bash
python3 -m emailsec example.com
python3 -m emailsec drive.google.com
python3 -m emailsec example.com -n 1.1.1.1
```

Run all tests:

```bash
python3 -m pytest tests/ -v
```

## Architecture

- `emailsec/dns.py` — DNS resolution helpers. Uses a `dns.resolver.Resolver` with a 15-second timeout. Tries the system resolver first, then automatically falls back to `8.8.8.8`. Resolves SPF TXT records directly and DMARC records via `_dmarc.<domain>` with fallback to organizational parents.
- `emailsec/spf.py` — Single function `is_present(domain)` returning whether an SPF record exists at the given domain.
- `emailsec/dmarc.py` — Single function `is_present(domain)` returning whether a DMARC record exists at the given domain (or is inherited from a parent).
- `emailsec/output.py` — Renders a minimal text report with presence status and notes. No color support; output is always plain text.
- `emailsec/cli.py` — Parses the domain argument, orchestrates checks for both the target domain and its organizational domain when applicable, prints the report, and saves it to `<domain>_dmarc-spf-check.txt`.

## Key design decisions

- **Presence only.** The tool does not evaluate policy strength; it only reports whether SPF and DMARC records exist.
- **Subdomain handling.** For subdomains, the tool reports presence for both the subdomain and the organizational domain. DMARC inheritance is noted with `(via _dmarc.<parent>)`.
- **Automatic DNS fallback.** If the system resolver fails, the tool retries via `8.8.8.8`. Users can override with `-n`/`--nameserver`.
- **File output.** Every run writes a plain-text report to `<domain>_dmarc-spf-check.txt` in the current working directory.
