"""Command-line entry point for emailsec."""

from __future__ import annotations

import argparse
import sys

from emailsec import dns, dmarc, output, spf
from emailsec.dns import DnsError


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="emailsec",
        description="Minimal SPF/DMARC presence check for penetration testers.",
    )
    parser.add_argument("domain", help="Domain or subdomain to audit")
    parser.add_argument(
        "--nameserver",
        "-n",
        action="append",
        help="Use specific DNS server(s), e.g. -n 8.8.8.8 (default: system resolver, falling back to 8.8.8.8)",
    )
    args = parser.parse_args(argv)

    domain: str = args.domain.lower().strip()
    nameservers: list[str] | None = args.nameserver

    try:
        results = _check(domain, nameservers)
    except DnsError as exc:
        print(f"DNS error: {exc}", file=sys.stderr)
        return 2

    rendered = output.render(domain, results)
    print(rendered)

    filename = f"{domain}_dmarc-spf-check.txt"
    with open(filename, "w", encoding="utf-8") as fh:
        fh.write(rendered)
        fh.write("\n")
    print(f"\nSaved to: {filename}")

    return 0


def _check(domain: str, nameservers: list[str] | None) -> list[tuple[str, str | None, bool]]:
    """Return presence results for the target domain and its organizational domain."""
    org = dns.org_domain(domain)

    results: list[tuple[str, str | None, bool]] = []

    # Target domain checks
    results.append((f"SPF ({domain})", None, spf.is_present(domain, nameservers)))
    dmarc_present, dmarc_source = dmarc.is_present(domain, nameservers)
    results.append((f"DMARC ({domain})", dmarc_source, dmarc_present))

    # Organizational domain checks if the input is a subdomain
    if domain != org:
        results.append((f"SPF (organizational domain {org})", None, spf.is_present(org, nameservers)))
        org_dmarc_present, org_dmarc_source = dmarc.is_present(org, nameservers)
        results.append((f"DMARC (organizational domain {org})", org_dmarc_source, org_dmarc_present))

    return results


if __name__ == "__main__":
    sys.exit(main())
