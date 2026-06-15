"""SPF record presence check."""

from __future__ import annotations

from emailsec import dns


def is_present(domain: str, nameservers: list[str] | None = None) -> bool:
    """Return True if *domain* has at least one SPF record."""
    return bool(dns.find_spf_records(domain, nameservers))
