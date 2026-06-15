"""DMARC record presence check."""

from __future__ import annotations

from emailsec import dns


def is_present(domain: str, nameservers: list[str] | None = None) -> tuple[bool, str | None]:
    """Return (present, source) for *domain*'s DMARC record.

    *source* is the DMARC name the record was found at (e.g. ``_dmarc.example.com``)
    or ``None`` if no record was found.
    """
    record = dns.find_dmarc_record(domain, nameservers)
    if record is None:
        return False, None
    return True, record[1]
