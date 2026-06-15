"""DNS resolution helpers for SPF and DMARC records."""

from __future__ import annotations

import dns.resolver


def get_resolver(nameservers: list[str] | None = None) -> dns.resolver.Resolver:
    """Return a resolver with a longer timeout for slow or large responses."""
    resolver = dns.resolver.Resolver()
    if nameservers:
        resolver.nameservers = nameservers
    resolver.timeout = 15
    resolver.lifetime = 15
    return resolver


def resolve_txt(name: str, nameservers: list[str] | None = None) -> list[str]:
    """Return all TXT record strings for *name* as a flat list.

    Returns an empty list if the name does not exist or has no TXT records.
    Raises :class:`DnsError` only when both the system resolver and the
    public fallback fail.
    """
    errors: list[str] = []
    for ns in [nameservers, ["8.8.8.8"]] if nameservers is None else [nameservers]:
        try:
            answers = get_resolver(ns).resolve(name, "TXT")
            records: list[str] = []
            for rdata in answers:
                records.append(
                    "".join(part.decode("utf-8", errors="replace") for part in rdata.strings)
                )
            return records
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.Timeout:
            errors.append(f"timeout via {ns or 'system resolver'}")
        except dns.resolver.NoNameservers:
            errors.append(f"no nameservers via {ns or 'system resolver'}")
        except dns.exception.DNSException as exc:
            errors.append(f"error via {ns or 'system resolver'}: {exc}")

    raise DnsError(f"DNS lookup failed for {name}: {'; '.join(errors)}")


def find_spf_records(domain: str, nameservers: list[str] | None = None) -> list[str]:
    """Return SPF records found at *domain*."""
    return [r for r in resolve_txt(domain, nameservers) if r.startswith("v=spf1")]


def find_dmarc_record(domain: str, nameservers: list[str] | None = None) -> tuple[str, str] | None:
    """Return the DMARC record and the name it was found at, if any.

    Looks for ``_dmarc.<domain>`` first, then falls back to the organizational
    domain. This mirrors DMARC inheritance behaviour.
    """
    candidates = _dmarc_candidates(domain)
    for name in candidates:
        for record in resolve_txt(name, nameservers):
            if record.startswith("v=DMARC1"):
                return record, name
    return None


def _dmarc_candidates(domain: str) -> list[str]:
    """Generate DMARC lookup names for *domain* and its organizational parents."""
    labels = domain.lower().split(".")
    candidates = [f"_dmarc.{domain}"]
    for i in range(1, len(labels) - 1):
        parent = ".".join(labels[i:])
        candidates.append(f"_dmarc.{parent}")
    return candidates


def is_apex(domain: str) -> bool:
    """Heuristic: treat *domain* as an apex if it has exactly two labels."""
    return len(domain.split(".")) == 2


def org_domain(domain: str) -> str:
    """Return the organizational domain (last two labels)."""
    labels = domain.lower().split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return domain


class DnsError(Exception):
    """Raised when a DNS lookup fails for a reason other than NXDOMAIN/NoAnswer."""
