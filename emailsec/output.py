"""Minimal text output formatter."""

from __future__ import annotations

from emailsec import dns
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Sequence


def _status(present: bool) -> str:
    return "Present" if present else "Not Present"


def render(domain: str, results: Sequence[tuple[str, str, bool]]) -> str:
    """Render a minimal presence report.

    *results* is a sequence of (label, source_or_none, present).
    """
    lines: list[str] = []
    lines.append(f"Domain: {domain}")
    lines.append("")

    for label, source, present in results:
        line = f"{label}: {_status(present)}"
        if source and source != f"_dmarc.{domain}" and "SPF" not in label:
            line += f" (via {source})"
        lines.append(line)

    lines.append("")
    lines.append("Notes:")
    lines.append("- Cross verify whether this domain is actually used to send email.")
    if not dns.is_apex(domain):
        lines.append(
            "- Subdomain SPF/DMARC absence is not always a finding; confirm the subdomain sends mail."
        )
        lines.append(
            "- DMARC may be inherited from the organizational domain if no _dmarc.<subdomain> record exists."
        )
    lines.append(
        "- If SPF or DMARC is missing, validate whether spoofing/abuse is practical for this domain."
    )

    return "\n".join(lines)
