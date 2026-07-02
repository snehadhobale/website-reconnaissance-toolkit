"""
domain_info.py
Retrieves WHOIS registration data for a target domain.
"""

import whois
from datetime import datetime


def _fmt(value):
    """Normalize whois values (lists, datetimes) into readable strings."""
    if value is None:
        return "N/A"
    if isinstance(value, list):
        return ", ".join(str(v) for v in value if v)
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def get_domain_info(domain: str) -> dict:
    """
    Fetch WHOIS information for a domain.
    Returns a dict of registration details, or an error message.
    """
    result = {"domain": domain}
    try:
        w = whois.whois(domain)
        result.update({
            "registrar": _fmt(w.registrar),
            "creation_date": _fmt(w.creation_date),
            "expiration_date": _fmt(w.expiration_date),
            "updated_date": _fmt(w.updated_date),
            "name_servers": _fmt(w.name_servers),
            "status": _fmt(w.status),
            "emails": _fmt(w.emails),
            "org": _fmt(getattr(w, "org", None)),
            "country": _fmt(getattr(w, "country", None)),
        })
    except Exception as e:
        result["error"] = f"WHOIS lookup failed: {e}"
    return result
