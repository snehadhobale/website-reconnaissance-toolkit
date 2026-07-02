"""
subdomain_enum.py
Enumerates subdomains using:
  1. Certificate Transparency logs (crt.sh) - passive, no scanning involved
  2. A small built-in wordlist resolved via DNS - active but lightweight
"""

import socket
import requests

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2",
    "cpanel", "whm", "autodiscover", "api", "dev", "test", "staging",
    "admin", "portal", "vpn", "blog", "shop", "m", "app", "cdn",
    "support", "docs", "status", "git", "beta"
]


def enum_via_crtsh(domain: str) -> set:
    """Query crt.sh certificate transparency logs for known subdomains."""
    subs = set()
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(url, timeout=15)
        if resp.status_code == 200:
            data = resp.json()
            for entry in data:
                name_value = entry.get("name_value", "")
                for line in name_value.split("\n"):
                    line = line.strip().lower()
                    if line.endswith(domain) and "*" not in line:
                        subs.add(line)
    except Exception:
        pass  # crt.sh can be flaky/rate-limited; fail silently and fall back to wordlist
    return subs


def enum_via_wordlist(domain: str) -> set:
    """Resolve a small list of common subdomain prefixes via DNS."""
    found = set()
    for sub in COMMON_SUBDOMAINS:
        candidate = f"{sub}.{domain}"
        try:
            socket.gethostbyname(candidate)
            found.add(candidate)
        except socket.error:
            continue
    return found


def enumerate_subdomains(domain: str) -> list:
    """
    Combine passive (crt.sh) and active (wordlist DNS resolution) enumeration.
    Returns a sorted list of unique subdomains found.
    """
    results = set()
    results |= enum_via_crtsh(domain)
    results |= enum_via_wordlist(domain)
    return sorted(results)
