"""
dns_records.py
Queries common DNS record types for a target domain.
"""

import dns.resolver

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]


def get_dns_records(domain: str) -> dict:
    """
    Query A, AAAA, MX, NS, TXT, CNAME, and SOA records for the domain.
    Returns a dict keyed by record type -> list of record strings.
    """
    records = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [rdata.to_text() for rdata in answers]
        except dns.resolver.NoAnswer:
            records[rtype] = []
        except dns.resolver.NXDOMAIN:
            records[rtype] = ["Domain does not exist"]
            break
        except Exception as e:
            records[rtype] = [f"Error: {e}"]

    return records
