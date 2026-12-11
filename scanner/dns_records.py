"""
dns_records.py
================
Bir alan adının DNS kayıtlarını sorgular (A, AAAA, MX, NS, TXT, SOA,
CNAME). Tamamen pasiftir: herkese açık DNS sunucularına standart
sorgular gönderir, hedef sunucuya hiç dokunmaz.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

try:
    import dns.exception
    import dns.resolver
    _HAS_DNSPYTHON = True
except ImportError:  # dnspython kurulu değilse zarifçe devre dışı kal
    _HAS_DNSPYTHON = False

RECORD_TYPES: list[str] = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME"]


@dataclass
class DnsLookupResult:
    domain: str
    records: dict[str, list[str]] = field(default_factory=dict)
    error: Optional[str] = None


def lookup_dns_records(domain: str, timeout: float = 5.0) -> DnsLookupResult:
    """Verilen alan adı için yaygın DNS kayıt türlerini sorgular."""
    if not _HAS_DNSPYTHON:
        return DnsLookupResult(
            domain=domain,
            error="dnspython kurulu değil. Kurmak için: pip install dnspython",
        )

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    records: dict[str, list[str]] = {}
    for record_type in RECORD_TYPES:
        try:
            answer = resolver.resolve(domain, record_type)
            records[record_type] = [item.to_text() for item in answer]
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            continue
        except Exception:
            continue

    return DnsLookupResult(domain=domain, records=records)
