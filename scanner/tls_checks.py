"""
tls_checks.py
==============
TLS/SSL el sıkışması üzerinden sertifika ve protokol sürümü hakkında
pasif bilgi toplama. Standart bir istemcinin yaptığı normal TLS el
sıkışmasından fazlasını yapmaz; hiçbir zafiyeti istismar etmez.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


@dataclass
class TlsCheckResult:
    host: str
    port: int
    tls_version: Optional[str] = None
    cert_subject: Optional[str] = None
    cert_issuer: Optional[str] = None
    not_after: Optional[str] = None
    days_to_expiry: Optional[int] = None
    is_expired: Optional[bool] = None
    is_weak_protocol: Optional[bool] = None
    error: Optional[str] = None


def check_tls(host: str, port: int = 443, timeout: float = 5.0) -> TlsCheckResult:
    """Hedefe TLS bağlantısı kurup sertifika/protokol bilgisini okur."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert() or {}
                version = tls_sock.version()

                not_after_raw = cert.get("notAfter")
                days_left = None
                if not_after_raw:
                    not_after_dt = datetime.strptime(
                        not_after_raw, "%b %d %H:%M:%S %Y %Z"
                    ).replace(tzinfo=timezone.utc)
                    days_left = (not_after_dt - datetime.now(timezone.utc)).days

                subject = dict(x[0] for x in cert.get("subject", []))
                issuer = dict(x[0] for x in cert.get("issuer", []))

                return TlsCheckResult(
                    host=host,
                    port=port,
                    tls_version=version,
                    cert_subject=subject.get("commonName"),
                    cert_issuer=issuer.get("commonName") or issuer.get("organizationName"),
                    not_after=not_after_raw,
                    days_to_expiry=days_left,
                    is_expired=(days_left is not None and days_left < 0),
                    is_weak_protocol=(version in WEAK_PROTOCOLS),
                )
    except Exception as exc:  # Raporlayabilmek için geniş yakalıyoruz.
        return TlsCheckResult(host=host, port=port, error=str(exc))
