"""
http_checks.py
===============
Web sunucusunun HTTP güvenlik başlıklarını ve temel yapılandırmasını
pasif biçimde (normal bir tarayıcının yaptığı gibi tek bir GET isteği
atarak) denetler. Hiçbir saldırı/istismar payload'ı göndermez.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

import requests

# Kontrol edilen temel güvenlik başlıkları ve kısa açıklamaları.
SECURITY_HEADERS: dict[str, str] = {
    "Strict-Transport-Security": "Tarayıcıya her zaman HTTPS kullanmasını bildirir (HSTS).",
    "Content-Security-Policy": "XSS ve veri enjeksiyonu riskini azaltan kaynak kısıtlama politikası.",
    "X-Content-Type-Options": "MIME türü algılama (sniffing) saldırılarını engeller.",
    "X-Frame-Options": "Sayfanın başka bir sitede iframe içine alınmasını (clickjacking) engeller.",
    "Referrer-Policy": "Referrer bilgisinin başka sitelere ne kadar sızacağını sınırlar.",
    "Permissions-Policy": "Kamera, konum gibi tarayıcı özelliklerine erişimi kısıtlar.",
}


@dataclass
class HttpCheckResult:
    url: str
    status_code: Optional[int] = None
    server_header: Optional[str] = None
    powered_by_header: Optional[str] = None
    missing_security_headers: list[str] = field(default_factory=list)
    redirects_to_https: Optional[bool] = None
    final_url: Optional[str] = None
    error: Optional[str] = None


def check_http(host: str, timeout: float = 5.0) -> list[HttpCheckResult]:
    """Hedefi hem http:// hem https:// üzerinden kontrol eder."""
    results: list[HttpCheckResult] = []
    for scheme in ("http", "https"):
        url = f"{scheme}://{host}"
        try:
            resp = requests.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                headers={"User-Agent": "WebSecurityScanner/1.0 (passive-security-check)"},
            )
            missing = [h for h in SECURITY_HEADERS if h not in resp.headers]
            result = HttpCheckResult(
                url=url,
                status_code=resp.status_code,
                server_header=resp.headers.get("Server"),
                powered_by_header=resp.headers.get("X-Powered-By"),
                missing_security_headers=missing,
                redirects_to_https=(resp.url.startswith("https://") if scheme == "http" else None),
                final_url=resp.url,
            )
        except requests.RequestException as exc:
            result = HttpCheckResult(url=url, error=str(exc))
        results.append(result)
    return results
