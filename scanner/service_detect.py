"""
service_detect.py
===================
Banner ve HTTP başlıklarından ürün adı ve sürüm numarasını çıkarır.
Yalnızca metin ayrıştırma (regex) yapar; ağa herhangi bir ek istek
göndermez.
"""

from __future__ import annotations

import re
from typing import Optional

# (regex deseni, ürün anahtarı) listesi. Sıra önemlidir: daha özgül
# desenler önce denenir.
_SERVICE_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"vsFTPd\s+(?P<version>[\d.]+)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD\s+(?P<version>[\d.]+\w*)", re.I), "proftpd"),
    (re.compile(r"Apache/(?P<version>[\d.]+)", re.I), "apache"),
    (re.compile(r"nginx/(?P<version>[\d.]+)", re.I), "nginx"),
    (re.compile(r"Microsoft-IIS/(?P<version>[\d.]+)", re.I), "microsoft-iis"),
    (re.compile(r"OpenSSH[_/](?P<version>[\d.]+\w*)", re.I), "openssh"),
    (re.compile(r"OpenSSL/(?P<version>[\d.]+\w*)", re.I), "openssl"),
    (re.compile(r"PHP/(?P<version>[\d.]+)", re.I), "php"),
    (re.compile(r"MySQL[ /](?P<version>[\d.]+)", re.I), "mysql"),
]


def detect_service(text: Optional[str]) -> Optional[tuple[str, str]]:
    """Verilen metinden (banner, Server/X-Powered-By başlığı) ürün ve sürümü çıkarır.

    Eşleşme yoksa None döner.
    """
    if not text:
        return None
    for pattern, product in _SERVICE_PATTERNS:
        match = pattern.search(text)
        if match:
            return product, match.group("version")
    return None
