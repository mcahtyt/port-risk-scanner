"""
origin_ip.py
=============
Bir sitenin CDN/WAF (ör. Cloudflare, Akamai, Fastly, Sucuri) arkasında
olup olmadığını tahmin eder ve alt alan adlarından yola çıkarak
"gerçek sunucu (origin) olabilir" adayları işaretler.

Bu modül YALNIZCA pasif/bilgilendirici karşılaştırma yapar:
  - Hedefin IP'sinin sahibi organizasyonu (ASN/örgüt adı) sorgular,
  - Bu bilgiyi bilinen CDN sağlayıcı adlarıyla karşılaştırır,
  - Alt alan adı taramasında bulunan ve ana IP'den FARKLI olan
    IP'leri "aday" olarak listeler.

Hiçbir WAF/CDN atlatma saldırısı, aktif istismar ya da sahte başlık
(header spoofing) ile erişim denemesi YAPMAZ. Bulunan adaylar yalnızca
ileride (yetkiniz varsa) ayrıca incelenebilecek ipuçlarıdır.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from typing import Optional

import requests

from .subdomain_enum import SubdomainResult

# Organizasyon/ASN adında aranacak bilinen CDN/WAF sağlayıcı anahtar kelimeleri.
CDN_KEYWORDS: list[str] = [
    "cloudflare", "akamai", "fastly", "incapsula", "imperva", "sucuri",
    "cloudfront", "amazon", "microsoft", "azure", "google", "stackpath",
    "edgecast", "fortinet", "limelight", "cachefly", "section.io",
]


@dataclass
class OriginIpResult:
    domain: str
    main_ip: Optional[str] = None
    main_ip_org: Optional[str] = None
    is_behind_cdn: Optional[bool] = None
    cdn_name_guess: Optional[str] = None
    candidate_origin_ips: list[tuple[str, str]] = field(default_factory=list)  # (subdomain, ip)
    note: str = ""
    error: Optional[str] = None


def _ip_org_lookup(ip: str, timeout: float = 5.0) -> Optional[str]:
    """ipinfo.io üzerinden IP'nin sahibi organizasyon/ASN bilgisini sorgular.

    Ücretsiz, anahtar gerektirmeyen bir servistir; ağ erişimi yoksa
    veya servis yanıt vermezse None döner.
    """
    try:
        resp = requests.get(
            f"https://ipinfo.io/{ip}/json",
            timeout=timeout,
            headers={"User-Agent": "WebSecurityScanner/1.0 (passive-recon)"},
        )
        if resp.ok:
            return resp.json().get("org")
    except Exception:
        pass
    return None


def detect_cdn(domain: str, timeout: float = 5.0) -> OriginIpResult:
    """Ana alan adının IP'sini çözer ve bilinen bir CDN/WAF imzasıyla eşleşip eşleşmediğine bakar."""
    try:
        main_ip = socket.gethostbyname(domain)
    except socket.gaierror as exc:
        return OriginIpResult(domain=domain, error=f"Alan adı çözümlenemedi: {exc}")

    org = _ip_org_lookup(main_ip, timeout=timeout)
    cdn_guess = None
    if org:
        org_lower = org.lower()
        for keyword in CDN_KEYWORDS:
            if keyword in org_lower:
                cdn_guess = keyword
                break
    is_behind_cdn = cdn_guess is not None

    note = (
        "Site muhtemelen bir CDN/WAF arkasında; bu IP gerçek sunucu olmayabilir."
        if is_behind_cdn
        else "Bilinen bir CDN/WAF imzası tespit edilmedi; bu muhtemelen gerçek sunucu IP'si "
             "(yine de teyit için IP sahibi bilgisini kontrol edin)."
    )

    return OriginIpResult(
        domain=domain,
        main_ip=main_ip,
        main_ip_org=org,
        is_behind_cdn=is_behind_cdn,
        cdn_name_guess=cdn_guess,
        note=note,
    )


def find_origin_candidates(
    main_ip: Optional[str], subdomain_results: list[SubdomainResult]
) -> list[tuple[str, str]]:
    """Alt alan adlarından, ana IP'den farklı IP'ye sahip olanları aday olarak işaretler.

    Mantık: Birçok sitede CDN yalnızca ana alan adını (www, @ kaydı) korur;
    mail, cpanel, direct, ftp gibi daha az dikkat edilen alt alan adları
    doğrudan gerçek sunucuya işaret edebilir. Bu kesin bir kanıt değildir,
    yalnızca manuel incelemeye değer bir ipucudur.
    """
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    for sub in subdomain_results:
        for ip in sub.ip_addresses:
            if ip == main_ip or ip in seen:
                continue
            seen.add(ip)
            candidates.append((sub.subdomain, ip))
    return candidates
