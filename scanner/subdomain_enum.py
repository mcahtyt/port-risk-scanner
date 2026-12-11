"""
subdomain_enum.py
===================
Alt alan adı (subdomain) keşfi.

İki pasif yöntem kullanır:
  1. Yaygın isimler listesiyle DNS sorgusu (ör. mail.example.com var mı?)
  2. Certificate Transparency (crt.sh) üzerinden geçmişte yayınlanmış
     SSL sertifikalarında geçen alan adlarını arama.

Her iki yöntem de yalnızca herkese açık, pasif veri kaynaklarını
kullanır: kimlik doğrulama denemesi, brute-force saldırısı veya
hedef sunucuya doğrudan bir istek YOKTUR (DNS sorguları hedefin
kendisine değil, DNS sunucularına gider).
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

import requests

# Sık karşılaşılan alt alan adı önekleri.
COMMON_SUBDOMAINS: list[str] = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "ftp", "sftp",
    "admin", "administrator", "api", "app", "dev", "development",
    "staging", "test", "demo", "beta", "portal", "vpn", "remote",
    "direct", "origin", "origin-www", "cpanel", "whm", "autodiscover",
    "ns1", "ns2", "mx", "blog", "shop", "store", "cdn", "static",
    "assets", "img", "media", "mobile", "m", "git", "gitlab", "jenkins",
    "grafana", "kibana", "monitor", "status", "docs", "help", "support",
    "old", "backup", "db", "sql", "dashboard", "secure", "login", "sso",
    "internal", "intranet", "server", "host", "panel", "my", "account",
]


@dataclass
class SubdomainResult:
    subdomain: str
    ip_addresses: list[str] = field(default_factory=list)
    source: str = "dns"  # "dns" veya "crt.sh"


def _resolve(fqdn: str) -> list[str]:
    try:
        infos = socket.getaddrinfo(fqdn, None)
        return sorted({info[4][0] for info in infos})
    except socket.gaierror:
        return []


def brute_force_subdomains(domain: str, workers: int = 30, wordlist: list[str] | None = None) -> list[SubdomainResult]:
    """Yaygın isimler listesiyle DNS üzerinden alt alan adı dener."""
    words = wordlist if wordlist is not None else COMMON_SUBDOMAINS
    results: list[SubdomainResult] = []

    def _check(sub: str) -> SubdomainResult | None:
        fqdn = f"{sub}.{domain}"
        ips = _resolve(fqdn)
        return SubdomainResult(subdomain=fqdn, ip_addresses=ips, source="dns") if ips else None

    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = [executor.submit(_check, s) for s in words]
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)

    return sorted(results, key=lambda r: r.subdomain)


def crtsh_subdomains(domain: str, timeout: float = 10.0) -> list[str]:
    """crt.sh Certificate Transparency log araması (pasif, herkese açık veri).

    Ağ erişimi yoksa veya crt.sh yanıt vermezse sessizce boş liste döner;
    bu özellik tamamen isteğe bağlı bir zenginleştirmedir.
    """
    try:
        resp = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=timeout,
            headers={"User-Agent": "WebSecurityScanner/1.0 (passive-recon)"},
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception:
        return []

    names: set[str] = set()
    for entry in data:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lower()
            if name and "*" not in name and (name == domain or name.endswith("." + domain)):
                names.add(name)
    return sorted(names)


def enumerate_subdomains(domain: str, workers: int = 30, use_crtsh: bool = True) -> list[SubdomainResult]:
    """DNS brute-force ve (isteğe bağlı) crt.sh sonuçlarını birleştirir."""
    found_by_fqdn: dict[str, SubdomainResult] = {
        r.subdomain: r for r in brute_force_subdomains(domain, workers=workers)
    }

    if use_crtsh:
        for fqdn in crtsh_subdomains(domain):
            if fqdn in found_by_fqdn:
                continue
            ips = _resolve(fqdn)
            found_by_fqdn[fqdn] = SubdomainResult(subdomain=fqdn, ip_addresses=ips, source="crt.sh")

    return sorted(found_by_fqdn.values(), key=lambda r: r.subdomain)
