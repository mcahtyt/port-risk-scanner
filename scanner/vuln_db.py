"""
vuln_db.py
===========
Servis banner'ından çıkarılan ürün/sürüm bilgisini, kamuya açık ve
iyi bilinen CVE kayıtlarından oluşan küçük bir veri tabanıyla
karşılaştırır.

ÖNEMLİ — kapsam ve sınırlar:
  - Bu yalnızca BİLGİLENDİRME amaçlıdır: "bu sürüm, şu CVE ile
    ilişkilendiriliyor, güncellemeniz önerilir" der.
  - Hiçbir istismar (exploit) kodu, PoC veya saldırı adımı içermez
    ve içermeyecektir.
  - Veri tabanı küçük ve kürate edilmiştir (yalnızca yıllardır kamuya
    açık, yüksek etkili, iyi belgelenmiş birkaç örnek); kapsamlı bir
    güvenlik açığı taraması (Nessus/OpenVAS gibi) yerine geçmez.
  - Sürüm karşılaştırması basit noktalı sayı karşılaştırmasıdır,
    dağıtıma özel backport'ları (ör. Debian'ın eski sürüm numarasını
    koruyup içini yamalaması) hesaba katmaz; bu yüzden bulgular
    "olası" olarak değerlendirilmeli, güncel kaynaklardan teyit
    edilmelidir.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class VulnEntry:
    product: str  # küçük harfli ürün anahtarı
    cve: str
    severity: str  # "ORTA" / "YÜKSEK" / "KRİTİK"
    description: str
    remediation: str
    affected_below: Optional[str] = None  # bu sürümden KÜÇÜKSE etkilenir
    affected_equal: Optional[str] = None  # tam olarak bu sürüme eşitse etkilenir (ör. backdoor'lu sürüm)


# Küçük, kürate edilmiş, iyi bilinen ve kamuya açık CVE örnekleri.
# Zamanla genişletilebilir.
KNOWN_VULNS: list[VulnEntry] = [
    VulnEntry(
        product="apache", cve="CVE-2021-41773 / CVE-2021-42013",
        severity="KRİTİK",
        description="Yol gezinme (path traversal) ve bazı yapılandırmalarda uzaktan kod çalıştırma.",
        remediation="Apache HTTP Server'ı 2.4.51 veya üzerine güncelleyin.",
        affected_below="2.4.51",
    ),
    VulnEntry(
        product="nginx", cve="CVE-2021-23017",
        severity="YÜKSEK",
        description="DNS resolver modülünde off-by-one yığın (heap) taşması.",
        remediation="nginx'i 1.20.1 / 1.21.0 veya üzerine güncelleyin.",
        affected_below="1.20.1",
    ),
    VulnEntry(
        product="vsftpd", cve="CVE-2011-2523",
        severity="KRİTİK",
        description="2011'de bulunan, belirli bir sürüme kötü niyetli olarak eklenmiş arka kapı (backdoor).",
        remediation="vsftpd'yi güncel, resmi kaynaklardan indirilen bir sürümle değiştirin.",
        affected_equal="2.3.4",
    ),
    VulnEntry(
        product="proftpd", cve="CVE-2010-4221",
        severity="YÜKSEK",
        description="Belirli bir sürümde yığın tabanlı arabellek taşması (buffer overflow).",
        remediation="ProFTPD'yi güncel bir sürüme yükseltin.",
        affected_equal="1.3.3c",
    ),
    VulnEntry(
        product="microsoft-iis", cve="CVE-2017-7269",
        severity="KRİTİK",
        description="IIS 6.0 WebDAV bileşeninde uzaktan kod çalıştırmaya izin veren taşma açığı.",
        remediation="Bu IIS sürümü desteklenmiyor (EOL); güncel bir sürüme veya başka bir web sunucusuna geçin.",
        affected_below="7.0",
    ),
    VulnEntry(
        product="openssh", cve="CVE-2018-15473",
        severity="ORTA",
        description="Kullanıcı adı numaralandırmaya (user enumeration) izin veren zamanlama farkı açığı.",
        remediation="OpenSSH'ı 7.8 veya üzerine güncelleyin.",
        affected_below="7.8",
    ),
    VulnEntry(
        product="openssl", cve="CVE-2014-0160 (Heartbleed)",
        severity="KRİTİK",
        description="Bellekten hassas verilerin (anahtarlar, oturum bilgileri dahil) okunmasına izin veren açık.",
        remediation="OpenSSL'i 1.0.1g veya üzerine (tercihen 1.1.1+/3.x'e) güncelleyin.",
        affected_below="1.0.1g",
    ),
    VulnEntry(
        product="php", cve="EOL / bilinen çok sayıda açık",
        severity="YÜKSEK",
        description="PHP 7.x serisi resmi destek ve güvenlik güncellemelerini almıyor.",
        remediation="PHP 8.x'in güncel bir sürümüne geçin.",
        affected_below="8.0",
    ),
]


def _parse_version(version: str) -> tuple:
    """'2.4.49', '8.2p1', '1.3.3c' gibi sürüm metinlerinden sayısal parçaları çıkarır."""
    parts = re.findall(r"\d+", version)
    return tuple(int(p) for p in parts) if parts else tuple()


def _version_lt(a: tuple, b: tuple) -> bool:
    """İki sürüm tuple'ını, farklı uzunluktaysa sıfırla doldurup karşılaştırır."""
    length = max(len(a), len(b))
    a_padded = a + (0,) * (length - len(a))
    b_padded = b + (0,) * (length - len(b))
    return a_padded < b_padded


def check_known_vulnerabilities(product: str, version: str) -> list[VulnEntry]:
    """Verilen ürün/sürüm için bilinen CVE eşleşmelerini döndürür."""
    product_key = product.lower()
    version_tuple = _parse_version(version)
    findings: list[VulnEntry] = []

    for entry in KNOWN_VULNS:
        if entry.product != product_key:
            continue
        if entry.affected_equal is not None and version.strip() == entry.affected_equal:
            findings.append(entry)
        elif entry.affected_below is not None and version_tuple:
            if _version_lt(version_tuple, _parse_version(entry.affected_below)):
                findings.append(entry)

    return findings
