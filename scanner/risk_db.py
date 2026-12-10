"""
risk_db.py
============
Bilinen portlar için risk sınıflandırma veri tabanı.

Bu veri tabanı, port taramasında tespit edilen açık portların genel
olarak ne kadar riskli kabul edildiğine dair bilgi verir. Buradaki
risk seviyeleri; servisin yaygın kullanım biçimine, geçmişte bu
servisler üzerinden yaşanan bilinen güvenlik olaylarına ve genel
kabul görmüş güvenlik tavsiyelerine dayanır. Gerçek risk; servisin
sürümüne, güncelliğine, yapılandırmasına ve ağ topolojisine göre
değişir — bu yüzden araç yalnızca bir ön değerlendirme sunar, kesin
bir güvenlik denetimi yerine geçmez.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RiskLevel(Enum):
    INFO = "BİLGİ"
    LOW = "DÜŞÜK"
    MEDIUM = "ORTA"
    HIGH = "YÜKSEK"
    CRITICAL = "KRİTİK"


# Risk seviyelerinin sıralı ağırlığı (rapor özetinde sıralama/skor için)
RISK_WEIGHT = {
    RiskLevel.INFO: 0,
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


@dataclass(frozen=True)
class PortInfo:
    port: int
    protocol: str
    service: str
    risk: RiskLevel
    note: str


# En sık karşılaşılan / bilinen riskli portlar.
# Not: Bu liste eksiksiz değildir, zamanla genişletilebilir.
KNOWN_PORTS: dict[int, PortInfo] = {
    21: PortInfo(21, "tcp", "FTP", RiskLevel.HIGH,
                 "Kimlik bilgilerini çoğu zaman düz metin iletir; mümkünse SFTP/FTPS kullanın."),
    22: PortInfo(22, "tcp", "SSH", RiskLevel.LOW,
                 "Genelde güvenlidir; yine de zayıf parolalara ve eski anahtar/algoritma sürümlerine dikkat edin."),
    23: PortInfo(23, "tcp", "Telnet", RiskLevel.CRITICAL,
                 "Trafiği şifrelemez; internete açık olmamalı, SSH ile değiştirilmelidir."),
    25: PortInfo(25, "tcp", "SMTP", RiskLevel.MEDIUM,
                 "Yanlış yapılandırılmışsa açık posta aktarıcısı (open relay) olarak istismar edilebilir."),
    53: PortInfo(53, "tcp/udp", "DNS", RiskLevel.MEDIUM,
                 "Açık (recursive) DNS çözümleyici, DDoS güçlendirme saldırılarında araç olarak kullanılabilir."),
    80: PortInfo(80, "tcp", "HTTP", RiskLevel.LOW,
                 "Trafik şifrelenmez; HTTPS'e otomatik yönlendirme yapılmalıdır."),
    110: PortInfo(110, "tcp", "POP3", RiskLevel.MEDIUM,
                  "Şifrelenmeden kullanılırsa e-posta kimlik bilgileri ağda açık gider."),
    135: PortInfo(135, "tcp", "MSRPC", RiskLevel.HIGH,
                  "Windows RPC uç noktası; internete açık olması önerilmez."),
    139: PortInfo(139, "tcp", "NetBIOS", RiskLevel.HIGH,
                  "Eski Windows dosya/yazıcı paylaşım protokolü; dışarıdan erişime kapatılmalıdır."),
    143: PortInfo(143, "tcp", "IMAP", RiskLevel.MEDIUM,
                  "Şifrelenmeden kullanılırsa e-posta kimlik bilgileri ağda açık gider."),
    161: PortInfo(161, "tcp/udp", "SNMP", RiskLevel.HIGH,
                  "Varsayılan 'public' community string ile cihaz bilgisi sızdırabilir."),
    389: PortInfo(389, "tcp", "LDAP", RiskLevel.HIGH,
                  "Şifrelenmemiş dizin servisi sorguları; LDAPS tercih edilmelidir."),
    443: PortInfo(443, "tcp", "HTTPS", RiskLevel.INFO,
                  "Şifreli kanal; sertifika geçerliliği ve TLS sürümü ayrıca kontrol edilmelidir."),
    445: PortInfo(445, "tcp", "SMB", RiskLevel.CRITICAL,
                  "WannaCry/NotPetya gibi solucanların klasik hedefi; internete asla açık olmamalıdır."),
    1433: PortInfo(1433, "tcp", "Microsoft SQL Server", RiskLevel.HIGH,
                   "Veri tabanı sunucuları doğrudan internete açık olmamalıdır."),
    1521: PortInfo(1521, "tcp", "Oracle Database", RiskLevel.HIGH,
                   "Veri tabanı sunucuları doğrudan internete açık olmamalıdır."),
    2375: PortInfo(2375, "tcp", "Docker API (şifresiz)", RiskLevel.CRITICAL,
                   "Kimlik doğrulaması olmayan Docker API, sunucunun tamamen ele geçirilmesine yol açabilir."),
    3306: PortInfo(3306, "tcp", "MySQL / MariaDB", RiskLevel.HIGH,
                   "Veri tabanı sunucuları doğrudan internete açık olmamalıdır."),
    3389: PortInfo(3389, "tcp", "RDP (Uzak Masaüstü)", RiskLevel.CRITICAL,
                   "Kaba kuvvet (brute-force) ve fidye yazılımı saldırılarında en sık hedeflenen portlardan biri."),
    5432: PortInfo(5432, "tcp", "PostgreSQL", RiskLevel.HIGH,
                   "Veri tabanı sunucuları doğrudan internete açık olmamalıdır."),
    5900: PortInfo(5900, "tcp", "VNC", RiskLevel.CRITICAL,
                   "Çoğunlukla zayıf veya hiç olmayan kimlik doğrulama ile çalıştırılır."),
    6379: PortInfo(6379, "tcp", "Redis (varsayılan, şifresiz)", RiskLevel.CRITICAL,
                   "Varsayılan kurulumda kimlik doğrulama yoktur; internete açık bırakmak çok yüksek risk taşır."),
    8080: PortInfo(8080, "tcp", "HTTP-Alt / Proxy / Yönetim Paneli", RiskLevel.MEDIUM,
                   "Genellikle bir yönetim paneli veya proxy; erişim IP bazlı kısıtlanmalıdır."),
    8443: PortInfo(8443, "tcp", "HTTPS-Alt", RiskLevel.LOW,
                   "Alternatif HTTPS portu; sertifika ve TLS sürümü kontrol edilmelidir."),
    9200: PortInfo(9200, "tcp", "Elasticsearch", RiskLevel.HIGH,
                   "Kimlik doğrulaması olmadan çalıştırılırsa veri sızıntısına yol açabilir."),
    27017: PortInfo(27017, "tcp", "MongoDB", RiskLevel.CRITICAL,
                    "Varsayılan kurulumda kimlik doğrulama yoktur; geçmişte pek çok kitlesel veri sızıntısına neden oldu."),
}


def get_port_info(port: int) -> PortInfo:
    """Verilen port için bilgi döndürür; bilinmiyorsa genel bir INFO kaydı üretir."""
    if port in KNOWN_PORTS:
        return KNOWN_PORTS[port]
    return PortInfo(
        port=port,
        protocol="tcp",
        service="Bilinmeyen servis",
        risk=RiskLevel.INFO,
        note="Bu port için bilinen bir risk kaydı yok; servisi manuel olarak tanımlayıp değerlendirin.",
    )
