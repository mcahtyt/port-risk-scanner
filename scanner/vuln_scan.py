"""
vuln_scan.py
=============
Port tarama ve HTTP kontrol sonuçlarından toplanan banner/başlık
metinlerini servis/sürüm tespiti (service_detect) ve bilinen CVE
veri tabanı (vuln_db) ile birleştiren orkestrasyon katmanı.

Yalnızca zaten toplanmış olan pasif verileri (banner, Server/
X-Powered-By başlığı) analiz eder; ek bir ağ isteği göndermez.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .http_checks import HttpCheckResult
from .port_scanner import ScanResult
from .risk_db import get_port_info
from .service_detect import detect_service
from .vuln_db import VulnEntry, check_known_vulnerabilities


@dataclass
class VulnFinding:
    source: str
    product: str
    version: str
    vulns: list[VulnEntry] = field(default_factory=list)


def scan_for_known_vulnerabilities(
    port_results: list[ScanResult],
    http_results: list[HttpCheckResult],
) -> list[VulnFinding]:
    """Açık port banner'larından ve HTTP başlıklarından ürün/sürüm çıkarıp
    bilinen CVE kayıtlarıyla eşleştirir.

    Eşleşme olmasa bile tespit edilen her servis bir VulnFinding olarak
    döner (vulns listesi boş kalır); böylece rapor "sürüm tespit edildi,
    bilinen bir açık yok" bilgisini de gösterebilir.
    """
    findings: list[VulnFinding] = []

    for r in port_results:
        if not r.is_open or not r.banner:
            continue
        detected = detect_service(r.banner)
        if not detected:
            continue
        product, version = detected
        info = get_port_info(r.port)
        source = f"Port {r.port} ({info.service}) banner"
        vulns = check_known_vulnerabilities(product, version)
        findings.append(VulnFinding(source=source, product=product, version=version, vulns=vulns))

    for res in http_results:
        if res.error:
            continue
        for header_name, header_value in (
            ("Server", res.server_header),
            ("X-Powered-By", res.powered_by_header),
        ):
            if not header_value:
                continue
            detected = detect_service(header_value)
            if not detected:
                continue
            product, version = detected
            source = f"{res.url} — {header_name} başlığı"
            vulns = check_known_vulnerabilities(product, version)
            findings.append(VulnFinding(source=source, product=product, version=version, vulns=vulns))

    return findings
