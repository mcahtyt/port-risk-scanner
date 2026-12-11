"""
report.py
==========
Tarama sonuçlarını okunabilir, renkli bir konsol raporu olarak
sunar ve isteğe bağlı olarak JSON formatında dışa aktarır.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Optional

from .dns_records import DnsLookupResult
from .http_checks import HttpCheckResult
from .origin_ip import OriginIpResult
from .port_scanner import ScanResult
from .risk_db import RiskLevel, RISK_WEIGHT, get_port_info
from .subdomain_enum import SubdomainResult
from .tls_checks import TlsCheckResult
from .vuln_scan import VulnFinding

RESET = "\033[0m"
BOLD = "\033[1m"
COLORS = {
    RiskLevel.INFO: "\033[36m",              # camgöbeği
    RiskLevel.LOW: "\033[32m",                # yeşil
    RiskLevel.MEDIUM: "\033[33m",             # sarı
    RiskLevel.HIGH: "\033[31m",               # kırmızı
    RiskLevel.CRITICAL: "\033[97;41m",        # beyaz yazı / kırmızı zemin
}

# VulnEntry.severity metnini (örn. "YÜKSEK") RiskLevel'e eşlemek için.
SEVERITY_TO_RISK = {level.value: level for level in RiskLevel}


def _colorize(text: str, risk: RiskLevel) -> str:
    return f"{COLORS.get(risk, '')}{text}{RESET}"


def _risk_summary(open_ports: list[ScanResult]) -> dict[RiskLevel, int]:
    summary: dict[RiskLevel, int] = {level: 0 for level in RiskLevel}
    for r in open_ports:
        summary[get_port_info(r.port).risk] += 1
    return summary


class _SectionCounter:
    """Rapor bölümlerini numaralandırmak için basit sayaç."""

    def __init__(self) -> None:
        self.n = 0

    def next(self, title: str) -> str:
        self.n += 1
        return f"\n[{self.n}] {title}"


def _print_open_ports(section: _SectionCounter, open_ports: list[ScanResult]) -> None:
    print(section.next("AÇIK PORTLAR (risk sırasına göre)"))
    if not open_ports:
        print("  Açık port bulunamadı.")
        return
    for r in open_ports:
        info = get_port_info(r.port)
        line = f"  Port {r.port:<6} {info.service:<32} Risk: {info.risk.value}"
        print(_colorize(line, info.risk))
        print(f"      -> {info.note}")
        if r.banner:
            print(f"      Banner: {r.banner}")


def _print_vuln_findings(section: _SectionCounter, vuln_findings: list[VulnFinding]) -> None:
    print(section.next("SERVİS/SÜRÜM TESPİTİ VE BİLİNEN ZAFİYET EŞLEŞMELERİ"))
    if not vuln_findings:
        print("  Banner/başlıklardan tanınabilir bir servis sürümü tespit edilmedi.")
        return
    for finding in vuln_findings:
        print(f"  {finding.source}: {finding.product} {finding.version}")
        if not finding.vulns:
            print("      Bilinen veri tabanımızda bu sürüm için kayıtlı bir açık yok.")
            continue
        for vuln in finding.vulns:
            risk = SEVERITY_TO_RISK.get(vuln.severity, RiskLevel.MEDIUM)
            print(_colorize(f"      [{vuln.severity}] {vuln.cve}", risk))
            print(f"          {vuln.description}")
            print(f"          Öneri: {vuln.remediation}")
    print("  Not: Bu eşleştirme sürüm numarasına dayanır; dağıtımlar (Debian/Ubuntu vb.)")
    print("  genelde eski sürüm numarasını koruyup arka planda yama uygular (backport).")
    print("  Kesin teyit için resmi değişiklik kayıtlarını (changelog) kontrol edin.")


def _print_http_section(section: _SectionCounter, http_results: list[HttpCheckResult]) -> None:
    print(section.next("HTTP GÜVENLİK BAŞLIKLARI"))
    for res in http_results:
        if res.error:
            print(f"  {res.url}: erişilemedi ({res.error})")
            continue
        extra = f"  Server: {res.server_header}" if res.server_header else ""
        print(f"  {res.url}  [HTTP {res.status_code}]{extra}")
        if res.powered_by_header:
            print(f"      UYARI: X-Powered-By başlığı sunucu/teknoloji bilgisini ifşa ediyor: {res.powered_by_header}")
        if res.redirects_to_https is False:
            print(_colorize("      UYARI: HTTP isteği HTTPS'e yönlendirilmiyor.", RiskLevel.HIGH))
        if res.missing_security_headers:
            print(f"      Eksik güvenlik başlıkları: {', '.join(res.missing_security_headers)}")
        else:
            print("      Temel güvenlik başlıklarının tümü mevcut.")


def _print_tls_section(section: _SectionCounter, tls_result: Optional[TlsCheckResult]) -> None:
    print(section.next("TLS / SERTİFİKA KONTROLÜ"))
    if tls_result is None:
        print("  443 portu kapalı ya da taranmadığı için TLS kontrolü yapılmadı.")
    elif tls_result.error:
        print(f"  TLS bağlantısı kurulamadı: {tls_result.error}")
    else:
        proto_warn = "  (ZAYIF/ESKİ PROTOKOL)" if tls_result.is_weak_protocol else ""
        print(f"  Protokol sürümü : {tls_result.tls_version}{proto_warn}")
        print(f"  Sertifika sahibi: {tls_result.cert_subject}")
        print(f"  Veren kurum     : {tls_result.cert_issuer}")
        if tls_result.is_expired:
            print(_colorize(f"  Son kullanma    : {tls_result.not_after}  (SÜRESİ DOLMUŞ!)", RiskLevel.CRITICAL))
        else:
            print(f"  Son kullanma    : {tls_result.not_after}  ({tls_result.days_to_expiry} gün kaldı)")


def _print_dns_section(section: _SectionCounter, dns_result: Optional[DnsLookupResult]) -> None:
    if dns_result is None:
        return
    print(section.next(f"DNS KAYITLARI — {dns_result.domain}"))
    if dns_result.error:
        print(f"  DNS sorgusu yapılamadı: {dns_result.error}")
        return
    if not dns_result.records:
        print("  Herhangi bir kayıt bulunamadı.")
        return
    for record_type, values in dns_result.records.items():
        print(f"  {record_type:<6}: {', '.join(values)}")


def _print_subdomain_section(section: _SectionCounter, subdomain_results: Optional[list[SubdomainResult]]) -> None:
    if subdomain_results is None:
        return
    print(section.next("ALT ALAN ADI (SUBDOMAIN) KEŞFİ"))
    if not subdomain_results:
        print("  Yaygın isim listesi ve sertifika şeffaflığı kayıtlarında eşleşme bulunamadı.")
        return
    for r in subdomain_results:
        ips = ", ".join(r.ip_addresses) if r.ip_addresses else "çözümlenemedi"
        print(f"  {r.subdomain:<35} -> {ips}   [{r.source}]")
    print(f"  Toplam {len(subdomain_results)} alt alan adı bulundu.")


def _print_origin_section(
    section: _SectionCounter,
    origin_result: Optional[OriginIpResult],
    origin_candidates: Optional[list[tuple[str, str]]],
) -> None:
    if origin_result is None:
        return
    print(section.next("ORIGIN IP / CDN TESPİTİ"))
    if origin_result.error:
        print(f"  Tespit yapılamadı: {origin_result.error}")
        return
    print(f"  Ana IP          : {origin_result.main_ip}")
    print(f"  IP sahibi (org) : {origin_result.main_ip_org or 'bilinmiyor (sorgulanamadı)'}")
    cdn_text = "Evet" if origin_result.is_behind_cdn else "Hayır / tespit edilemedi"
    print(f"  CDN/WAF arkasında: {cdn_text}" + (f"  (olası: {origin_result.cdn_name_guess})" if origin_result.cdn_name_guess else ""))
    print(f"  Not: {origin_result.note}")

    if origin_candidates:
        print("\n  Olası origin (gerçek sunucu) adayları — alt alan adlarından türetildi:")
        for subdomain, ip in origin_candidates:
            print(f"    {subdomain:<35} -> {ip}")
        print(_colorize(
            "  UYARI: Bu adresler yalnızca birer ipucudur, kesin değildir. Ana hedef "
            "dışındaki bu IP'ler farklı bir sağlayıcıya veya üçüncü bir tarafa ait olabilir — "
            "ek test yapmadan önce bu adreslerin de sahibi olduğunuzu/yetkiniz olduğunu doğrulayın.",
            RiskLevel.HIGH,
        ))
    elif origin_result.main_ip:
        print("  Alt alan adı taramasında ana IP'den farklı bir aday bulunamadı.")


def _print_origin_candidate_scans(
    section: _SectionCounter,
    origin_candidate_scans: Optional[dict[str, list[ScanResult]]],
) -> None:
    if not origin_candidate_scans:
        return
    print(section.next("ADAY ORIGIN IP'LERİNDE PORT TARAMASI"))
    print(_colorize(
        "  UYARI: Aşağıdaki IP'ler ana hedeften farklıdır; yalnızca yetkiniz olduğunu "
        "doğruladığınız adresler için bu sonuçları değerlendirin.",
        RiskLevel.HIGH,
    ))
    for ip, results in origin_candidate_scans.items():
        open_ports = [r for r in results if r.is_open]
        print(f"\n  IP: {ip}  — Açık port: {len(open_ports)} / Taranan: {len(results)}")
        for r in open_ports:
            info = get_port_info(r.port)
            line = f"    Port {r.port:<6} {info.service:<32} Risk: {info.risk.value}"
            print(_colorize(line, info.risk))
            if r.banner:
                print(f"        Banner: {r.banner}")


def print_console_report(
    target: str,
    port_results: list[ScanResult],
    http_results: list[HttpCheckResult],
    tls_result: Optional[TlsCheckResult],
    vuln_findings: Optional[list[VulnFinding]] = None,
    dns_result: Optional[DnsLookupResult] = None,
    subdomain_results: Optional[list[SubdomainResult]] = None,
    origin_result: Optional[OriginIpResult] = None,
    origin_candidates: Optional[list[tuple[str, str]]] = None,
    origin_candidate_scans: Optional[dict[str, list[ScanResult]]] = None,
) -> None:
    open_ports = sorted(
        (r for r in port_results if r.is_open),
        key=lambda r: RISK_WEIGHT[get_port_info(r.port).risk],
        reverse=True,
    )

    print("=" * 72)
    print(f" {BOLD}GÜVENLİK TARAMA RAPORU{RESET} — {target}")
    print(f" Tarih: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print("=" * 72)

    summary = _risk_summary(open_ports)
    summary_line = "  ".join(
        f"{level.value}: {summary[level]}"
        for level in (RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.INFO)
    )
    print(f"\nÖzet — Açık port: {len(open_ports)} / Taranan: {len(port_results)}")
    print(f"  {summary_line}")

    section = _SectionCounter()
    _print_dns_section(section, dns_result)
    _print_open_ports(section, open_ports)
    _print_vuln_findings(section, vuln_findings or [])
    _print_http_section(section, http_results)
    _print_tls_section(section, tls_result)
    _print_subdomain_section(section, subdomain_results)
    _print_origin_section(section, origin_result, origin_candidates)
    _print_origin_candidate_scans(section, origin_candidate_scans)

    print("\n" + "=" * 72)
    print(" Not: Bu rapor yalnızca bilgilendirme/ön değerlendirme amaçlıdır,")
    print(" profesyonel bir güvenlik denetiminin yerini tutmaz. Yalnızca")
    print(" sahibi olduğunuz veya yazılı test izni aldığınız sistemlerde kullanın.")
    print("=" * 72)


def export_json_report(
    target: str,
    port_results: list[ScanResult],
    http_results: list[HttpCheckResult],
    tls_result: Optional[TlsCheckResult],
    output_path: str,
    vuln_findings: Optional[list[VulnFinding]] = None,
    dns_result: Optional[DnsLookupResult] = None,
    subdomain_results: Optional[list[SubdomainResult]] = None,
    origin_result: Optional[OriginIpResult] = None,
    origin_candidates: Optional[list[tuple[str, str]]] = None,
    origin_candidate_scans: Optional[dict[str, list[ScanResult]]] = None,
) -> None:
    """Rapor verisini makine tarafından okunabilir JSON formatında kaydeder."""
    data = {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "open_ports": [
            {
                **asdict(r),
                "service": get_port_info(r.port).service,
                "risk": get_port_info(r.port).risk.value,
                "note": get_port_info(r.port).note,
            }
            for r in port_results
            if r.is_open
        ],
        "scanned_port_count": len(port_results),
        "http_checks": [asdict(r) for r in http_results],
        "tls_check": asdict(tls_result) if tls_result else None,
        "vulnerability_findings": [asdict(f) for f in (vuln_findings or [])],
        "dns_records": asdict(dns_result) if dns_result else None,
        "subdomains": [asdict(s) for s in (subdomain_results or [])] if subdomain_results is not None else None,
        "origin_ip": asdict(origin_result) if origin_result else None,
        "origin_candidates": (
            [{"subdomain": s, "ip": ip} for s, ip in origin_candidates] if origin_candidates else []
        ),
        "origin_candidate_scans": (
            {
                ip: [asdict(r) for r in results if r.is_open]
                for ip, results in origin_candidate_scans.items()
            }
            if origin_candidate_scans
            else None
        ),
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
