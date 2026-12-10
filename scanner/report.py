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

from .http_checks import HttpCheckResult
from .port_scanner import ScanResult
from .risk_db import RiskLevel, RISK_WEIGHT, get_port_info
from .tls_checks import TlsCheckResult

RESET = "\033[0m"
BOLD = "\033[1m"
COLORS = {
    RiskLevel.INFO: "\033[36m",              # camgöbeği
    RiskLevel.LOW: "\033[32m",                # yeşil
    RiskLevel.MEDIUM: "\033[33m",             # sarı
    RiskLevel.HIGH: "\033[31m",               # kırmızı
    RiskLevel.CRITICAL: "\033[97;41m",        # beyaz yazı / kırmızı zemin
}


def _colorize(text: str, risk: RiskLevel) -> str:
    return f"{COLORS.get(risk, '')}{text}{RESET}"


def _risk_summary(open_ports: list[ScanResult]) -> dict[RiskLevel, int]:
    summary: dict[RiskLevel, int] = {level: 0 for level in RiskLevel}
    for r in open_ports:
        summary[get_port_info(r.port).risk] += 1
    return summary


def print_console_report(
    target: str,
    port_results: list[ScanResult],
    http_results: list[HttpCheckResult],
    tls_result: Optional[TlsCheckResult],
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

    print(f"\n[1] AÇIK PORTLAR (risk sırasına göre)")
    if not open_ports:
        print("  Açık port bulunamadı.")
    for r in open_ports:
        info = get_port_info(r.port)
        line = f"  Port {r.port:<6} {info.service:<32} Risk: {info.risk.value}"
        print(_colorize(line, info.risk))
        print(f"      -> {info.note}")
        if r.banner:
            print(f"      Banner: {r.banner}")

    print("\n[2] HTTP GÜVENLİK BAŞLIKLARI")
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

    print("\n[3] TLS / SERTİFİKA KONTROLÜ")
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
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
