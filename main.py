#!/usr/bin/env python3
"""
Web Sitesi / Host Güvenlik Tarayıcısı
========================================

Verilen bir alan adı veya IP adresi için:
  - Bilinen/kritik portları tarar ve servis banner'larını toplar,
  - Açık portları bilinen risk seviyelerine göre sınıflandırır,
  - Banner/HTTP başlıklarından servis sürümünü çıkarıp bilinen
    CVE kayıtlarıyla eşleştirir,
  - Web sunucusunun temel HTTP güvenlik başlıklarını kontrol eder,
  - TLS sertifikası ve protokol sürümünü denetler,
  - (--deep ile) DNS kayıtlarını sorgular, alt alan adlarını (subdomain)
    keşfeder ve sitenin bir CDN/WAF arkasında olup olmadığını,
    olası "origin" (gerçek sunucu) IP adaylarını tahmin eder.

Kullanım:
    python main.py example.com
    python main.py example.com --ports 1-1000
    python main.py example.com --deep --json rapor.json
    python main.py 203.0.113.10 --ports 21,22,80,443

ÖNEMLİ — YASAL UYARI:
    Bu araç yalnızca SAHİBİ OLDUĞUNUZ veya yazılı test izni aldığınız
    sistemler üzerinde kullanılmalıdır. İzinsiz port taraması ve
    güvenlik denetimi birçok ülkede (örn. Türkiye'de TCK 243-245
    kapsamında) suç teşkil edebilir. Bu araç yalnızca pasif/bilgi
    toplama amaçlı kontroller yapar; hiçbir zafiyeti istismar etmez,
    kimlik bilgisi/parola denemesi yapmaz.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys

from scanner.dns_records import lookup_dns_records
from scanner.http_checks import check_http
from scanner.origin_ip import detect_cdn, find_origin_candidates
from scanner.port_scanner import DEFAULT_TOP_PORTS, ScanResult, scan_ports
from scanner.report import export_json_report, print_console_report
from scanner.subdomain_enum import enumerate_subdomains
from scanner.tls_checks import check_tls
from scanner.vuln_scan import scan_for_known_vulnerabilities


def parse_port_range(value: str) -> list[int]:
    """'1-1000' veya '21,22,80' biçimindeki port tanımını listeye çevirir."""
    ports: list[int] = []
    for part in value.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        elif part:
            ports.append(int(part))
    return sorted(set(ports))


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def confirm_authorization(deep: bool) -> bool:
    print("Bu araç yalnızca SAHİBİ OLDUĞUNUZ veya test için YAZILI İZNİNİZ")
    print("olan sistemlerde kullanılmalıdır. İzinsiz tarama suç teşkil edebilir.")
    if deep:
        print("\n--deep modu etkin: hedefin DNS kayıtları sorgulanacak ve yaygın")
        print("alt alan adları (subdomain) ile Certificate Transparency kayıtları")
        print("üzerinden PASİF bir keşif yapılacaktır (hedef sunucuya saldırı yok).")
    print()
    answer = input("Bu hedefi taramak için gerekli yetkiye sahip misiniz? [evet/hayir]: ")
    return answer.strip().lower() in ("evet", "e", "yes", "y")


def confirm_candidate_probe(candidates: list[tuple[str, str]]) -> bool:
    print("\nAlt alan adı keşfinde, ana hedeften FARKLI IP adreslerine sahip")
    print(f"{len(candidates)} aday bulundu. Bunlar üçüncü bir tarafa veya başka bir")
    print("sağlayıcıya ait olabilir. Bu adresleri de port taramasına dahil etmek,")
    print("o adresler için de tarama yetkiniz olmasını gerektirir.")
    answer = input("Bu aday IP adreslerini de taramak istiyor musunuz? [evet/hayir]: ")
    return answer.strip().lower() in ("evet", "e", "yes", "y")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Web sitesi / host güvenlik tarayıcısı (yalnızca izinli hedeflerde kullanın)."
    )
    parser.add_argument("target", help="Taranacak alan adı veya IP adresi (örnek: example.com)")
    parser.add_argument(
        "--ports", metavar="ARALIK",
        help="Port aralığı ('1-1000') veya liste ('21,22,80'). Belirtilmezse yaygın/kritik portlar taranır.",
    )
    parser.add_argument("--timeout", type=float, default=1.0, help="Port başına zaman aşımı, saniye (varsayılan: 1.0)")
    parser.add_argument("--workers", type=int, default=100, help="Eşzamanlı thread sayısı (varsayılan: 100)")
    parser.add_argument("--json", metavar="DOSYA", help="Sonuçları ayrıca JSON dosyasına kaydet")
    parser.add_argument(
        "--deep", action="store_true",
        help="DNS kayıtlarını sorgula, alt alan adlarını keşfet ve origin IP/CDN tespiti yap "
             "(yalnızca alan adı hedeflerinde; IP hedeflerinde yok sayılır).",
    )
    parser.add_argument(
        "--no-crtsh", action="store_true",
        help="--deep ile birlikte: Certificate Transparency (crt.sh) sorgusunu atla (yalnızca DNS brute-force yap).",
    )
    parser.add_argument(
        "--probe-origin-candidates", action="store_true",
        help="--deep ile birlikte: bulunan olası origin IP adaylarını da port taramasına dahil et "
             "(ek bir onay adımı ister, --yes ile atlanabilir).",
    )
    parser.add_argument(
        "--yes", action="store_true",
        help="Tüm yetki onay sorularını atla (yalnızca otomasyon/CI ortamında, yetkiniz olduğundan eminseniz kullanın).",
    )
    return parser


def _scan_and_report_target(args: argparse.Namespace, ports: list[int]) -> tuple[list[ScanResult], list, object]:
    """Ana hedef için port/HTTP/TLS taramalarını çalıştırır."""
    port_results = scan_ports(args.target, ports=ports, timeout=args.timeout, max_workers=args.workers)
    http_results = check_http(args.target, timeout=max(args.timeout, 3.0))
    tls_result = None
    if any(r.port == 443 and r.is_open for r in port_results):
        tls_result = check_tls(args.target, timeout=max(args.timeout, 3.0))
    return port_results, http_results, tls_result


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    target_is_ip = is_ip_address(args.target)
    deep_mode = args.deep and not target_is_ip
    if args.deep and target_is_ip:
        print("Not: --deep yalnızca alan adı hedeflerinde çalışır; IP hedefi için yok sayıldı.\n")

    if not args.yes and not confirm_authorization(deep_mode):
        print("\nİşlem iptal edildi: yetki onayı alınamadı.")
        return 1

    try:
        resolved_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"Hata: '{args.target}' çözümlenemedi (DNS hatası). Adresi kontrol edin.")
        return 1

    print(f"\nHedef: {args.target}  ({resolved_ip})")
    print("Tarama başlıyor, hedefin port sayısına göre biraz zaman alabilir...\n")

    ports = parse_port_range(args.ports) if args.ports else DEFAULT_TOP_PORTS
    port_results, http_results, tls_result = _scan_and_report_target(args, ports)
    vuln_findings = scan_for_known_vulnerabilities(port_results, http_results)

    dns_result = None
    subdomain_results = None
    origin_result = None
    origin_candidates: list[tuple[str, str]] = []
    origin_candidate_scans: dict[str, list[ScanResult]] = {}

    if deep_mode:
        print("DNS kayıtları sorgulanıyor...")
        dns_result = lookup_dns_records(args.target, timeout=max(args.timeout, 5.0))

        print("Alt alan adları (subdomain) taranıyor, bu biraz sürebilir...")
        subdomain_results = enumerate_subdomains(
            args.target, workers=args.workers, use_crtsh=not args.no_crtsh
        )

        print("Origin IP / CDN tespiti yapılıyor...")
        origin_result = detect_cdn(args.target, timeout=max(args.timeout, 5.0))
        if origin_result.main_ip:
            origin_candidates = find_origin_candidates(origin_result.main_ip, subdomain_results)

        if origin_candidates and args.probe_origin_candidates:
            proceed = args.yes or confirm_candidate_probe(origin_candidates)
            if proceed:
                print(f"\n{len(origin_candidates)} aday IP taranıyor...")
                for _subdomain, ip in origin_candidates:
                    if ip in origin_candidate_scans:
                        continue
                    origin_candidate_scans[ip] = scan_ports(
                        ip, ports=ports, timeout=args.timeout, max_workers=args.workers
                    )
            else:
                print("Aday IP taraması atlandı.")

    print_console_report(
        args.target,
        port_results,
        http_results,
        tls_result,
        vuln_findings=vuln_findings,
        dns_result=dns_result,
        subdomain_results=subdomain_results,
        origin_result=origin_result,
        origin_candidates=origin_candidates,
        origin_candidate_scans=origin_candidate_scans or None,
    )

    if args.json:
        export_json_report(
            args.target,
            port_results,
            http_results,
            tls_result,
            args.json,
            vuln_findings=vuln_findings,
            dns_result=dns_result,
            subdomain_results=subdomain_results,
            origin_result=origin_result,
            origin_candidates=origin_candidates,
            origin_candidate_scans=origin_candidate_scans or None,
        )
        print(f"\nJSON rapor kaydedildi: {args.json}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
