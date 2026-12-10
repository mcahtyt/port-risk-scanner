#!/usr/bin/env python3
"""
Basit Web Sitesi / Host Güvenlik Tarayıcısı
=============================================

Verilen bir alan adı veya IP adresi için:
  - Bilinen/kritik portları tarar ve servis banner'larını toplar,
  - Açık portları bilinen risk seviyelerine göre sınıflandırır,
  - Web sunucusunun temel HTTP güvenlik başlıklarını kontrol eder,
  - TLS sertifikası ve protokol sürümünü denetler.

Kullanım:
    python main.py example.com
    python main.py example.com --ports 1-1000
    python main.py 203.0.113.10 --ports 21,22,80,443 --json rapor.json

ÖNEMLİ — YASAL UYARI:
    Bu araç yalnızca SAHİBİ OLDUĞUNUZ veya yazılı test izni aldığınız
    sistemler üzerinde kullanılmalıdır. İzinsiz port taraması ve
    güvenlik denetimi birçok ülkede (örn. Türkiye'de TCK 243-245
    kapsamında) suç teşkil edebilir. Bu araç yalnızca pasif/bilgi
    toplama amaçlı kontroller yapar; hiçbir zafiyeti istismar etmez.
"""

from __future__ import annotations

import argparse
import socket
import sys

from scanner.http_checks import check_http
from scanner.port_scanner import DEFAULT_TOP_PORTS, scan_ports
from scanner.report import export_json_report, print_console_report
from scanner.tls_checks import check_tls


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


def confirm_authorization() -> bool:
    print("Bu araç yalnızca SAHİBİ OLDUĞUNUZ veya test için YAZILI İZNİNİZ")
    print("olan sistemlerde kullanılmalıdır. İzinsiz tarama suç teşkil edebilir.\n")
    answer = input("Bu hedefi taramak için gerekli yetkiye sahip misiniz? [evet/hayir]: ")
    return answer.strip().lower() in ("evet", "e", "yes", "y")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Basit web sitesi / host güvenlik tarayıcısı (yalnızca izinli hedeflerde kullanın)."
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
        "--yes", action="store_true",
        help="Yetki onay sorusunu atla (yalnızca otomasyon/CI ortamında, yetkiniz olduğundan eminseniz kullanın)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if not args.yes and not confirm_authorization():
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
    port_results = scan_ports(
        args.target, ports=ports, timeout=args.timeout, max_workers=args.workers
    )

    http_results = check_http(args.target, timeout=max(args.timeout, 3.0))

    tls_result = None
    if any(r.port == 443 and r.is_open for r in port_results):
        tls_result = check_tls(args.target, timeout=max(args.timeout, 3.0))

    print_console_report(args.target, port_results, http_results, tls_result)

    if args.json:
        export_json_report(args.target, port_results, http_results, tls_result, args.json)
        print(f"\nJSON rapor kaydedildi: {args.json}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
