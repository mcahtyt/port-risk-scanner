import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
from datetime import datetime, timezone

import dns.resolver
import requests

PORTS = [
    21, 22, 25, 53, 80, 110, 143, 443, 445, 465, 587,
    993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443
]
DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
TIMEOUT = 1.5


def validate_domain(domain):
    domain = domain.strip().lower().rstrip(".")
    if len(domain) > 253 or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*",
        domain,
    ):
        raise ValueError("Geçersiz alan adı.")
    return domain


def dns_scan(domain):
    print("\n[DNS] Kayıtlar araştırılıyor...")
    results = {}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 3

    for record_type in DNS_TYPES:
        try:
            answers = resolver.resolve(domain, record_type)
            results[record_type] = [str(answer) for answer in answers]
        except Exception:
            results[record_type] = []
        print(f"{record_type}: {results[record_type]}")
    return results


def resolve_ips(domain):
    print("\n[IP] DNS çözümlemesi...")
    try:
        addresses = socket.getaddrinfo(domain, None, type=socket.SOCK_STREAM)
        ips = sorted({item[4][0] for item in addresses})
        for ip in ips:
            print(f"[+] {ip}")
        return ips
    except socket.gaierror:
        print("[-] IP bulunamadı.")
        return []


def scan_tcp_ports(ip, ports=PORTS):
    """Yalnızca kullanıcının sahip olduğu/izinli özel veya loopback hedeflerde."""
    print(f"\n[PORT] {ip} kontrol ediliyor...")
    open_ports = []

    def check_port(port):
        try:
            with socket.create_connection((ip, port), timeout=TIMEOUT):
                return port
        except OSError:
            return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        for result in executor.map(check_port, ports):
            if result is not None:
                open_ports.append(result)
                print(f"[OPEN] TCP/{result}")
    return open_ports


def get_cves(keyword):
    """NVD anahtar kelime araması; sonuçlar doğrulanmış zafiyet anlamına gelmez."""
    print(f"\n[CVE] Araştırılıyor: {keyword}")
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    try:
        response = requests.get(
            url,
            params={"keywordSearch": keyword, "resultsPerPage": 5},
            timeout=15,
            headers={"User-Agent": "ReconScanner/1.0"},
        )
        response.raise_for_status()
        data = response.json()
        results = []

        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            descriptions = cve.get("descriptions", [])
            description = next(
                (d["value"] for d in descriptions if d.get("lang") == "en"),
                "Description unavailable",
            )
            results.append({
                "id": cve.get("id"),
                "description": description[:400],
                "published": cve.get("published"),
            })
        return results
    except (requests.RequestException, ValueError) as error:
        print(f"[CVE] API hatası: {error}")
        return []


def passive_subdomains(domain):
    """crt.sh üzerinde pasif sertifika şeffaflığı sorgusu."""
    print("\n[SUBDOMAIN] Sertifika kayıtları...")
    try:
        response = requests.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=15,
            headers={"User-Agent": "ReconScanner/1.0"},
        )
        response.raise_for_status()
        data = response.json()
        found = set()

        for entry in data:
            for name in entry.get("name_value", "").splitlines():
                name = name.strip().lower().rstrip(".")
                if name.startswith("*."):
                    name = name[2:]
                if name == domain or name.endswith("." + domain):
                    found.add(name)

        result = sorted(found)[:50]
        for name in result:
            print("[+] " + name)
        return result
    except (requests.RequestException, ValueError):
        print("[-] Sertifika verisi alınamadı.")
        return []


def save_report(report):
    os.makedirs("reports", exist_ok=True)
    filename = datetime.now().strftime("reports/scan_%Y%m%d_%H%M%S.json")
    with open(filename, "w", encoding="utf-8") as file:
        json.dump(report, file, indent=4, ensure_ascii=False)
    print(f"\n[+] Rapor kaydedildi: {filename}")


def main():
    parser = argparse.ArgumentParser(
        description="ReconScanner - Authorized Security Scanner"
    )
    parser.add_argument("domain", help="Tarama izniniz olan alan adı")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Hedef için tarama izniniz olduğunu onaylar",
    )
    parser.add_argument(
        "--cve",
        help='Doğrulanmış servis bilgisi. Örn: "nginx 1.24.0"',
    )
    args = parser.parse_args()

    if not args.authorized:
        parser.error("Devam etmek için --authorized kullanın.")

    try:
        domain = validate_domain(args.domain)
    except ValueError as error:
        parser.error(str(error))

    print("=" * 45)
    print("          RECON SCANNER 1.0")
    print("=" * 45)

    ips = resolve_ips(domain)
    if not ips:
        return

    port_results = {}
    for ip in ips:
        address = ipaddress.ip_address(ip)
        if address.is_private or address.is_loopback:
            port_results[ip] = scan_tcp_ports(ip)
        else:
            print(
                f"[INFO] {ip}: Genel IP. Bu sürümde aktif port taraması kapalı."
            )
            port_results[ip] = []

    dns_results = dns_scan(domain)
    subdomains = passive_subdomains(domain)
    cve_results = get_cves(args.cve) if args.cve else []

    report = {
        "tool": "ReconScanner",
        "version": "1.0",
        "date": datetime.now(timezone.utc).isoformat(),
        "target": domain,
        "ips": ips,
        "dns": dns_results,
        "ports": port_results,
        "subdomains": subdomains,
        "cve_results": cve_results,
        "notes": [
            "CVE keyword matches are not proof of vulnerability.",
            "Service versions must be independently verified.",
            "No exploitation is performed.",
            "Active TCP checks are limited to private/loopback IPs.",
        ],
    }
    save_report(report)
    print("\n[+] Tarama tamamlandı.")


if __name__ == "__main__":
    main()
