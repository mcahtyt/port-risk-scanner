"""
port_scanner.py
================
Çok thread'li TCP port tarayıcı ve pasif banner (servis tanıtım
bilgisi) yakalayıcı.

Bu modül yalnızca bağlantı kurup açık/kapalı durumunu ve servisin
kendiliğinden gönderdiği tanıtım verisini okur. Hiçbir şekilde
istismar (exploit) kodu veya zararlı payload göndermez.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Iterable, Optional

# Yaygın/kritik servislerin bulunduğu varsayılan port listesi.
DEFAULT_TOP_PORTS: list[int] = sorted({
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 161, 389, 443, 445,
    465, 587, 993, 995, 1433, 1521, 2375, 3306, 3389, 5432, 5900,
    5984, 6379, 8000, 8080, 8443, 9200, 9300, 27017,
})


@dataclass
class ScanResult:
    port: int
    is_open: bool
    banner: Optional[str] = None


def _grab_banner(sock: socket.socket, port: int, host: str, timeout: float) -> Optional[str]:
    """Açık bir portun banner bilgisini pasif biçimde okumayı dener.

    HTTP benzeri portlarda zararsız bir HEAD isteği gönderir (tarayıcıların
    yaptığının aynısı); diğer portlarda yalnızca servisin kendiliğinden
    gönderdiği karşılama mesajını okur.
    """
    try:
        sock.settimeout(timeout)
        if port in (80, 8000, 8080, 8443):
            request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            sock.sendall(request.encode())
        data = sock.recv(256)
        if not data:
            return None
        first_line = data.decode(errors="replace").strip().splitlines()[0]
        return first_line[:120]
    except (socket.timeout, OSError):
        return None


def _probe_port(host: str, port: int, timeout: float) -> ScanResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = _grab_banner(sock, port, host, timeout)
            return ScanResult(port=port, is_open=True, banner=banner)
    except (socket.timeout, ConnectionRefusedError, OSError):
        return ScanResult(port=port, is_open=False)


def scan_ports(
    host: str,
    ports: Iterable[int] = DEFAULT_TOP_PORTS,
    timeout: float = 1.0,
    max_workers: int = 100,
) -> list[ScanResult]:
    """Belirtilen portları tarar, açık olanlar için banner toplar.

    Args:
        host: Hedef alan adı veya IP adresi.
        ports: Taranacak port numaraları.
        timeout: Port başına bağlantı zaman aşımı (saniye).
        max_workers: Eşzamanlı thread sayısı.

    Returns:
        Port numarasına göre sıralanmış ScanResult listesi.
    """
    results: list[ScanResult] = []
    port_list = list(ports)
    workers = max(1, min(max_workers, len(port_list) or 1))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(_probe_port, host, p, timeout): p for p in port_list}
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)
