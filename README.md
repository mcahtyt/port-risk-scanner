# ReconScanner

Python tabanlı, izinli güvenlik envanteri ve pasif keşif aracı.

## Özellikler
- DNS A, AAAA, MX, NS, TXT ve CNAME kayıtları
- DNS üzerinden IP çözümleme
- Özel/loopback IP'lerde sınırlı TCP port kontrolü
- crt.sh sertifika kayıtlarından pasif alt alan adı keşfi
- NVD API üzerinden anahtar kelime tabanlı CVE araması
- JSON raporlama

## Kurulum

```bash
python -m pip install -r requirements.txt
```

## Kullanım

```bash
python scanner.py example.com --authorized
```

Doğrulanmış servis/sürüm bilgisiyle CVE araması:

```bash
python scanner.py example.com --authorized --cve "nginx 1.24.0"
```

Raporlar `reports/` klasörüne yazılır.

## Güvenlik ve kapsam
Bu araç yalnızca sahibi olduğunuz veya açıkça tarama izniniz bulunan sistemlerde kullanılmalıdır.
Bu sürümde aktif TCP port kontrolleri yalnızca özel veya loopback IP adreslerinde çalışır.
Genel IP'ler için aktif port taraması kapalıdır. Alt alan adı sorgusu pasif sertifika şeffaflığı
verisini kullanır. Origin IP keşfi veya CDN korumalarını aşma özelliği içermez.

CVE anahtar kelime sonuçları, hedefte zafiyet bulunduğunu kanıtlamaz. Etkilenen ürün ve sürüm
aralığı ayrıca doğrulanmalıdır. Araç açık istismarı gerçekleştirmez.
