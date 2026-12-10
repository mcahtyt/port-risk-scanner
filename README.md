# Web Güvenlik Tarayıcısı

Bir alan adı veya IP adresi için **açık portları**, bu portlardaki
**bilinen riskleri**, web sunucusunun **HTTP güvenlik başlıklarını**
ve **TLS/sertifika** durumunu kontrol eden, bağımsız (saf Python)
bir komut satırı aracı.

> ⚠️ **Yasal uyarı:** Bu aracı **yalnızca sahibi olduğunuz veya
> yazılı test izni aldığınız** sistemler üzerinde kullanın. İzinsiz
> port taraması ve güvenlik denetimi birçok ülkede (Türkiye'de TCK
> madde 243–245 kapsamında) suç teşkil edebilir. Araç yalnızca
> **pasif / bilgi toplama** amaçlı kontroller yapar (port durumu,
> servis banner'ı, HTTP başlıkları, TLS el sıkışması); hiçbir
> zafiyeti istismar etmez ve kimlik bilgisi denemesi yapmaz.

## Özellikler

- **Port tarama:** Çok thread'li, varsayılan olarak ~30 yaygın/kritik
  portu (FTP, SSH, Telnet, SMB, RDP, veritabanları, vb.) tarar;
  isteğe bağlı özel aralık veya liste verilebilir.
- **Risk sınıflandırması:** Her açık port, bilinen güvenlik
  pratiklerine göre `BİLGİ / DÜŞÜK / ORTA / YÜKSEK / KRİTİK` olarak
  etiketlenir ve kısa bir açıklama ile sunulur.
- **Banner yakalama:** Açık portlarda servisin kendiliğinden
  gönderdiği tanıtım verisi (ör. SSH sürümü, HTTP yanıt satırı) okunur.
- **HTTP güvenlik başlıkları:** HSTS, CSP, X-Frame-Options,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy
  varlığı kontrol edilir; HTTP→HTTPS yönlendirmesi ve sunucu/teknoloji
  bilgisi ifşası (`Server`, `X-Powered-By`) denetlenir.
- **TLS/sertifika kontrolü:** Protokol sürümü (eski/zayıf
  TLS 1.0/1.1 uyarısı), sertifika sahibi/veren kurum ve son kullanma
  tarihine kalan gün sayısı raporlanır.
- **Raporlama:** Renkli, risk önceliğine göre sıralanmış konsol
  çıktısı; isteğe bağlı olarak makine tarafından okunabilir JSON
  dışa aktarım.

## Kurulum

```bash
git clone https://github.com/<kullanici-adiniz>/web-security-scanner.git
cd web-security-scanner
python3 -m venv .venv && source .venv/bin/activate   # isteğe bağlı ama önerilir
pip install -r requirements.txt
```

Python 3.10 veya üzeri gereklidir.

## Kullanım

```bash
# Varsayılan port listesiyle tarama
python main.py example.com

# Belirli bir port aralığı
python main.py example.com --ports 1-1000

# Belirli portlar + sonucu JSON olarak kaydet
python main.py example.com --ports 21,22,80,443,3306 --json rapor.json

# Otomasyon/CI içinde çalıştırmak için yetki onayını atlama
# (SADECE yetkiniz olduğundan eminseniz kullanın)
python main.py example.com --yes
```

Tüm seçenekler için:

```bash
python main.py --help
```

## Örnek çıktı (özet)

```
====================================================================
 GÜVENLİK TARAMA RAPORU — example.com
 Tarih: 2026-12-10 19:05 UTC
====================================================================

Özet — Açık port: 3 / Taranan: 30
  KRİTİK: 0  YÜKSEK: 1  ORTA: 0  DÜŞÜK: 1  BİLGİ: 1

[1] AÇIK PORTLAR (risk sırasına göre)
  Port 21     FTP                              Risk: YÜKSEK
      -> Kimlik bilgilerini çoğu zaman düz metin iletir...
  Port 22     SSH                              Risk: DÜŞÜK
      Banner: SSH-2.0-OpenSSH_9.6
  Port 443    HTTPS                            Risk: BİLGİ

[2] HTTP GÜVENLİK BAŞLIKLARI
  https://example.com  [HTTP 200]
      Eksik güvenlik başlıkları: Content-Security-Policy, Permissions-Policy

[3] TLS / SERTİFİKA KONTROLÜ
  Protokol sürümü : TLSv1.3
  Sertifika sahibi: example.com
  Son kullanma    : Mar 1 12:00:00 2027 GMT  (80 gün kaldı)
```

## Sınırlamalar

- Bu araç bir **ön değerlendirme** sunar; profesyonel bir sızma
  testi (pentest) veya güvenlik denetiminin yerini tutmaz.
- Risk veri tabanı (`scanner/risk_db.py`) genel bilinen pratiklere
  dayanır; gerçek risk servis sürümüne ve yapılandırmaya göre değişir.
- Güvenlik duvarları/IDS sistemleri taramayı engelleyebilir veya
  yanlış sonuç üretebilir (yanlış pozitif/negatif).
- Araç; parola deneme, SQL/XSS enjeksiyonu gibi aktif istismar
  teknikleri **içermez ve içermeyecektir**.

## Lisans

[MIT](LICENSE)
