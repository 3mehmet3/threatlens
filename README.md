# ThreatLens

Müşterilerin IP/domain varlıklarını periyodik tarayıp; dış reputation
kaynakları (AbuseIPDB, VirusTotal) ve kendi network analizimizle (DNS, TLS,
HTTP header) **0-100 risk skoru** üreten ve bir dashboard'da gösteren tehdit
istihbaratı uygulaması.

## Özellikler

- **Network analizi** (API key gerekmez): DNS (A/AAAA/MX/NS), TLS handshake
  (sertifika geçerliliği, self-signed/expired tespiti, TLS versiyonu), HTTP
  güvenlik header'ları (HSTS, CSP, X-Frame-Options) ve sunucu banner sızıntısı
- **WHOIS domain yaşı** (key gerekmez): 30 günden yeni kaydedilmiş domain'leri işaretler
- **Hosting/datacenter tespiti** (key gerekmez): ipinfo.io ile IP'nin AWS, Google,
  Azure, DigitalOcean, OVH, Hetzner gibi sağlayıcılara ait olup olmadığını tespit eder
- **Reputation** (API key ile): AbuseIPDB (IP), VirusTotal (IP/domain)
- **Risk skorlama**: ağırlıklı sinyallerle 0-100 skor + Low/Medium/High etiketi
- **Periyodik tarama**: APScheduler ile yapılandırılabilir aralık (varsayılan 60 dk)
- **Paralel tarama**: asset'ler ThreadPoolExecutor ile eşzamanlı taranır
  (`SCAN_MAX_WORKERS`, varsayılan 4) — çok sayıda asset'te belirgin hızlanma
- **Dashboard**: müşteri/varlık ekleme, anlık risk panosu, tarama geçmişi,
  manuel "Şimdi Tara"

## Kurulum

```bash
python3 -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env              # API key'leri (opsiyonel) doldurun
python app.py
```

Tarayıcıdan: <http://localhost:5000>

> API key'ler olmadan da çalışır — reputation sorguları zarifçe atlanır,
> yalnızca network analizine dayalı skor üretilir.

### Örnek veri yükleme (opsiyonel)

Hızlı denemek için örnek müşteri/varlık kayıtlarını ekleyin (idempotenttir,
tekrar çalıştırmak güvenlidir):

```bash
python seed.py
```

Docker container içinde:

```bash
docker run --rm -v threatlens-data:/data --env-file .env threatlens python seed.py
```

## Yapılandırma (`.env`)

| Değişken | Açıklama | Varsayılan |
|---|---|---|
| `ABUSEIPDB_API_KEY` | AbuseIPDB key'i (opsiyonel) | — |
| `VIRUSTOTAL_API_KEY` | VirusTotal key'i (opsiyonel) | — |
| `SCAN_INTERVAL_MINUTES` | Tarama aralığı (dakika) | `60` |
| `SCAN_MAX_WORKERS` | Paralel tarama worker sayısı | `4` |
| `FLASK_HOST` / `FLASK_PORT` | Sunucu adresi | `0.0.0.0` / `5000` |
| `FLASK_DEBUG` | Debug modu | `false` |
| `DATABASE_PATH` | SQLite dosya yolu | `threatlens.db` |
| `DNS_TIMEOUT` | DNS sorgu timeout'u (sn) | `5.0` |
| `TLS_TIMEOUT` | TLS handshake timeout'u (sn) | `8.0` |
| `HTTP_TIMEOUT` | HTTP istek timeout'u (sn) | `8.0` |

> `.env` ve `*.db` dosyaları `.gitignore` ile git dışında tutulur.
> API key'leri **asla** kod içine yazmayın.

## API uç noktaları

| Metot | Yol | Açıklama |
|---|---|---|
| `POST` | `/customers` | Müşteri ekle `{"name": "..."}` |
| `GET` | `/customers` | Müşterileri listele |
| `POST` | `/assets` | Varlık ekle `{"customer_id", "target"}` (tip otomatik) |
| `GET` | `/assets` | Varlıkları listele |
| `POST` | `/scan` | Tüm varlıkları hemen tara |
| `GET` | `/dashboard` | Her varlık için en son skor |
| `GET` | `/history?asset_id=X` | Bir varlığın tarama geçmişi |
| `GET` | `/health` | Sağlık kontrolü |

## Risk skorlama mantığı

| Sinyal | Puan |
|---|---|
| AbuseIPDB skoru > 50 | +30 |
| VirusTotal'da ≥3 motor "malicious" | +30 |
| TLS sertifikası geçersiz/self-signed | +15 |
| Eski TLS versiyonu (TLS 1.0/1.1) | +10 |
| Kritik güvenlik header'ları eksik (HSTS/CSP) | +10 |
| Domain 30 günden yeni kaydedilmiş | +15 |
| IP hosting/datacenter sağlayıcısına ait | +10 |
| Hiçbiri tetiklenmezse | 5 (temiz taban) |

Seviye: **Low** 0-30 · **Medium** 31-60 · **High** 61-100

## Mimari

```
app.py            Flask giriş noktası + scheduler başlatma
config.py         .env okuma
database.py       SQLite şema + CRUD
analyzers/
  network_analyzer.py   DNS / TLS / HTTP header
  reputation.py         AbuseIPDB + VirusTotal
  whois_lookup.py       WHOIS domain yaşı
  geo_lookup.py         ipinfo.io hosting/datacenter tespiti
  scorer.py             risk skoru
scanner.py        tüm asset'leri tarayan orkestrasyon
scheduler.py      APScheduler periyodik tetikleme
routes/
  customers.py    müşteri/varlık ekleme
  lookups.py      dashboard / geçmiş / manuel tarama
templates/
  index.html      dashboard (vanilla JS)
```

## Docker

```bash
docker build -t threatlens .
docker run -p 5000:5000 \
  -v threatlens-data:/data \
  --env-file .env \
  threatlens
```

Veritabanı `/data` volume'ünde kalıcı tutulur.

## Modülleri tek tek test etme

```bash
python -m analyzers.network_analyzer example.com   # network analizi
python -m analyzers.reputation 8.8.8.8             # reputation (key gerekir)
python -m analyzers.whois_lookup google.com        # WHOIS domain yaşı
python -m analyzers.geo_lookup 8.8.8.8             # hosting/datacenter tespiti
python -m analyzers.scorer                         # skorlama örnekleri
python scanner.py                                  # tüm asset'leri tara
```

## Kapsam dışı (sonra eklenebilir)

- Kullanıcı girişi / authentication
- Port taraması (etik sebeplerle dahil edilmedi)
- Birden fazla scheduler interval'ı
