"""Uygulama yapılandırması.

Tüm ayarlar `.env` dosyasından okunur. API key'ler ASLA bu dosyaya
hardcode edilmez; sadece ortam değişkenlerinden gelir.
"""
import os

from dotenv import load_dotenv

# Proje kökündeki .env dosyasını yükle (varsa).
load_dotenv()


def _get_bool(name: str, default: bool = False) -> bool:
    """Ortam değişkenini boolean'a çevirir."""
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _get_int(name: str, default: int) -> int:
    """Ortam değişkenini int'e çevirir, geçersizse default döner."""
    val = os.getenv(name)
    if val is None or val.strip() == "":
        return default
    try:
        return int(val)
    except ValueError:
        return default


def get_float(name: str, default: float) -> float:
    """Ortam değişkenini float'a çevirir, geçersizse default döner.

    Timeout gibi ayarların .env'den okunabilmesi için public yardımcı.
    """
    val = os.getenv(name)
    if val is None or val.strip() == "":
        return default
    try:
        return float(val)
    except ValueError:
        return default


# --- Harici API key'leri ---
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "").strip()
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "").strip()

# --- Uygulama ayarları ---
SCAN_INTERVAL_MINUTES = _get_int("SCAN_INTERVAL_MINUTES", 60)

# Paralel tarama: aynı anda kaç asset taransın (ThreadPoolExecutor worker sayısı)
SCAN_MAX_WORKERS = _get_int("SCAN_MAX_WORKERS", 4)

FLASK_HOST = os.getenv("FLASK_HOST", "0.0.0.0")
FLASK_PORT = _get_int("FLASK_PORT", 5000)
FLASK_DEBUG = _get_bool("FLASK_DEBUG", False)

# SQLite veritabanı yolu (proje köküne göreceli ya da mutlak).
DATABASE_PATH = os.getenv("DATABASE_PATH", "threatlens.db")


def has_abuseipdb() -> bool:
    """AbuseIPDB key'i tanımlı mı?"""
    return bool(ABUSEIPDB_API_KEY)


def has_virustotal() -> bool:
    """VirusTotal key'i tanımlı mı?"""
    return bool(VIRUSTOTAL_API_KEY)
