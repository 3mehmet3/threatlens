"""Harici reputation kaynakları (API key gerektirir).

  - AbuseIPDB: sadece IP için, kötüye kullanım güven skoru (0-100)
  - VirusTotal: IP veya domain için, kaç motorun "malicious" dediği

API key tanımlı değilse ilgili sorgu `skipped` olarak işaretlenir ve
tarama bozulmadan devam eder. Ağ/HTTP hataları da yakalanıp `error`
alanına yazılır — tek bir kaynak çökse bile diğeri çalışır.
"""
from __future__ import annotations

from typing import Any

import requests

import config

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"
VT_DOMAIN_URL = "https://www.virustotal.com/api/v3/domains/{}"

HTTP_TIMEOUT = 10.0


def check_abuseipdb(ip: str) -> dict[str, Any]:
    """AbuseIPDB'de bir IP'yi sorgular.

    Dönüş: {skipped|error} veya {abuse_score, total_reports, country_code, ...}
    """
    if not config.has_abuseipdb():
        return {"skipped": True, "reason": "ABUSEIPDB_API_KEY tanımlı değil"}

    try:
        resp = requests.get(
            ABUSEIPDB_URL,
            headers={
                "Key": config.ABUSEIPDB_API_KEY,
                "Accept": "application/json",
            },
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=HTTP_TIMEOUT,
        )
    except requests.RequestException as exc:
        return {"error": f"AbuseIPDB isteği başarısız: {exc}"}

    if resp.status_code == 401:
        return {"error": "AbuseIPDB: geçersiz API key (401)"}
    if resp.status_code == 429:
        return {"error": "AbuseIPDB: rate limit aşıldı (429)"}
    if resp.status_code != 200:
        return {"error": f"AbuseIPDB: beklenmeyen durum {resp.status_code}"}

    data = resp.json().get("data", {})
    return {
        "abuse_score": data.get("abuseConfidenceScore"),
        "total_reports": data.get("totalReports"),
        "country_code": data.get("countryCode"),
        "is_whitelisted": data.get("isWhitelisted"),
        "last_reported_at": data.get("lastReportedAt"),
    }


def check_virustotal(target: str, target_type: str) -> dict[str, Any]:
    """VirusTotal v3'te bir IP ya da domain'i sorgular.

    Dönüş: {skipped|error} veya {malicious, suspicious, harmless, undetected,
    reputation}
    """
    if not config.has_virustotal():
        return {"skipped": True, "reason": "VIRUSTOTAL_API_KEY tanımlı değil"}

    if target_type == "ip":
        url = VT_IP_URL.format(target)
    elif target_type == "domain":
        url = VT_DOMAIN_URL.format(target)
    else:
        return {"error": f"VirusTotal: desteklenmeyen tip '{target_type}'"}

    try:
        resp = requests.get(
            url,
            headers={"x-apikey": config.VIRUSTOTAL_API_KEY},
            timeout=HTTP_TIMEOUT,
        )
    except requests.RequestException as exc:
        return {"error": f"VirusTotal isteği başarısız: {exc}"}

    if resp.status_code == 401:
        return {"error": "VirusTotal: geçersiz API key (401)"}
    if resp.status_code == 429:
        return {"error": "VirusTotal: rate limit aşıldı (429)"}
    if resp.status_code == 404:
        return {"not_found": True, "reason": "VirusTotal'da kayıt yok"}
    if resp.status_code != 200:
        return {"error": f"VirusTotal: beklenmeyen durum {resp.status_code}"}

    attrs = resp.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    return {
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "undetected": stats.get("undetected", 0),
        "reputation": attrs.get("reputation"),
    }


def analyze(target: str, target_type: str) -> dict[str, Any]:
    """Bir asset için tüm reputation kaynaklarını birleştirir.

    AbuseIPDB yalnızca IP için anlamlıdır; domain ise atlanır.
    VirusTotal hem IP hem domain için çalışır.
    """
    out: dict[str, Any] = {}

    if target_type == "ip":
        out["abuseipdb"] = check_abuseipdb(target)
    else:
        out["abuseipdb"] = {"skipped": True, "reason": "AbuseIPDB sadece IP destekler"}

    out["virustotal"] = check_virustotal(target, target_type)
    return out


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
    ttype = "ip" if target.replace(".", "").isdigit() else "domain"
    print(f"Reputation sorgusu: {target} ({ttype})")
    print(f"AbuseIPDB key: {'var' if config.has_abuseipdb() else 'YOK'}, "
          f"VirusTotal key: {'var' if config.has_virustotal() else 'YOK'}\n")
    print(json.dumps(analyze(target, ttype), indent=2, ensure_ascii=False))
