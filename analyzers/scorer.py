"""Risk skorlama.

network_analyzer ve reputation çıktısını ağırlıklı sinyallere göre
birleştirip 0-100 arası bir skor ve Low/Medium/High etiketi üretir.

Ağırlıklar (proje taslağından):
  | Sinyal                                   | Puan |
  |------------------------------------------|------|
  | AbuseIPDB skoru > 50                      | +30  |
  | VirusTotal'da >= 3 motor "malicious"      | +30  |
  | TLS sertifikası geçersiz/self-signed      | +15  |
  | Eski TLS versiyonu (TLS 1.0/1.1)          | +10  |
  | Güvenlik header'ları eksik (HSTS, CSP yok)| +10  |
  | Hiçbiri tetiklenmezse                     | 0-5  |
"""
from __future__ import annotations

from typing import Any

# Eşikler ve ağırlıklar tek yerde — kolayca ayarlanabilir
ABUSEIPDB_THRESHOLD = 50
ABUSEIPDB_POINTS = 30

VT_MALICIOUS_THRESHOLD = 3
VT_POINTS = 30

TLS_INVALID_POINTS = 15
TLS_OLD_VERSION_POINTS = 10
MISSING_HEADERS_POINTS = 10

NEW_DOMAIN_POINTS = 15
HOSTING_POINTS = 10

OLD_TLS_VERSIONS = {"TLSv1", "TLSv1.0", "TLSv1.1"}

# Hiçbir risk sinyali yoksa atanan "temiz ama sıfır değil" taban skor
BASELINE_CLEAN_SCORE = 5


def score(
    network: dict[str, Any],
    reputation: dict[str, Any],
    whois: dict[str, Any] | None = None,
    geo: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Sinyalleri birleştirip skor + seviye + gerekçe listesi döner.

    `network`   : network_analyzer.analyze(...) çıktısı
    `reputation`: reputation.analyze(...) çıktısı
    `whois`     : whois_lookup.analyze(...) çıktısı (domain'ler için, opsiyonel)
    `geo`       : geo_lookup.analyze(...) çıktısı (IP'ler için, opsiyonel)

    Dönüş: {risk_score, risk_level, reasons: [...], signals: {...}}
    """
    points = 0
    reasons: list[str] = []
    signals: dict[str, bool] = {}

    # --- Reputation: AbuseIPDB ---
    abuse = (reputation or {}).get("abuseipdb", {})
    abuse_score = abuse.get("abuse_score")
    triggered = isinstance(abuse_score, (int, float)) and abuse_score > ABUSEIPDB_THRESHOLD
    signals["abuseipdb_high"] = triggered
    if triggered:
        points += ABUSEIPDB_POINTS
        reasons.append(
            f"AbuseIPDB güven skoru yüksek ({abuse_score} > {ABUSEIPDB_THRESHOLD})"
        )

    # --- Reputation: VirusTotal ---
    vt = (reputation or {}).get("virustotal", {})
    vt_malicious = vt.get("malicious")
    triggered = isinstance(vt_malicious, (int, float)) and vt_malicious >= VT_MALICIOUS_THRESHOLD
    signals["virustotal_malicious"] = triggered
    if triggered:
        points += VT_POINTS
        reasons.append(
            f"VirusTotal: {vt_malicious} motor 'malicious' diyor "
            f"(>= {VT_MALICIOUS_THRESHOLD})"
        )

    # --- Network: TLS geçerliliği ---
    tls = (network or {}).get("tls", {})
    # Sadece TLS gerçekten kuruldu ama geçersizse cezalandır.
    # port_open True ve cert_valid açıkça False ise.
    if tls.get("port_open") and tls.get("cert_valid") is False:
        points += TLS_INVALID_POINTS
        signals["tls_invalid"] = True
        detail = "self-signed" if tls.get("self_signed") else "geçersiz/güvenilmez"
        if tls.get("expired"):
            detail = "süresi dolmuş"
        reasons.append(f"TLS sertifikası {detail}")
    else:
        signals["tls_invalid"] = False

    # --- Network: Eski TLS versiyonu ---
    tls_version = tls.get("tls_version")
    triggered = tls_version in OLD_TLS_VERSIONS
    signals["tls_old_version"] = triggered
    if triggered:
        points += TLS_OLD_VERSION_POINTS
        reasons.append(f"Eski TLS versiyonu kullanılıyor ({tls_version})")

    # --- Network: Eksik güvenlik header'ları ---
    http = (network or {}).get("http", {})
    missing = http.get("missing_security_headers", [])
    # HSTS veya CSP eksikse tetikle (taslaktaki kritik ikili)
    critical_missing = {"strict-transport-security", "content-security-policy"} & set(
        missing
    )
    # Yalnızca site erişilebiliyorsa header eksikliği anlamlı
    triggered = http.get("reachable", False) and bool(critical_missing)
    signals["missing_security_headers"] = triggered
    if triggered:
        points += MISSING_HEADERS_POINTS
        reasons.append(
            "Kritik güvenlik header'ları eksik: " + ", ".join(sorted(critical_missing))
        )

    # --- WHOIS: Yeni kaydedilmiş domain ---
    triggered = bool(whois) and whois.get("is_new_domain") is True
    signals["new_domain"] = triggered
    if triggered:
        points += NEW_DOMAIN_POINTS
        reasons.append("Domain recently registered (less than 30 days old)")

    # --- Geo: Hosting/datacenter IP'si ---
    triggered = bool(geo) and geo.get("is_hosting") is True
    signals["hosting_ip"] = triggered
    if triggered:
        points += HOSTING_POINTS
        org = geo.get("org") or "bilinmeyen sağlayıcı"
        reasons.append(f"IP belongs to a hosting/datacenter provider ({org})")

    # --- Skoru sınırla ve seviyeye çevir ---
    if points == 0:
        risk_score = BASELINE_CLEAN_SCORE
        reasons.append("Hiçbir risk sinyali tetiklenmedi (temiz)")
    else:
        risk_score = min(points, 100)

    return {
        "risk_score": risk_score,
        "risk_level": level_for(risk_score),
        "reasons": reasons,
        "signals": signals,
    }


def level_for(risk_score: int) -> str:
    """Sayısal skoru Low/Medium/High etiketine çevirir."""
    if risk_score <= 30:
        return "Low"
    if risk_score <= 60:
        return "Medium"
    return "High"


if __name__ == "__main__":
    import json

    # Örnek: yüksek riskli bir senaryo simülasyonu
    demo_network = {
        "tls": {"port_open": True, "cert_valid": False, "self_signed": True,
                "tls_version": "TLSv1.1"},
        "http": {"reachable": True,
                 "missing_security_headers": ["strict-transport-security",
                                              "content-security-policy"]},
    }
    demo_reputation = {
        "abuseipdb": {"abuse_score": 88},
        "virustotal": {"malicious": 5},
    }
    print("YÜKSEK RİSK ÖRNEĞİ:")
    print(json.dumps(score(demo_network, demo_reputation), indent=2, ensure_ascii=False))

    print("\nTEMİZ ÖRNEK:")
    clean_net = {
        "tls": {"port_open": True, "cert_valid": True, "tls_version": "TLSv1.3"},
        "http": {"reachable": True,
                 "missing_security_headers": [],
                 "present_security_headers": ["strict-transport-security",
                                              "content-security-policy"]},
    }
    clean_rep = {"abuseipdb": {"abuse_score": 0}, "virustotal": {"malicious": 0}}
    print(json.dumps(score(clean_net, clean_rep), indent=2, ensure_ascii=False))
