"""Network seviyesi analiz (API key gerektirmez).

Üç bağımsız analiz sağlar:
  - DNS çözümleme (A/AAAA/MX/NS)
  - TLS handshake (sertifika geçerliliği, self-signed mi, TLS versiyonu)
  - HTTP güvenlik header analizi (HSTS, CSP, X-Frame-Options, banner sızıntısı)

Her fonksiyon hata durumunda exception fırlatmak yerine sonuç dict'i içinde
`error` alanı döner; böylece tek bir hatalı asset tüm taramayı bozmaz.
"""
from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

import dns.resolver
import requests

import config

# Ağ işlemleri için timeout'lar (saniye) — .env'den okunabilir, sabitler varsayılan
DNS_TIMEOUT = config.get_float("DNS_TIMEOUT", 5.0)
TLS_TIMEOUT = config.get_float("TLS_TIMEOUT", 8.0)
HTTP_TIMEOUT = config.get_float("HTTP_TIMEOUT", 8.0)

# Varlığını kontrol ettiğimiz güvenlik header'ları (küçük harfle)
SECURITY_HEADERS = [
    "strict-transport-security",   # HSTS
    "content-security-policy",     # CSP
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
]

# Sunucu/teknoloji bilgisi sızdırabilecek banner header'ları
BANNER_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"]


def analyze_dns(domain: str) -> dict[str, Any]:
    """Domain için A/AAAA/MX/NS kayıtlarını çözer.

    IP adresleri için DNS analizi anlamsızdır; çağıran taraf yalnızca
    domain tipindeki asset'ler için çağırmalıdır.
    """
    result: dict[str, Any] = {"records": {}}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = DNS_TIMEOUT
    resolver.timeout = DNS_TIMEOUT

    for record_type in ("A", "AAAA", "MX", "NS"):
        try:
            answers = resolver.resolve(domain, record_type)
            if record_type == "MX":
                values = sorted(
                    f"{r.preference} {r.exchange.to_text()}" for r in answers
                )
            else:
                values = sorted(r.to_text() for r in answers)
            result["records"][record_type] = values
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            result["records"][record_type] = []
        except dns.resolver.NoNameservers:
            result["records"][record_type] = []
        except dns.exception.Timeout:
            result["records"][record_type] = []
            result["timeout"] = True
        except Exception as exc:  # pragma: no cover - beklenmeyen DNS hataları
            result["records"][record_type] = []
            result.setdefault("errors", []).append(f"{record_type}: {exc}")

    # NXDOMAIN tespiti: hiçbir A/AAAA kaydı yoksa ipucu olarak işaretle
    result["resolves"] = bool(
        result["records"].get("A") or result["records"].get("AAAA")
    )
    return result


def analyze_tls(host: str, port: int = 443) -> dict[str, Any]:
    """443 portuna TLS handshake yapıp sertifika ve protokol bilgisi toplar.

    Önce sertifikayı doğrulayan normal bir bağlam ile dener. Doğrulama
    başarısız olursa (örn. self-signed, süresi geçmiş), doğrulamasız bir
    bağlamla tekrar bağlanıp sertifikayı yine de okur ve neden geçersiz
    olduğunu raporlar.
    """
    result: dict[str, Any] = {
        "port_open": False,
        "tls_version": None,
        "cert_valid": None,
        "self_signed": None,
        "expired": None,
        "issues": [],
    }

    # Önce port açık mı diye bak
    try:
        with socket.create_connection((host, port), timeout=TLS_TIMEOUT):
            result["port_open"] = True
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        result["error"] = f"443 portuna bağlanılamadı: {exc}"
        return result

    # 1) Doğrulamalı handshake denemesi
    verify_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TLS_TIMEOUT) as sock:
            with verify_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["cert_valid"] = True
                result["tls_version"] = ssock.version()
                _fill_cert_details(result, ssock.getpeercert())
        return result
    except ssl.SSLCertVerificationError as exc:
        result["cert_valid"] = False
        result["issues"].append(f"Sertifika doğrulaması başarısız: {exc.verify_message or exc}")
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        result["cert_valid"] = False
        result["issues"].append(f"TLS handshake hatası: {exc}")
        # Yine de doğrulamasız okumayı dene

    # 2) Doğrulamasız handshake — geçersiz sertifikanın detayını yine de al
    insecure_ctx = ssl.create_default_context()
    insecure_ctx.check_hostname = False
    insecure_ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=TLS_TIMEOUT) as sock:
            with insecure_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["tls_version"] = ssock.version()
                # CERT_NONE modunda getpeercert() boş döner; DER'den parse et
                der = ssock.getpeercert(binary_form=True)
                _fill_cert_from_der(result, der)
    except (ssl.SSLError, socket.timeout, OSError) as exc:
        result["issues"].append(f"Doğrulamasız TLS denemesi de başarısız: {exc}")

    return result


def _fill_cert_details(result: dict[str, Any], cert: dict[str, Any] | None) -> None:
    """Doğrulanmış sertifika dict'inden (getpeercert) alanları doldurur."""
    if not cert:
        return
    not_after = cert.get("notAfter")
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            result["cert_expires"] = expiry.isoformat()
            result["expired"] = expiry < datetime.now(timezone.utc)
        except ValueError:
            pass
    subject = _flatten_name(cert.get("subject"))
    issuer = _flatten_name(cert.get("issuer"))
    result["cert_subject"] = subject
    result["cert_issuer"] = issuer
    result["self_signed"] = bool(subject and subject == issuer)


def _fill_cert_from_der(result: dict[str, Any], der: bytes | None) -> None:
    """DER formatındaki sertifikadan temel bilgileri çıkarır.

    `ssl` modülü PEM'i dict'e çevirebilir; DER'i önce PEM'e çevirip
    `_test_decode_cert` ile okuruz. Bu, harici kriptografi bağımlılığı
    gerektirmeyen, stdlib-only bir yaklaşımdır.
    """
    if not der:
        return
    try:
        import tempfile

        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=True) as fh:
            fh.write(pem)
            fh.flush()
            cert = ssl._ssl._test_decode_cert(fh.name)  # type: ignore[attr-defined]
        _fill_cert_details(result, cert)
        # Doğrulama başarısızdı; self-signed ise bunu issue olarak da netleştir
        if result.get("self_signed"):
            result["issues"].append("Sertifika self-signed görünüyor")
        if result.get("expired"):
            result["issues"].append("Sertifikanın süresi dolmuş")
    except Exception as exc:  # pragma: no cover - parse problemleri
        result.setdefault("errors", []).append(f"Sertifika parse edilemedi: {exc}")


def _flatten_name(name: Any) -> str:
    """getpeercert'in iç içe tuple yapısını 'CN=...' string'ine çevirir."""
    if not name:
        return ""
    parts = []
    for rdn in name:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def analyze_http_headers(target: str, target_type: str) -> dict[str, Any]:
    """HTTPS üzerinden header'ları çekip güvenlik header'larını kontrol eder.

    IP veya domain fark etmeksizin `https://<target>` denenir. Yönlendirmeler
    takip edilir. Eksik güvenlik header'ları ve banner sızıntıları raporlanır.
    """
    result: dict[str, Any] = {
        "reachable": False,
        "status_code": None,
        "present_security_headers": [],
        "missing_security_headers": [],
        "banner_leaks": {},
    }

    url = f"https://{target}"
    try:
        resp = requests.get(
            url,
            timeout=HTTP_TIMEOUT,
            allow_redirects=True,
            headers={"User-Agent": "ThreatLens/1.0 (+security-scan)"},
            verify=False,  # Sertifika geçersizse bile header'ları görmek istiyoruz
        )
    except requests.RequestException as exc:
        result["error"] = f"HTTP isteği başarısız: {exc}"
        return result

    result["reachable"] = True
    result["status_code"] = resp.status_code
    result["final_url"] = resp.url

    headers_lower = {k.lower(): v for k, v in resp.headers.items()}

    for header in SECURITY_HEADERS:
        if header in headers_lower:
            result["present_security_headers"].append(header)
        else:
            result["missing_security_headers"].append(header)

    for banner in BANNER_HEADERS:
        if banner in headers_lower:
            result["banner_leaks"][banner] = headers_lower[banner]

    return result


def analyze(target: str, target_type: str) -> dict[str, Any]:
    """Bir asset için tüm network analizlerini birleştirir.

    `target_type` 'domain' ise DNS de yapılır; 'ip' ise DNS atlanır.
    Dönen dict doğrudan scorer'a beslenebilir ve `lookups.raw_result`
    içine yazılabilir.
    """
    out: dict[str, Any] = {"target": target, "target_type": target_type}

    if target_type == "domain":
        out["dns"] = analyze_dns(target)

    out["tls"] = analyze_tls(target)
    out["http"] = analyze_http_headers(target, target_type)
    return out


if __name__ == "__main__":
    import json
    import sys

    # requests'in verify=False uyarısını sustur (sadece manuel test için)
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    target = sys.argv[1] if len(sys.argv) > 1 else "example.com"
    ttype = "ip" if target.replace(".", "").isdigit() else "domain"
    print(f"Analiz ediliyor: {target} ({ttype})\n")
    print(json.dumps(analyze(target, ttype), indent=2, ensure_ascii=False))
