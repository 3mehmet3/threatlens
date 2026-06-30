"""IP coğrafi/ASN bilgisi ve hosting/datacenter tespiti.

ipinfo.io'nun ücretsiz, key gerektirmeyen endpoint'ini kullanır. Sadece IP'ler
için anlamlıdır. `org` (ASN) alanındaki anahtar kelimelerle bilinen hosting/
datacenter sağlayıcılarını tespit eder. Sessiz hata desenine uyar.
"""
from __future__ import annotations

from typing import Any

import requests

IPINFO_URL = "https://ipinfo.io/{}/json"
HTTP_TIMEOUT = 8.0

# Bilinen hosting/datacenter sağlayıcıları (org alanında küçük harf eşleştirme)
HOSTING_KEYWORDS = [
    "amazon", "aws",
    "google",
    "microsoft", "azure",
    "digitalocean",
    "ovh",
    "hetzner",
    "linode",
    "vultr",
    "cloudflare",
    "oracle",
    "alibaba",
    "scaleway",
    "leaseweb",
    "contabo",
]


def analyze(target: str, target_type: str) -> dict[str, Any]:
    """IP için ipinfo.io sorgusu yapar ve hosting tespiti döner.

    Dönüş:
      - domain ise: {"skipped": True, "reason": ...}
      - hata: {"error": "..."}
      - başarılı: {"is_hosting": bool, "org": str, "country": str, "city": str}
    """
    if target_type != "ip":
        return {"skipped": True, "reason": "Hosting tespiti sadece IP için anlamlı"}

    try:
        resp = requests.get(
            IPINFO_URL.format(target),
            timeout=HTTP_TIMEOUT,
            headers={"Accept": "application/json"},
        )
    except requests.RequestException as exc:
        return {"error": f"ipinfo.io isteği başarısız: {exc}"}

    if resp.status_code == 429:
        return {"error": "ipinfo.io: rate limit aşıldı (429)"}
    if resp.status_code != 200:
        return {"error": f"ipinfo.io: beklenmeyen durum {resp.status_code}"}

    try:
        data = resp.json()
    except ValueError as exc:
        return {"error": f"ipinfo.io yanıtı parse edilemedi: {exc}"}

    org = (data.get("org") or "").strip()
    matched = _matched_provider(org)

    return {
        "is_hosting": matched is not None,
        "hosting_provider": matched,
        "org": org,
        "country": data.get("country"),
        "city": data.get("city"),
    }


def _matched_provider(org: str) -> str | None:
    """org string'inde bilinen bir sağlayıcı anahtar kelimesi arar."""
    org_lower = org.lower()
    for keyword in HOSTING_KEYWORDS:
        if keyword in org_lower:
            return keyword
    return None


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "8.8.8.8"
    ttype = "ip" if target.replace(".", "").isdigit() else "domain"
    print(f"Geo/hosting analizi: {target} ({ttype})")
    print(json.dumps(analyze(target, ttype), indent=2, ensure_ascii=False))
