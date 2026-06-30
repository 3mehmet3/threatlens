"""WHOIS tabanlı domain yaşı analizi.

Sadece domain'ler için anlamlıdır. Domain'in kayıt tarihini (creation_date)
bulup 30 günden yeni olup olmadığını işaretler. Sessiz hata desenine uyar:
exception fırlatmaz, sonucu dict içinde döner.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import whois

# Bir domain "yeni" sayılacaksa eşik (gün)
NEW_DOMAIN_THRESHOLD_DAYS = 30


def analyze(target: str, target_type: str) -> dict[str, Any]:
    """Domain için WHOIS kayıt tarihini sorgular.

    Dönüş:
      - IP ise: {"skipped": True, "reason": ...}
      - Hata/tarih yoksa: {"error": "..."}
      - Başarılı: {"registered_at": ISO, "age_days": int, "is_new_domain": bool}
    """
    if target_type != "domain":
        return {"skipped": True, "reason": "WHOIS sadece domain için anlamlı"}

    try:
        record = whois.whois(target)
    except Exception as exc:  # python-whois çeşitli exception tipleri fırlatabilir
        return {"error": f"WHOIS sorgusu başarısız: {exc}"}

    creation = _normalize_creation_date(record.creation_date if record else None)
    if creation is None:
        return {"error": "WHOIS kayıt tarihi (creation_date) bulunamadı"}

    now = datetime.now(timezone.utc)
    age_days = (now - creation).days

    return {
        "registered_at": creation.isoformat(),
        "age_days": age_days,
        "is_new_domain": age_days < NEW_DOMAIN_THRESHOLD_DAYS,
    }


def _normalize_creation_date(value: Any) -> datetime | None:
    """creation_date'i tek bir timezone-aware datetime'a indirger.

    python-whois bu alanı datetime, list[datetime] veya string olarak
    döndürebilir. Liste ise en erken tarihi alırız.
    """
    if value is None:
        return None

    # Liste ise geçerli ilk/en erken tarihi seç
    if isinstance(value, (list, tuple)):
        candidates = [_normalize_creation_date(v) for v in value]
        candidates = [c for c in candidates if c is not None]
        return min(candidates) if candidates else None

    if isinstance(value, datetime):
        # Naive datetime'ı UTC kabul et
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    if isinstance(value, str):
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(value.strip(), fmt).replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                continue
        return None

    return None


if __name__ == "__main__":
    import json
    import sys

    target = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    ttype = "ip" if target.replace(".", "").isdigit() else "domain"
    print(f"WHOIS analizi: {target} ({ttype})")
    print(json.dumps(analyze(target, ttype), indent=2, ensure_ascii=False))
