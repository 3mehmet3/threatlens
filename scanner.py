"""Tarama orkestrasyonu.

`assets` tablosundaki tüm kayıtları okur; her biri için network analizi +
reputation sorgusu + risk skoru zincirini çalıştırır ve sonucu `lookups`
tablosuna yazar. scheduler.py bu modüldeki `scan_all`'ı periyodik çağırır.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import database as db
from analyzers import geo_lookup, network_analyzer, reputation, scorer, whois_lookup

logger = logging.getLogger("threatlens.scanner")


def scan_asset(asset: dict[str, Any]) -> dict[str, Any]:
    """Tek bir asset'i tarar ve sonucu `lookups`'a kaydeder.

    `asset` en az `id`, `target`, `target_type` alanlarını içermeli.
    Dönüş: scorer çıktısı + kaydedilen lookup id'si.
    """
    target = asset["target"]
    target_type = asset["target_type"]

    logger.info("Taranıyor: %s (%s)", target, target_type)

    # 1) Network analizi (API key gerektirmez)
    try:
        network = network_analyzer.analyze(target, target_type)
    except Exception as exc:  # tek asset hatası taramayı bozmasın
        logger.exception("Network analizi başarısız: %s", target)
        network = {"error": str(exc)}

    # 2) Reputation (key varsa)
    try:
        rep = reputation.analyze(target, target_type)
    except Exception as exc:
        logger.exception("Reputation sorgusu başarısız: %s", target)
        rep = {"error": str(exc)}

    # 3) WHOIS (sadece domain) — tek hata taramayı bozmasın
    try:
        whois_result = whois_lookup.analyze(target, target_type)
    except Exception as exc:
        logger.exception("WHOIS sorgusu başarısız: %s", target)
        whois_result = {"error": str(exc)}

    # 4) Geo/hosting (sadece IP) — tek hata taramayı bozmasın
    try:
        geo_result = geo_lookup.analyze(target, target_type)
    except Exception as exc:
        logger.exception("Geo sorgusu başarısız: %s", target)
        geo_result = {"error": str(exc)}

    # 5) Skorlama
    result = scorer.score(network, rep, whois=whois_result, geo=geo_result)

    # 6) Ham detayları birleştir ve kaydet
    raw_result = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "network": network,
        "reputation": rep,
        "whois": whois_result,
        "geo": geo_result,
        "scoring": result,
    }
    lookup_id = db.add_lookup(
        asset_id=asset["id"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        raw_result=raw_result,
    )

    logger.info(
        "Tamamlandı: %s -> %s (%d) [lookup #%d]",
        target, result["risk_level"], result["risk_score"], lookup_id,
    )
    return {**result, "lookup_id": lookup_id, "asset_id": asset["id"]}


def scan_all() -> dict[str, Any]:
    """Tüm asset'leri sırayla tarar.

    Bir asset'te hata olursa loglanır ve diğerlerine devam edilir.
    Dönüş: özet istatistikler (kaç asset, kaç başarılı/hatalı).
    """
    assets = db.get_assets()
    logger.info("Tarama başladı: %d asset", len(assets))

    scanned = 0
    failed = 0
    for asset in assets:
        try:
            scan_asset(asset)
            scanned += 1
        except Exception:
            failed += 1
            logger.exception("Asset taranamadı: id=%s", asset.get("id"))

    summary = {
        "total": len(assets),
        "scanned": scanned,
        "failed": failed,
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }
    logger.info("Tarama bitti: %s", summary)
    return summary


if __name__ == "__main__":
    import json

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # requests verify=False uyarılarını sustur
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    db.init_db()
    print(json.dumps(scan_all(), indent=2, ensure_ascii=False))
