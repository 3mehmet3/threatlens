"""Tarama orkestrasyonu.

`assets` tablosundaki tüm kayıtları okur; her biri için network analizi +
reputation sorgusu + risk skoru zincirini çalıştırır ve sonucu `lookups`
tablosuna yazar. scheduler.py bu modüldeki `scan_all`'ı periyodik çağırır.
"""
from __future__ import annotations

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

import config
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
    """Tüm asset'leri bir thread pool üzerinden paralel tarar.

    Worker sayısı `config.SCAN_MAX_WORKERS` ile ayarlanır. Her asset'in
    taraması bağımsızdır: `scan_asset` zaten kendi içinde try/except ile
    korunur, ayrıca her future ayrı ayrı değerlendirilir; bir asset'in
    hatası diğerlerini etkilemez.

    Sayaçlar paralel güncellenmez — her future'ın sonucu toplanıp sonda
    sayılır, böylece race condition oluşmaz.
    Dönüş: özet istatistikler (kaç asset, kaç başarılı/hatalı, süre).
    """
    assets = db.get_assets()
    total = len(assets)

    if total == 0:
        logger.info("Taranacak asset yok")
        return {
            "total": 0, "scanned": 0, "failed": 0,
            "duration_seconds": 0.0,
            "finished_at": datetime.now(timezone.utc).isoformat(),
        }

    # Worker sayısı asset sayısını aşmasın (gereksiz thread açma)
    workers = max(1, min(config.SCAN_MAX_WORKERS, total))
    start = time.monotonic()
    logger.info("Tarama başladı: %d asset, %d worker (paralel)", total, workers)

    scanned = 0
    failed = 0
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scan") as pool:
        # future -> asset eşlemesi: hata logunda hangi asset olduğunu bilelim
        future_to_asset = {
            pool.submit(scan_asset, asset): asset for asset in assets
        }
        for future in as_completed(future_to_asset):
            asset = future_to_asset[future]
            try:
                future.result()  # scan_asset içindeki beklenmeyen hatayı yüzeye çıkar
                scanned += 1
            except Exception:
                failed += 1
                logger.exception(
                    "Asset taranamadı: id=%s target=%s",
                    asset.get("id"), asset.get("target"),
                )

    duration = time.monotonic() - start
    summary = {
        "total": total,
        "scanned": scanned,
        "failed": failed,
        "duration_seconds": round(duration, 2),
        "finished_at": datetime.now(timezone.utc).isoformat(),
    }
    logger.info(
        "Tarama %.2f saniyede tamamlandı: %d/%d başarılı, %d hatalı",
        duration, scanned, total, failed,
    )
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
