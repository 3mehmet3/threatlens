"""Periyodik tarama zamanlayıcısı (APScheduler).

`config.SCAN_INTERVAL_MINUTES` aralığıyla `scanner.scan_all`'ı arka planda
çalıştırır. app.py uygulama başlarken `start_scheduler()` çağırır.
"""
from __future__ import annotations

import logging

from apscheduler.schedulers.background import BackgroundScheduler

import config
import scanner

logger = logging.getLogger("threatlens.scheduler")

# Modül seviyesinde tekil scheduler — çift başlatmayı önlemek için
_scheduler: BackgroundScheduler | None = None

JOB_ID = "scan_all_assets"


def _run_scan() -> None:
    """Scheduler job'u: taramayı çalıştırır, hata olsa da scheduler ayakta kalır."""
    try:
        scanner.scan_all()
    except Exception:
        logger.exception("Zamanlanmış tarama başarısız oldu")


def start_scheduler(run_immediately: bool = True) -> BackgroundScheduler:
    """Arka plan zamanlayıcısını başlatır (idempotent).

    `run_immediately=True` ise ilk taramayı beklemeden bir kez tetikler;
    böylece uygulama açılır açılmaz dashboard'da veri olur.
    """
    global _scheduler
    if _scheduler and _scheduler.running:
        logger.info("Scheduler zaten çalışıyor")
        return _scheduler

    interval = max(1, config.SCAN_INTERVAL_MINUTES)
    _scheduler = BackgroundScheduler(daemon=True)
    _scheduler.add_job(
        _run_scan,
        trigger="interval",
        minutes=interval,
        id=JOB_ID,
        max_instances=1,       # önceki tarama bitmeden yenisi başlamasın
        coalesce=True,         # kaçırılan job'ları tek seferde topla
        replace_existing=True,
    )
    _scheduler.start()
    logger.info("Scheduler başladı: her %d dakikada bir tarama", interval)

    if run_immediately:
        # Ayrı bir tek seferlik job ile hemen tetikle (başlangıç gecikmesi olmadan)
        _scheduler.add_job(_run_scan, id="initial_scan", replace_existing=True)

    return _scheduler


def shutdown_scheduler() -> None:
    """Zamanlayıcıyı düzgünce durdurur."""
    global _scheduler
    if _scheduler and _scheduler.running:
        _scheduler.shutdown(wait=False)
        logger.info("Scheduler durduruldu")
    _scheduler = None


def get_scheduler() -> BackgroundScheduler | None:
    """Aktif scheduler örneğini döner (yoksa None)."""
    return _scheduler
