"""ThreatLens Flask uygulaması giriş noktası.

Veritabanını kurar, route blueprint'lerini bağlar, dashboard'u sunar ve
periyodik tarama zamanlayıcısını başlatır.
"""
from __future__ import annotations

import logging

from flask import Flask, render_template
from flask_cors import CORS

import config
import database as db
from routes.customers import customers_bp
from routes.lookups import lookups_bp

# requests verify=False kullandığımız için (geçersiz sertifikalı siteleri de
# taramak istiyoruz) InsecureRequestWarning spam'ini sustur.
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("threatlens.app")


def create_app(start_scheduler: bool = True) -> Flask:
    """Uygulama fabrikası.

    `start_scheduler=False` test ortamında zamanlayıcıyı kapatmak için.
    """
    app = Flask(__name__)
    CORS(app)

    # Veritabanı şemasını garanti et
    db.init_db()

    # API blueprint'leri
    app.register_blueprint(customers_bp)
    app.register_blueprint(lookups_bp)

    @app.get("/")
    def index():
        """Dashboard sayfası."""
        return render_template("index.html")

    @app.get("/health")
    def health():
        """Basit sağlık kontrolü."""
        return {"status": "ok", "scan_interval_minutes": config.SCAN_INTERVAL_MINUTES}

    if start_scheduler:
        # Reloader açıkken iki kez başlamasın diye sadece ana process'te başlat
        import os

        if not app.debug or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
            from scheduler import start_scheduler as _start

            _start(run_immediately=True)
            logger.info("Periyodik tarama etkin")

    return app


# Modül seviyesi app (gunicorn vb. için: `gunicorn app:app`)
app = create_app(start_scheduler=False)


if __name__ == "__main__":
    # Doğrudan çalıştırma: scheduler dahil
    app = create_app(start_scheduler=True)
    app.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=config.FLASK_DEBUG,
    )
