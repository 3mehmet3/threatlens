"""SQLite bağlantısı ve şema yönetimi.

`customers`, `assets`, `lookups` tablolarını oluşturur ve temel CRUD
yardımcı fonksiyonlarını sağlar. Diğer modüller veritabanına yalnızca
buradaki fonksiyonlar üzerinden erişmelidir.
"""
import json
import sqlite3
from contextlib import contextmanager
from typing import Any, Iterator, Optional

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    target TEXT NOT NULL,            -- ip veya domain
    target_type TEXT NOT NULL,       -- 'ip' veya 'domain'
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);

CREATE TABLE IF NOT EXISTS lookups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER NOT NULL,
    risk_score INTEGER,
    risk_level TEXT,                 -- Low/Medium/High
    raw_result TEXT,                 -- JSON string, tüm ham detaylar
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

-- Sık kullanılan sorgular için indeksler
CREATE INDEX IF NOT EXISTS idx_assets_customer ON assets(customer_id);
CREATE INDEX IF NOT EXISTS idx_lookups_asset ON lookups(asset_id);
CREATE INDEX IF NOT EXISTS idx_lookups_created ON lookups(created_at);
"""


@contextmanager
def get_connection() -> Iterator[sqlite3.Connection]:
    """Bağlantı context manager'ı.

    - `row_factory` ile satırlar dict-benzeri erişilebilir.
    - Foreign key kısıtlamaları aktif edilir.
    - Başarılı blok sonunda commit, hata olursa rollback yapılır.
    """
    conn = sqlite3.connect(config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Şemayı oluşturur (idempotent — tekrar çalıştırılabilir)."""
    with get_connection() as conn:
        conn.executescript(SCHEMA)


# --- Customers ---

def add_customer(name: str) -> int:
    """Yeni müşteri ekler, eklenen kaydın id'sini döner."""
    with get_connection() as conn:
        cur = conn.execute("INSERT INTO customers (name) VALUES (?)", (name,))
        return cur.lastrowid


def get_customers() -> list[dict[str, Any]]:
    """Tüm müşterileri döner."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, name, created_at FROM customers ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]


# --- Assets ---

def add_asset(customer_id: int, target: str, target_type: str) -> int:
    """Yeni varlık (asset) ekler, eklenen kaydın id'sini döner."""
    with get_connection() as conn:
        cur = conn.execute(
            "INSERT INTO assets (customer_id, target, target_type) VALUES (?, ?, ?)",
            (customer_id, target, target_type),
        )
        return cur.lastrowid


def get_assets() -> list[dict[str, Any]]:
    """Tüm varlıkları (müşteri adıyla birlikte) döner."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT a.id, a.customer_id, a.target, a.target_type, a.created_at,
                   c.name AS customer_name
            FROM assets a
            JOIN customers c ON c.id = a.customer_id
            ORDER BY a.id
            """
        ).fetchall()
        return [dict(r) for r in rows]


# --- Lookups ---

def add_lookup(
    asset_id: int,
    risk_score: int,
    risk_level: str,
    raw_result: Any,
) -> int:
    """Bir tarama sonucunu kaydeder.

    `raw_result` bir dict ise JSON string'e çevrilir.
    """
    if not isinstance(raw_result, str):
        raw_result = json.dumps(raw_result, ensure_ascii=False, default=str)
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO lookups (asset_id, risk_score, risk_level, raw_result)
            VALUES (?, ?, ?, ?)
            """,
            (asset_id, risk_score, risk_level, raw_result),
        )
        return cur.lastrowid


def get_history(asset_id: int, limit: int = 50) -> list[dict[str, Any]]:
    """Bir varlığın geçmiş taramalarını (en yeni önce) döner."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, asset_id, risk_score, risk_level, raw_result, created_at
            FROM lookups
            WHERE asset_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            (asset_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]


def get_latest_lookup(asset_id: int) -> Optional[dict[str, Any]]:
    """Bir varlığın en son tarama sonucunu döner (yoksa None)."""
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT id, asset_id, risk_score, risk_level, raw_result, created_at
            FROM lookups
            WHERE asset_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """,
            (asset_id,),
        ).fetchone()
        return dict(row) if row else None


if __name__ == "__main__":
    # Doğrudan çalıştırılırsa şemayı kur ve özet bas.
    init_db()
    print(f"Veritabanı hazır: {config.DATABASE_PATH}")
    with get_connection() as conn:
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        print("Tablolar:", [t["name"] for t in tables])
