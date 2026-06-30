"""Tarama sonuçları / dashboard verisi route'ları."""
from __future__ import annotations

import json

from flask import Blueprint, jsonify, request

import database as db

lookups_bp = Blueprint("lookups", __name__)


def _parse_raw(raw: str | None):
    """raw_result JSON string'ini güvenli şekilde dict'e çevirir."""
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return raw


@lookups_bp.get("/dashboard")
def dashboard():
    """Her asset için en son skoru içeren dashboard verisi.

    Dönüş: [{asset_id, customer_name, target, target_type,
             risk_score, risk_level, scanned_at, reasons}]
    """
    rows = []
    for asset in db.get_assets():
        latest = db.get_latest_lookup(asset["id"])
        entry = {
            "asset_id": asset["id"],
            "customer_id": asset["customer_id"],
            "customer_name": asset["customer_name"],
            "target": asset["target"],
            "target_type": asset["target_type"],
            "risk_score": None,
            "risk_level": None,
            "scanned_at": None,
            "reasons": [],
        }
        if latest:
            entry["risk_score"] = latest["risk_score"]
            entry["risk_level"] = latest["risk_level"]
            entry["scanned_at"] = latest["created_at"]
            raw = _parse_raw(latest["raw_result"])
            if isinstance(raw, dict):
                entry["reasons"] = raw.get("scoring", {}).get("reasons", [])
        rows.append(entry)

    # Risk skoruna göre azalan sırala (High en üstte). Henüz taranmamış
    # asset'ler (risk_score None) en sona gider.
    rows.sort(key=lambda r: (r["risk_score"] is not None, r["risk_score"] or 0), reverse=True)
    return jsonify(rows)


@lookups_bp.get("/history")
def history():
    """Bir asset'in geçmiş taramalarını listeler.

    Query: ?asset_id=X&limit=50
    """
    asset_id = request.args.get("asset_id", type=int)
    if not asset_id:
        return jsonify({"error": "'asset_id' query parametresi zorunludur"}), 400

    limit = request.args.get("limit", default=50, type=int)
    rows = db.get_history(asset_id, limit=limit)

    result = []
    for row in rows:
        raw = _parse_raw(row["raw_result"])
        result.append(
            {
                "id": row["id"],
                "asset_id": row["asset_id"],
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "created_at": row["created_at"],
                "reasons": raw.get("scoring", {}).get("reasons", [])
                if isinstance(raw, dict)
                else [],
                "raw_result": raw,
            }
        )
    return jsonify(result)


@lookups_bp.post("/scan")
def trigger_scan():
    """Beklemeden manuel tarama tetikler (tüm asset'ler).

    Dashboard'daki 'Şimdi Tara' butonu için.
    """
    # Geç import: scanner ağ modüllerini yükler, route dosyası hafif kalsın
    import scanner

    summary = scanner.scan_all()
    return jsonify(summary)
