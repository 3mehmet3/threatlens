"""Müşteri ve varlık (asset) yönetimi route'ları."""
from __future__ import annotations

import ipaddress
import re

from flask import Blueprint, jsonify, request

import database as db

customers_bp = Blueprint("customers", __name__)

# Basit domain doğrulama (etiketler, en az bir nokta, geçerli karakterler)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


def detect_target_type(target: str) -> str | None:
    """Verilen hedefin 'ip' mi 'domain' mi olduğunu tespit eder.

    Geçerli bir IP (v4/v6) ise 'ip', geçerli domain ise 'domain',
    hiçbiri değilse None döner.
    """
    target = target.strip()
    try:
        ipaddress.ip_address(target)
        return "ip"
    except ValueError:
        pass
    if _DOMAIN_RE.match(target):
        return "domain"
    return None


@customers_bp.post("/customers")
def create_customer():
    """Yeni müşteri oluşturur. Body: {"name": "..."}"""
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"error": "'name' alanı zorunludur"}), 400

    customer_id = db.add_customer(name)
    return jsonify({"id": customer_id, "name": name}), 201


@customers_bp.get("/customers")
def list_customers():
    """Tüm müşterileri listeler."""
    return jsonify(db.get_customers())


@customers_bp.post("/assets")
def create_asset():
    """Yeni varlık ekler.

    Body: {"customer_id": int, "target": "ip-veya-domain",
           "target_type": "ip"|"domain" (opsiyonel, yoksa otomatik tespit)}
    """
    data = request.get_json(silent=True) or {}

    customer_id = data.get("customer_id")
    target = (data.get("target") or "").strip()

    if not customer_id:
        return jsonify({"error": "'customer_id' zorunludur"}), 400
    if not target:
        return jsonify({"error": "'target' zorunludur"}), 400

    # Müşteri var mı kontrol et
    if not any(c["id"] == customer_id for c in db.get_customers()):
        return jsonify({"error": f"customer_id={customer_id} bulunamadı"}), 404

    # Tip verildiyse doğrula, verilmediyse otomatik tespit et
    target_type = (data.get("target_type") or "").strip().lower()
    if target_type not in ("ip", "domain"):
        detected = detect_target_type(target)
        if detected is None:
            return jsonify(
                {"error": f"'{target}' geçerli bir IP ya da domain değil"}
            ), 400
        target_type = detected

    asset_id = db.add_asset(customer_id, target, target_type)
    return jsonify(
        {
            "id": asset_id,
            "customer_id": customer_id,
            "target": target,
            "target_type": target_type,
        }
    ), 201


@customers_bp.get("/assets")
def list_assets():
    """Tüm varlıkları (müşteri adıyla) listeler."""
    return jsonify(db.get_assets())
