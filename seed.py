"""Örnek veri ekleme (seed) scripti.

database.py'deki mevcut şema/CRUD fonksiyonlarını kullanır — yeni şema
tanımlamaz. İdempotenttir: bir müşteri adı zaten varsa o müşteriyi ve
asset'lerini tekrar eklemez.

Kullanım:
    python seed.py
"""
from __future__ import annotations

import database as db

# Eklenecek örnek veri: müşteri adı -> [(target, target_type), ...]
SEED_DATA: dict[str, list[tuple[str, str]]] = {
    "Acme Corp": [
        ("acme.com", "domain"),
        ("8.8.8.8", "ip"),
    ],
    "Test Industries": [
        ("example.com", "domain"),
    ],
}


def seed() -> None:
    """Örnek müşterileri ve asset'lerini ekler (idempotent)."""
    # Şemanın var olduğundan emin ol (var olanı kullanır, yeniden tanımlamaz)
    db.init_db()

    existing_names = {c["name"] for c in db.get_customers()}

    added_customers = 0
    added_assets = 0

    for name, assets in SEED_DATA.items():
        if name in existing_names:
            print(f"[atla]  Müşteri '{name}' zaten mevcut, atlanıyor")
            continue

        customer_id = db.add_customer(name)
        added_customers += 1
        print(f"[ekle]  Müşteri '{name}' eklendi (id={customer_id})")

        for target, target_type in assets:
            asset_id = db.add_asset(customer_id, target, target_type)
            added_assets += 1
            print(f"          └─ asset {target} ({target_type}) eklendi (id={asset_id})")

    print()
    if added_customers or added_assets:
        print(f"Tamamlandı: {added_customers} müşteri, {added_assets} asset eklendi.")
    else:
        print("Hiçbir şey eklenmedi — tüm örnek veriler zaten mevcuttu.")


if __name__ == "__main__":
    seed()
