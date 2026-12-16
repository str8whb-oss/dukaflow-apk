"""Idempotent demo seed for DukaFlow.

Run directly:
    python seed.py

The script does nothing when the database already has at least one shop.
On an empty database it creates one realistic demo shop, 12 Kenyan
hardware/auto items in KES, and 4 sample ledger entries (debtors/creditors)
with project/site tags and two credit profiles. One buyer is on active credit
hold (limit exceeded and overdue) and one buyer is healthy.
"""

from __future__ import annotations

import os
import secrets
import sys
from datetime import timedelta

from models import (
    ENTRY_TYPE_CREDITOR,
    ENTRY_TYPE_DEBTOR,
    CustomerCreditProfile,
    LedgerEntry,
    Product,
    Shop,
    buyer_name_key,
    db,
    kenya_today,
    utcnow,
)
from security import hash_pin

DEMO_SHOP_NAME = "Savannah Hardware & Spares"
DEMO_SHOP_SLUG = "savannah-hardware"
DEMO_SHOP_CATEGORY = "Hardware & Auto Spares"
DEMO_WHATSAPP_NUMBER = "254712345678"
DEMO_OWNER_NAME = "Grace Wanjiku"
DEMO_OWNER_PHONE = "254722123456"
DEMO_PIN = "2468"
DEMO_OVERRIDE_PIN = "1357"
DEMO_MPESA_DETAILS = "Paybill 123456, Account SAVANNAH-001"

def _demo_products() -> list[dict]:
    """Twelve realistic items with a mix of in-stock, low-stock and out-of-stock."""
    return [
        {
            "name": "Dangote Cement 50kg",
            "sku": "CEM-DAN-50",
            "category": "Cement & Aggregates",
            "price_kes": 780,
            "stock_qty": 120,
            "low_stock_threshold": 20,
        },
        {
            "name": "Bamburi Cement 50kg",
            "sku": "CEM-BAM-50",
            "category": "Cement & Aggregates",
            "price_kes": 760,
            "stock_qty": 8,
            "low_stock_threshold": 15,
        },
        {
            "name": "6mm Steel Reinforcement Bar (12m)",
            "sku": "STL-006-12",
            "category": "Steel & Roofing",
            "price_kes": 480,
            "stock_qty": 60,
            "low_stock_threshold": 10,
        },
        {
            "name": "Mabati Roofing Sheet Gauge 30 (3m)",
            "sku": "ROO-MAB-30",
            "category": "Steel & Roofing",
            "price_kes": 1450,
            "stock_qty": 35,
            "low_stock_threshold": 5,
        },
        {
            "name": "Marine Plywood 18mm (4ft x 8ft)",
            "sku": "TIM-PLY-18",
            "category": "Timber & Boards",
            "price_kes": 3200,
            "stock_qty": 14,
            "low_stock_threshold": 4,
        },
        {
            "name": "4x2 Timber (2.4m)",
            "sku": "TIM-42-24",
            "category": "Timber & Boards",
            "price_kes": 260,
            "stock_qty": 0,
            "low_stock_threshold": 10,
        },
        {
            "name": "PVC Waste Pipe 4 inch (3m)",
            "sku": "PLB-PVC-4",
            "category": "Plumbing & Sanitary",
            "price_kes": 980,
            "stock_qty": 22,
            "low_stock_threshold": 5,
        },
        {
            "name": "Brass Padlock 50mm",
            "sku": "TOO-PAD-50",
            "category": "Hardware & Tools",
            "price_kes": 450,
            "stock_qty": 40,
            "low_stock_threshold": 8,
        },
        {
            "name": "Toyota Hilux Front Brake Pads (2016-2020)",
            "sku": "AUT-HIL-BP",
            "category": "Auto Spare Parts",
            "price_kes": 3800,
            "stock_qty": 6,
            "low_stock_threshold": 4,
        },
        {
            "name": "Isuzu D-Max Oil Filter",
            "sku": "AUT-DMX-OF",
            "category": "Auto Spare Parts",
            "price_kes": 1250,
            "stock_qty": 3,
            "low_stock_threshold": 5,
        },
        {
            "name": "Truck Tyre 750R16 (14-Ply)",
            "sku": "AUT-TYR-750",
            "category": "Auto Spare Parts",
            "price_kes": 18500,
            "stock_qty": 8,
            "low_stock_threshold": 2,
        },
        {
            "name": "Crown Vinyl Matt Paint 20L",
            "sku": "PAI-CRN-VM20",
            "category": "Paints & Finishes",
            "price_kes": 6200,
            "stock_qty": 2,
            "low_stock_threshold": 4,
        },
    ]


def _demo_ledger_entries() -> list[dict]:
    """Two debtors (debts) and two creditors (suppliers), tagged by project."""
    today = kenya_today()
    return [
        {
            "party_name": "Peter Mwangi (Fundi)",
            "party_phone": "254711223344",
            "entry_type": ENTRY_TYPE_DEBTOR,
            "amount_kes": 12500,
            "project_site": "Westlands Office Fit-Out",
            "notes": "Cement and roofing sheets for the Westlands site.",
            "due_date": today - timedelta(days=5),
            "is_paid": False,
        },
        {
            "party_name": "Njeri Auto Garage",
            "party_phone": "254733445566",
            "entry_type": ENTRY_TYPE_DEBTOR,
            "amount_kes": 8200,
            "project_site": "Kahawa Garage",
            "notes": "Brake pads and oil filters collected on account.",
            "due_date": today + timedelta(days=7),
            "is_paid": False,
        },
        {
            "party_name": "Kenya Steel Distributors",
            "party_phone": "254720998877",
            "entry_type": ENTRY_TYPE_CREDITOR,
            "amount_kes": 45000,
            "project_site": "Westlands Office Fit-Out",
            "notes": "Steel bars and mabati restock for Westlands. Balance due this week.",
            "due_date": today - timedelta(days=2),
            "is_paid": False,
        },
        {
            "party_name": "Toyota Kenya Spares Hub",
            "party_phone": "254799112233",
            "entry_type": ENTRY_TYPE_CREDITOR,
            "amount_kes": 18500,
            "project_site": "Site B",
            "notes": "Truck tyre and filter order, already settled.",
            "due_date": today - timedelta(days=10),
            "is_paid": True,
        },
    ]


def _demo_credit_profiles() -> list[dict]:
    """One buyer on active credit hold and one healthy credit buyer."""
    rows = [
        ("Peter Mwangi (Fundi)", "254711223344", 10000),
        ("Njeri Auto Garage", "254733445566", 25000),
    ]
    return [
        {
            "name": name,
            "name_key": buyer_name_key(name),
            "phone": phone,
            "credit_limit_kes": limit,
        }
        for name, phone, limit in rows
    ]


def seed_database() -> dict:
    """Populate the demo shop only when the database has no shops.

    Returns a summary dict. Safe to call repeatedly.
    """
    existing_shop = db.session.query(Shop.id).first()
    if existing_shop is not None:
        return {
            "seeded": False,
            "reason": "database_not_empty",
            "shops": db.session.query(Shop).count(),
        }

    now = utcnow()
    shop = Shop(
        slug=DEMO_SHOP_SLUG,
        name=DEMO_SHOP_NAME,
        category=DEMO_SHOP_CATEGORY,
        whatsapp_number=DEMO_WHATSAPP_NUMBER,
        owner_name=DEMO_OWNER_NAME,
        owner_phone=DEMO_OWNER_PHONE,
        pin_hash=hash_pin(DEMO_PIN),
        owner_override_pin_hash=hash_pin(DEMO_OVERRIDE_PIN),
        mpesa_payment_details=DEMO_MPESA_DETAILS,
        is_active=True,
        subscription_expires_at=now + timedelta(days=14),
        created_at=now,
    )

    shop.products = [
        Product(updated_at=now, **item) for item in _demo_products()
    ]
    profiles = [
        CustomerCreditProfile(created_at=now, updated_at=now, **profile)
        for profile in _demo_credit_profiles()
    ]
    profiles_by_name = {profile.name: profile for profile in profiles}
    shop.credit_profiles = profiles
    shop.ledger_entries = [
        LedgerEntry(
            created_at=now,
            credit_profile=profiles_by_name.get(entry["party_name"]),
            **entry,
        )
        for entry in _demo_ledger_entries()
    ]

    db.session.add(shop)
    try:
        db.session.commit()
    except Exception as exc:  # keep a concurrent seeder from crashing a worker
        db.session.rollback()
        from sqlalchemy.exc import IntegrityError

        if isinstance(exc, IntegrityError):
            existing = Shop.query.filter_by(slug=DEMO_SHOP_SLUG).first()
            if existing is not None:
                return {
                    "seeded": False,
                    "reason": "seeded_concurrently",
                    "shops": db.session.query(Shop).count(),
                }
        raise

    return {
        "seeded": True,
        "reason": "empty_database",
        "shop_slug": shop.slug,
        "shop_name": shop.name,
        "products": len(shop.products),
        "ledger_entries": len(shop.ledger_entries),
        "credit_profiles": len(shop.credit_profiles),
        "demo_pin": DEMO_PIN,
        "demo_override_pin": DEMO_OVERRIDE_PIN,
    }


def main() -> int:
    # Import inside main so importing seed_database from app.py cannot loop.
    os.environ["AUTO_SEED"] = "0"
    # Avoid a development-key warning from the short-lived app instance.
    os.environ.setdefault("SECRET_KEY", secrets.token_hex(32))
    from app import create_app

    application = create_app({"AUTO_SEED": False})
    with application.app_context():
        db.create_all()
        summary = seed_database()
        if summary.get("seeded"):
            print(
                "Seeded demo shop "
                f"'{summary['shop_name']}' (/{summary['shop_slug']}) with "
                f"{summary['products']} products, {summary['ledger_entries']} ledger entries "
                f"and {summary['credit_profiles']} credit profiles."
            )
            print(
                f"Demo shop staff PIN: {DEMO_PIN} | "
                f"Owner override PIN: {DEMO_OVERRIDE_PIN}"
            )
        else:
            print(
                "Seed skipped: the database already contains shop data. "
                f"Shops found: {summary.get('shops', 0)}."
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
