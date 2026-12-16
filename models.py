"""Database models for DukaFlow.

The schema uses portable SQLAlchemy types and constraints so the SQLite
database can move to PostgreSQL by changing DATABASE_URL and installing a
PostgreSQL driver. All timestamps are stored in UTC.
"""

from __future__ import annotations

import hashlib
import math
import sqlite3
from datetime import date, datetime, timedelta, timezone

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import CheckConstraint, Index, MetaData, UniqueConstraint, event
from sqlalchemy.engine import Engine

# Kenya has no daylight saving time, so a fixed UTC+3 offset is exact and
# works on every platform without an IANA time-zone database.
NAIROBI_TZ = timezone(timedelta(hours=3))
RENEWAL_WARNING_WINDOW = timedelta(days=3)
DEFAULT_SUBSCRIPTION_DAYS = 14

ENTRY_TYPE_DEBTOR = "DEBTOR"
ENTRY_TYPE_CREDITOR = "CREDITOR"
ENTRY_TYPES = (ENTRY_TYPE_DEBTOR, ENTRY_TYPE_CREDITOR)

NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

db = SQLAlchemy(metadata=MetaData(naming_convention=NAMING_CONVENTION))


def utcnow() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def kenya_today() -> date:
    """Return today's date in Kenya (East Africa Time)."""
    return datetime.now(NAIROBI_TZ).date()


def as_utc(value: datetime | None) -> datetime | None:
    """Treat naive database datetimes as UTC and convert aware ones to UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def buyer_name_key(value: object) -> str:
    """Normalize a buyer name so credit checks match spacing and letter case."""
    return " ".join(str(value or "").split()).casefold()


def default_subscription_expiry() -> datetime:
    """New shops get a 14-day subscription."""
    return utcnow() + timedelta(days=DEFAULT_SUBSCRIPTION_DAYS)


# SQLite does not enforce foreign keys unless this pragma is enabled for each
# connection. The listener only acts on SQLite connections, so PostgreSQL is
# unaffected.
@event.listens_for(Engine, "connect")
def _enable_sqlite_foreign_keys(dbapi_connection, connection_record) -> None:  # noqa: ANN001
    if isinstance(dbapi_connection, sqlite3.Connection):
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
        finally:
            cursor.close()


class Shop(db.Model):
    __tablename__ = "shops"
    __table_args__ = (
        CheckConstraint("length(slug) >= 1", name="slug_not_empty"),
        CheckConstraint("length(name) >= 1", name="name_not_empty"),
        CheckConstraint("length(whatsapp_number) >= 10", name="whatsapp_not_empty"),
        CheckConstraint("length(pin_hash) >= 20", name="pin_hash_not_empty"),
        CheckConstraint(
            "owner_override_pin_hash IS NULL OR length(owner_override_pin_hash) >= 20",
            name="override_hash_valid",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    slug = db.Column(db.String(80), unique=True, nullable=False, index=True)
    name = db.Column(db.String(120), nullable=False)
    category = db.Column(db.String(100), nullable=False, default="Hardware & Building Materials")
    whatsapp_number = db.Column(db.String(20), nullable=False)
    owner_name = db.Column(db.String(120), nullable=False, default="")
    owner_phone = db.Column(db.String(20), nullable=False, default="")
    pin_hash = db.Column(db.String(255), nullable=False)
    # Separate from the regular staff/owner PIN. Needed to override a credit hold.
    owner_override_pin_hash = db.Column(db.String(255), nullable=True)
    # Optional shop payment details shown on branded WhatsApp payment statements.
    mpesa_payment_details = db.Column(db.String(200), nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=db.true())
    subscription_expires_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=default_subscription_expiry
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    products = db.relationship(
        "Product",
        back_populates="shop",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="select",
    )
    ledger_entries = db.relationship(
        "LedgerEntry",
        back_populates="shop",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="select",
    )
    credit_profiles = db.relationship(
        "CustomerCreditProfile",
        back_populates="shop",
        cascade="all, delete-orphan",
        passive_deletes=True,
        lazy="select",
    )

    # ------------------------------------------------------------------
    # PIN and subscription helpers
    # ------------------------------------------------------------------
    @property
    def pin_fingerprint(self) -> str:
        """A one-way fingerprint used to revoke sessions after a PIN reset."""
        return hashlib.sha256((self.pin_hash or "").encode("utf-8")).hexdigest()

    @property
    def has_override_pin(self) -> bool:
        return bool(self.owner_override_pin_hash)

    @property
    def has_mpesa_details(self) -> bool:
        return bool((self.mpesa_payment_details or "").strip())

    @property
    def expires_at_utc(self) -> datetime:
        value = as_utc(self.subscription_expires_at)
        return value if value is not None else utcnow()

    @property
    def seconds_remaining(self) -> float:
        return (self.expires_at_utc - utcnow()).total_seconds()

    @property
    def is_subscription_expired(self) -> bool:
        return self.seconds_remaining <= 0

    @property
    def days_remaining(self) -> int:
        seconds = self.seconds_remaining
        if seconds <= 0:
            return 0
        return int(math.ceil(seconds / 86400))

    @property
    def is_expiring_soon(self) -> bool:
        seconds = self.seconds_remaining
        return 0 < seconds <= RENEWAL_WARNING_WINDOW.total_seconds()

    @property
    def needs_renewal_warning(self) -> bool:
        return self.is_subscription_expired or self.is_expiring_soon

    @property
    def catalogue_live(self) -> bool:
        return bool(self.is_active) and not self.is_subscription_expired

    @property
    def status_key(self) -> str:
        if not self.is_active:
            return "paused"
        if self.is_subscription_expired:
            return "expired"
        return "active"

    @property
    def status_label(self) -> str:
        return {"paused": "Paused", "expired": "Expired", "active": "Active"}[self.status_key]

    def __repr__(self) -> str:
        return f"<Shop {self.slug!r} id={self.id}>"


class Product(db.Model):
    __tablename__ = "products"
    __table_args__ = (
        CheckConstraint("price_kes >= 0", name="price_non_negative"),
        CheckConstraint("stock_qty >= 0", name="stock_non_negative"),
        CheckConstraint("low_stock_threshold >= 0", name="low_stock_non_negative"),
        CheckConstraint("length(name) >= 1", name="name_not_empty"),
        CheckConstraint("length(category) >= 1", name="category_not_empty"),
        Index("ix_products_shop_category", "shop_id", "category"),
    )

    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(
        db.Integer,
        db.ForeignKey("shops.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = db.Column(db.String(120), nullable=False)
    sku = db.Column(db.String(60), nullable=True)
    category = db.Column(db.String(80), nullable=False)
    price_kes = db.Column(db.Integer, nullable=False)
    stock_qty = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    low_stock_threshold = db.Column(
        db.Integer, nullable=False, default=5, server_default="5"
    )
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    shop = db.relationship("Shop", back_populates="products")

    @property
    def stock_status(self) -> str:
        if self.stock_qty <= 0:
            return "out"
        if self.stock_qty <= self.low_stock_threshold:
            return "low"
        return "in"

    @property
    def stock_label(self) -> str:
        if self.stock_status == "out":
            return "Out of Stock"
        if self.stock_status == "low":
            return f"Low Stock: {self.stock_qty}"
        return f"In Stock: {self.stock_qty}"

    def __repr__(self) -> str:
        return f"<Product {self.name!r} shop_id={self.shop_id}>"


class CustomerCreditProfile(db.Model):
    """A repeat credit buyer and their approved credit limit for one shop."""

    __tablename__ = "customer_credit_profiles"
    __table_args__ = (
        CheckConstraint("credit_limit_kes >= 0", name="credit_limit_non_negative"),
        CheckConstraint("length(name) >= 1", name="name_not_empty"),
        CheckConstraint("length(name_key) >= 1", name="name_key_not_empty"),
        UniqueConstraint(
            "shop_id", "name_key", name="uq_customer_credit_profiles_shop_name_key"
        ),
        Index("ix_credit_profiles_shop_name_key", "shop_id", "name_key"),
    )

    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(
        db.Integer,
        db.ForeignKey("shops.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name = db.Column(db.String(120), nullable=False)
    name_key = db.Column(db.String(160), nullable=False)
    phone = db.Column(db.String(20), nullable=True)
    credit_limit_kes = db.Column(
        db.Integer, nullable=False, default=0, server_default="0"
    )
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(
        db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow
    )

    shop = db.relationship("Shop", back_populates="credit_profiles")
    ledger_entries = db.relationship("LedgerEntry", back_populates="credit_profile")

    def __repr__(self) -> str:
        return f"<CustomerCreditProfile {self.name!r} shop_id={self.shop_id}>"


class LedgerEntry(db.Model):
    __tablename__ = "ledger_entries"
    __table_args__ = (
        CheckConstraint("amount_kes > 0", name="amount_positive"),
        CheckConstraint(
            "entry_type IN ('DEBTOR', 'CREDITOR')", name="entry_type_valid"
        ),
        CheckConstraint("length(party_name) >= 1", name="party_name_not_empty"),
        Index("ix_ledger_entries_shop_paid_due", "shop_id", "is_paid", "due_date"),
        Index("ix_ledger_entries_shop_project", "shop_id", "project_site"),
    )

    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(
        db.Integer,
        db.ForeignKey("shops.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    customer_profile_id = db.Column(
        db.Integer,
        db.ForeignKey("customer_credit_profiles.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    party_name = db.Column(db.String(120), nullable=False)
    party_phone = db.Column(db.String(20), nullable=True)
    entry_type = db.Column(db.String(10), nullable=False)
    amount_kes = db.Column(db.Integer, nullable=False)
    project_site = db.Column(db.String(120), nullable=True)
    notes = db.Column(db.String(300), nullable=True)
    due_date = db.Column(db.Date, nullable=False)
    is_paid = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    shop = db.relationship("Shop", back_populates="ledger_entries")
    credit_profile = db.relationship("CustomerCreditProfile", back_populates="ledger_entries")

    def is_overdue(self, today: date | None = None) -> bool:
        """An entry is overdue only when it is unpaid and past its due date."""
        reference = today or kenya_today()
        return (not self.is_paid) and self.due_date < reference

    def due_status(self, today: date | None = None) -> str:
        """A short human-readable status for the ledger card."""
        reference = today or kenya_today()
        if self.is_paid:
            return "Paid"
        days = (self.due_date - reference).days
        if days < 0:
            count = abs(days)
            return f"Overdue by {count} day{'s' if count != 1 else ''}"
        if days == 0:
            return "Due today"
        return f"Due in {days} day{'s' if days != 1 else ''}"

    @property
    def is_debtor(self) -> bool:
        return self.entry_type == ENTRY_TYPE_DEBTOR

    @property
    def is_creditor(self) -> bool:
        return self.entry_type == ENTRY_TYPE_CREDITOR

    def __repr__(self) -> str:
        return f"<LedgerEntry {self.party_name!r} {self.entry_type} shop_id={self.shop_id}>"
