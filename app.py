"""DukaFlow application factory and routes.

DukaFlow gives Kenyan hardware, auto spare parts and wholesale shops a live
WhatsApp-friendly catalogue, simple stock control and a debtors/creditors
(debts) ledger. A separate Master Control panel lets the DukaFlow team manage
client shops.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import time
import unicodedata
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import quote

from dotenv import load_dotenv
from flask import (
    Blueprint,
    Flask,
    abort,
    current_app,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFError
from sqlalchemy import inspect, select, text, update
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

from models import (
    ENTRY_TYPE_CREDITOR,
    ENTRY_TYPE_DEBTOR,
    ENTRY_TYPES,
    NAIROBI_TZ,
    CustomerCreditProfile,
    LedgerEntry,
    Product,
    Shop,
    as_utc,
    buyer_name_key,
    db,
    kenya_today,
    utcnow,
)
from security import (
    clear_master_session,
    clear_owner_session,
    csrf,
    hash_pin,
    is_valid_pin,
    limiter,
    login_master_session,
    login_owner_session,
    master_credentials,
    master_is_configured,
    master_required,
    master_session_valid,
    owner_required,
    owner_session_valid_for,
    safe_master_next,
    safe_owner_next,
    verify_master_credentials,
    verify_pin,
)

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env", override=False)

# ---------------------------------------------------------------------------
# Limits and constants
# ---------------------------------------------------------------------------
MAX_KES = 1_000_000_000
MAX_STOCK = 1_000_000
MAX_LOW_STOCK = 100_000
DEFAULT_LOW_STOCK = 5
MAX_PROJECT_LENGTH = 120
MAX_MPESA_DETAILS = 160
OVERRIDE_PIN_MAX_FAILURES = 5
OVERRIDE_PIN_LOCK_SECONDS = 300
MAX_CONTENT_LENGTH = 64 * 1024
LEDGER_FILTERS = ("all", "debtors", "creditors", "overdue")
CATEGORY_SUGGESTIONS = (
    "Cement & Aggregates",
    "Steel & Roofing",
    "Timber & Boards",
    "Plumbing & Sanitary",
    "Paints & Finishes",
    "Hardware & Tools",
    "Auto Spare Parts",
    "Wholesale & Household",
)
ALLOWED_ENTRY_TYPES = set(ENTRY_TYPES)

# Tailwind Play CDN and the small page scripts are inline in Part 1, so the
# CSP allows inline scripts from the trusted CDN only. Security hardening in
# Part 2 can move scripts to static files and replace the CDN with a compiled
# stylesheet to remove 'unsafe-inline'.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "img-src 'self' data:; "
    "font-src 'self' data: https://fonts.gstatic.com; "
    "connect-src 'self'; "
    "manifest-src 'self'; "
    "worker-src 'self'; "
    "frame-src 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------
def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _default_database_uri() -> str:
    data_dir = BASE_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "dukaflow.db"
    return f"sqlite:///{db_path.as_posix()}"


def _normalize_database_uri(uri: str) -> str:
    uri = uri.strip()
    if uri.startswith("postgres://"):
        return "postgresql://" + uri[len("postgres://") :]
    return uri


def _parse_proxy_count() -> int:
    try:
        count = int(os.getenv("TRUSTED_PROXY_COUNT", "0"))
    except ValueError:
        return 0
    return max(0, min(count, 5))


# ---------------------------------------------------------------------------
# Formatting and phone helpers
# ---------------------------------------------------------------------------
def _clean_spaces(value: object) -> str:
    return " ".join(str(value or "").split())


def _normalize_kenyan_phone(raw: object) -> str | None:
    """Return 254XXXXXXXXX for a valid Kenyan mobile number, else None."""
    text = re.sub(r"[\s\-().]", "", str(raw or "").strip())
    if text.startswith("+"):
        text = text[1:]
    if text.startswith("0"):
        text = "254" + text[1:]
    if not re.fullmatch(r"254(?:7\d{8}|1\d{8})", text):
        return None
    return text


def _normalize_whatsapp_number(raw: object) -> str | None:
    """Shop WhatsApp numbers must use the 2547XXXXXXXX international format."""
    number = _normalize_kenyan_phone(raw)
    if not number or not number.startswith("2547"):
        return None
    return number


def _format_phone(raw: object) -> str:
    number = _normalize_kenyan_phone(raw)
    if not number:
        return str(raw or "").strip()
    return f"+254 {number[3:6]} {number[6:9]} {number[9:12]}"


def format_kes(value: object) -> str:
    try:
        amount = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        amount = 0
    return f"KES {amount:,}"


def format_date_ke(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, date) and not hasattr(value, "hour"):
        return f"{value.day} {value.strftime('%b %Y')}"
    try:
        moment = as_utc(value)  # type: ignore[arg-type]
        local = moment.astimezone(NAIROBI_TZ)
    except (TypeError, ValueError):
        return ""
    return f"{local.day} {local.strftime('%b %Y')}"


def format_datetime_ke(value: object) -> str:
    if value is None:
        return ""
    try:
        moment = as_utc(value)  # type: ignore[arg-type]
        local = moment.astimezone(NAIROBI_TZ)
    except (TypeError, ValueError):
        return ""
    return f"{local.day} {local.strftime('%b %Y, %H:%M')} EAT"


def _whatsapp_url(phone: object, message: str) -> str | None:
    number = _normalize_kenyan_phone(phone)
    if not number:
        return None
    return f"https://wa.me/{number}?text={quote(message, safe='')}"


def _statement_message(
    shop: Shop, entry: LedgerEntry, today: date | None = None
) -> str:
    """Build a branded WhatsApp payment statement for one credit entry."""
    reference = today or kenya_today()
    project_site = entry.project_site or "Not specified"
    if entry.is_overdue(reference):
        balance_line = (
            f"Overdue amount: {format_kes(entry.amount_kes)}. "
            f"{entry.due_status(reference)}."
        )
    else:
        balance_line = (
            f"Amount due: {format_kes(entry.amount_kes)}. "
            f"{entry.due_status(reference)}."
        )
    mpesa_details = _clean_spaces(shop.mpesa_payment_details)
    if mpesa_details:
        payment_lines = ["M-Pesa payment details:", mpesa_details]
    else:
        payment_lines = ["M-Pesa payment details: Ask the shop on WhatsApp."]
    lines = [
        "*PAYMENT STATEMENT*",
        f"Shop: {shop.name}",
        f"Date: {format_date_ke(reference)}",
        "",
        f"Dear {entry.party_name},",
        "This is a friendly reminder of your unpaid balance.",
        "",
        f"Project / site: {project_site}",
        f"Due date: {format_date_ke(entry.due_date)}",
        balance_line,
        "",
        *payment_lines,
        "",
        "Please share your payment confirmation after paying. Thank you.",
        "",
        shop.name,
    ]
    return "\n".join(lines)


def _unpaid_credit_entries(shop_id: int) -> list[LedgerEntry]:
    return (
        LedgerEntry.query.filter_by(
            shop_id=shop_id,
            entry_type=ENTRY_TYPE_DEBTOR,
            is_paid=False,
        )
        .order_by(LedgerEntry.due_date.asc(), LedgerEntry.id.asc())
        .all()
    )


def _entry_matches_profile(
    entry: LedgerEntry, profile: CustomerCreditProfile
) -> bool:
    """Match a debtor entry to a profile by link, or by name for legacy rows."""
    if entry.customer_profile_id == profile.id:
        return True
    return (
        entry.customer_profile_id is None
        and buyer_name_key(entry.party_name) == profile.name_key
    )


def _credit_profile_view(
    profile: CustomerCreditProfile,
    unpaid_entries: list[LedgerEntry],
    today: date,
) -> dict:
    matching = [
        entry for entry in unpaid_entries if _entry_matches_profile(entry, profile)
    ]
    unpaid_total = sum(entry.amount_kes for entry in matching)
    overdue_entries = [entry for entry in matching if entry.is_overdue(today)]
    overdue_total = sum(entry.amount_kes for entry in overdue_entries)
    limit = profile.credit_limit_kes
    over_limit = unpaid_total > limit
    over_limit_by = max(unpaid_total - limit, 0)
    on_hold = bool(over_limit or overdue_entries)
    near_limit = (
        not on_hold and limit > 0 and unpaid_total * 5 >= limit * 4
    )
    if on_hold:
        status_key = "hold"
        status_label = "Active credit hold"
    elif near_limit:
        status_key = "near"
        status_label = "Near limit"
    else:
        status_key = "healthy"
        status_label = "Healthy"
    reasons: list[str] = []
    if over_limit:
        reasons.append(f"Over limit by {format_kes(over_limit_by)}")
    if overdue_entries:
        count = len(overdue_entries)
        reasons.append(
            f"Overdue {format_kes(overdue_total)} across {count} "
            f"entr{'y' if count == 1 else 'ies'}"
        )
    return {
        "profile": profile,
        "unpaid_total": unpaid_total,
        "overdue_total": overdue_total,
        "overdue_count": len(overdue_entries),
        "over_limit_by": over_limit_by,
        "available_credit": max(limit - unpaid_total, 0),
        "status_key": status_key,
        "status_label": status_label,
        "reasons": reasons,
    }


def _evaluate_credit_hold(
    shop: Shop, party_name: str, amount_kes: int, today: date
) -> tuple[dict | None, CustomerCreditProfile | None]:
    """Return a credit hold for a new debtor entry, plus the matched profile."""
    key = buyer_name_key(party_name)
    profile = (
        CustomerCreditProfile.query.filter_by(shop_id=shop.id, name_key=key).first()
        if key
        else None
    )
    unpaid_entries = _unpaid_credit_entries(shop.id)
    if profile is not None:
        matching = [
            entry
            for entry in unpaid_entries
            if _entry_matches_profile(entry, profile)
        ]
    else:
        matching = [
            entry
            for entry in unpaid_entries
            if buyer_name_key(entry.party_name) == key
        ]

    unpaid_total = sum(entry.amount_kes for entry in matching)
    overdue_entries = [entry for entry in matching if entry.is_overdue(today)]
    overdue_total = sum(entry.amount_kes for entry in overdue_entries)
    reasons: list[str] = []

    if profile is not None:
        limit = profile.credit_limit_kes
        projected = unpaid_total + amount_kes
        if projected > limit:
            reasons.append(
                f"Credit limit exceeded: unpaid {format_kes(unpaid_total)} + new credit "
                f"{format_kes(amount_kes)} = {format_kes(projected)}, above the "
                f"{format_kes(limit)} limit for {profile.name}."
            )
    if overdue_entries:
        count = len(overdue_entries)
        reasons.append(
            f"Overdue balance: {format_kes(overdue_total)} across {count} unpaid "
            f"entr{'y' if count == 1 else 'ies'}. Clear overdue entries before "
            "adding more credit."
        )

    if not reasons:
        return None, profile

    hold = {
        "title": "CREDIT HOLD: Limit Exceeded / Overdue Balance",
        "reasons": reasons,
        "party_name": party_name,
        "profile_name": profile.name if profile is not None else None,
        "unpaid_total": unpaid_total,
        "projected_total": unpaid_total + amount_kes,
        "credit_limit_kes": profile.credit_limit_kes if profile is not None else None,
        "overdue_total": overdue_total,
        "overdue_count": len(overdue_entries),
        "can_override": bool(shop.owner_override_pin_hash),
    }
    return hold, profile


def _override_failure_key(shop_id: int) -> str:
    return f"credit_override_failures_{shop_id}"


def _override_lock_key(shop_id: int) -> str:
    return f"credit_override_locked_until_{shop_id}"


def _override_lock_seconds_remaining(shop_id: int) -> float:
    locked_until = session.get(_override_lock_key(shop_id))
    if isinstance(locked_until, bool) or not isinstance(locked_until, (int, float)):
        return 0
    remaining = float(locked_until) - time.time()
    if remaining <= 0:
        session.pop(_override_lock_key(shop_id), None)
        return 0
    return remaining


def _override_lock_message(seconds_remaining: float) -> str:
    minutes = max(int((seconds_remaining + 59) // 60), 1)
    return (
        "Too many incorrect owner override PIN attempts. "
        f"Try again in {minutes} minute{'s' if minutes != 1 else ''}."
    )


def _register_override_failure(shop_id: int) -> bool:
    """Count a wrong override PIN and lock this session after repeated failures."""
    failures_key = _override_failure_key(shop_id)
    raw = session.get(failures_key)
    failures = raw + 1 if isinstance(raw, int) and not isinstance(raw, bool) else 1
    if failures >= OVERRIDE_PIN_MAX_FAILURES:
        session[_override_lock_key(shop_id)] = time.time() + OVERRIDE_PIN_LOCK_SECONDS
        session[failures_key] = 0
        return True
    session[failures_key] = failures
    return False


def _clear_override_failures(shop_id: int) -> None:
    session.pop(_override_failure_key(shop_id), None)
    session.pop(_override_lock_key(shop_id), None)


# ---------------------------------------------------------------------------
# Slug and form validation helpers
# ---------------------------------------------------------------------------
def _slugify_shop_name(name: str) -> str:
    ascii_name = (
        unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    )
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", ascii_name).strip("-").lower()
    slug = slug[:60].strip("-")
    return slug or "shop"


def _unique_shop_slug(name: str) -> str:
    base = _slugify_shop_name(name)
    candidate = base
    suffix = 2
    while db.session.scalar(select(Shop.id).where(Shop.slug == candidate)) is not None:
        suffix_text = f"-{suffix}"
        candidate = f"{base[: 60 - len(suffix_text)].rstrip('-')}{suffix_text}"
        suffix += 1
    return candidate


def _clean_text_field(
    raw: object,
    *,
    field: str,
    label: str,
    errors: dict[str, str],
    max_length: int,
    required: bool = True,
) -> str:
    text = _clean_spaces(raw)
    if not text:
        if required:
            errors[field] = f"{label} is required."
        return ""
    if len(text) > max_length:
        errors[field] = f"{label} must be {max_length} characters or fewer."
    return text


def _parse_int_field(
    raw: object,
    *,
    field: str,
    label: str,
    errors: dict[str, str],
    minimum: int = 0,
    maximum: int = MAX_KES,
    default: int | None = None,
    example: str | None = None,
) -> int | None:
    """Parse a non-negative whole number from a form field."""
    text = str(raw if raw is not None else "").strip().replace(",", "").replace(" ", "")
    if not text:
        if default is not None:
            return default
        errors[field] = f"Enter {label}."
        return None
    if not re.fullmatch(r"\d{1,12}", text):
        hint = f" For example, {example}." if example else ""
        errors[field] = f"Enter {label} as a whole number.{hint}"
        return None
    value = int(text)
    if value < minimum:
        errors[field] = f"{label.capitalize()} must be at least {minimum}."
        return None
    if value > maximum:
        errors[field] = f"{label.capitalize()} must be {maximum:,} or less."
        return None
    return value


def _parse_product_form(
    form, *, include_stock: bool  # noqa: ANN001
) -> tuple[dict[str, str], dict, dict[str, str]]:
    """Validate product fields. Returns (safe form data, parsed values, errors)."""
    errors: dict[str, str] = {}
    data: dict[str, str] = {}
    parsed: dict = {}

    data["name"] = _clean_spaces(form.get("name"))
    parsed["name"] = _clean_text_field(
        data["name"], field="name", label="Item name", errors=errors, max_length=120
    )

    data["sku"] = _clean_spaces(form.get("sku"))
    parsed["sku"] = _clean_text_field(
        data["sku"],
        field="sku",
        label="SKU",
        errors=errors,
        max_length=60,
        required=False,
    )

    data["category"] = _clean_spaces(form.get("category"))
    parsed["category"] = _clean_text_field(
        data["category"], field="category", label="Category", errors=errors, max_length=80
    )

    data["price_kes"] = str(form.get("price_kes") if form.get("price_kes") is not None else "").strip()
    parsed["price_kes"] = _parse_int_field(
        data["price_kes"],
        field="price_kes",
        label="the price in KES",
        errors=errors,
        minimum=0,
        maximum=MAX_KES,
        example="780",
    )

    if include_stock:
        data["stock_qty"] = str(form.get("stock_qty") if form.get("stock_qty") is not None else "0").strip()
        parsed["stock_qty"] = _parse_int_field(
            data["stock_qty"],
            field="stock_qty",
            label="the stock quantity",
            errors=errors,
            minimum=0,
            maximum=MAX_STOCK,
            default=0,
            example="12",
        )

    data["low_stock_threshold"] = str(
        form.get("low_stock_threshold")
        if form.get("low_stock_threshold") is not None
        else str(DEFAULT_LOW_STOCK)
    ).strip()
    parsed["low_stock_threshold"] = _parse_int_field(
        data["low_stock_threshold"],
        field="low_stock_threshold",
        label="the low-stock alert level",
        errors=errors,
        minimum=0,
        maximum=MAX_LOW_STOCK,
        default=DEFAULT_LOW_STOCK,
        example="5",
    )

    return data, parsed, errors


def _parse_ledger_form(form) -> tuple[dict[str, str], dict, dict[str, str]]:  # noqa: ANN001
    """Validate a new debtor/creditor entry."""
    errors: dict[str, str] = {}
    data: dict[str, str] = {}
    parsed: dict = {}

    data["party_name"] = _clean_spaces(form.get("party_name"))
    parsed["party_name"] = _clean_text_field(
        data["party_name"],
        field="party_name",
        label="Party name",
        errors=errors,
        max_length=120,
    )

    data["party_phone"] = _clean_spaces(form.get("party_phone"))
    parsed["party_phone"] = None
    if data["party_phone"]:
        phone = _normalize_kenyan_phone(data["party_phone"])
        if phone is None:
            errors["party_phone"] = (
                "Enter a valid Kenyan phone number, for example 0712 345 678."
            )
        else:
            parsed["party_phone"] = phone

    data["entry_type"] = str(form.get("entry_type") or ENTRY_TYPE_DEBTOR).strip().upper()
    if data["entry_type"] not in ALLOWED_ENTRY_TYPES:
        errors["entry_type"] = "Choose Debtor (customer owes us) or Creditor (we owe supplier)."
        parsed["entry_type"] = None
    else:
        parsed["entry_type"] = data["entry_type"]

    data["amount_kes"] = str(form.get("amount_kes") if form.get("amount_kes") is not None else "").strip()
    parsed["amount_kes"] = _parse_int_field(
        data["amount_kes"],
        field="amount_kes",
        label="the amount in KES",
        errors=errors,
        minimum=1,
        maximum=MAX_KES,
        example="12500",
    )

    data["due_date"] = str(form.get("due_date") or "").strip()
    parsed["due_date"] = None
    if not data["due_date"]:
        errors["due_date"] = "Choose a due date."
    elif not re.fullmatch(r"\d{4}-\d{2}-\d{2}", data["due_date"]):
        errors["due_date"] = "Enter a valid due date."
    else:
        try:
            due = date.fromisoformat(data["due_date"])
        except ValueError:
            errors["due_date"] = "Enter a valid due date."
        else:
            if not (2000 <= due.year <= 2100):
                errors["due_date"] = "Enter a due date between 2000 and 2100."
            else:
                parsed["due_date"] = due

    data["project_site"] = _clean_spaces(form.get("project_site"))
    parsed["project_site"] = _clean_text_field(
        data["project_site"],
        field="project_site",
        label="Project / site",
        errors=errors,
        max_length=MAX_PROJECT_LENGTH,
        required=False,
    )

    data["notes"] = _clean_spaces(form.get("notes"))
    parsed["notes"] = _clean_text_field(
        data["notes"],
        field="notes",
        label="Notes",
        errors=errors,
        max_length=300,
        required=False,
    )

    return data, parsed, errors


def _parse_credit_profile_form(form) -> tuple[dict[str, str], dict, dict[str, str]]:  # noqa: ANN001
    """Validate a customer credit profile (buyer name, phone and limit)."""
    errors: dict[str, str] = {}
    data: dict[str, str] = {}
    parsed: dict = {}

    data["name"] = _clean_spaces(form.get("name"))
    parsed["name"] = _clean_text_field(
        data["name"],
        field="name",
        label="Buyer name",
        errors=errors,
        max_length=120,
    )

    data["phone"] = _clean_spaces(form.get("phone"))
    parsed["phone"] = None
    if data["phone"]:
        phone = _normalize_kenyan_phone(data["phone"])
        if phone is None:
            errors["phone"] = (
                "Enter a valid Kenyan phone number, for example 0712 345 678."
            )
        else:
            parsed["phone"] = phone

    data["credit_limit_kes"] = str(
        form.get("credit_limit_kes")
        if form.get("credit_limit_kes") is not None
        else ""
    ).strip()
    parsed["credit_limit_kes"] = _parse_int_field(
        data["credit_limit_kes"],
        field="credit_limit_kes",
        label="the credit limit in KES",
        errors=errors,
        minimum=0,
        maximum=MAX_KES,
        example="25000",
    )

    return data, parsed, errors


def _valid_filter(value: object) -> str:
    key = str(value or "all").strip().lower()
    return key if key in LEDGER_FILTERS else "all"


# ---------------------------------------------------------------------------
# Render helpers
# ---------------------------------------------------------------------------
def _render_admin(
    shop: Shop,
    *,
    open_modal: str | None = None,
    form_data: dict[str, str] | None = None,
    form_errors: dict[str, str] | None = None,
    edit_product_id: int | None = None,
    status: int = 200,
):
    products = (
        Product.query.filter_by(shop_id=shop.id)
        .order_by(Product.category.asc(), Product.name.asc(), Product.id.asc())
        .all()
    )
    stats = {
        "total": len(products),
        "low": sum(1 for item in products if item.stock_status == "low"),
        "out": sum(1 for item in products if item.stock_status == "out"),
        "stock_value": sum(item.price_kes * item.stock_qty for item in products),
    }
    admin_state = {
        "openModal": open_modal,
        "formData": form_data or {},
        "formErrors": form_errors or {},
        "editProductId": edit_product_id,
    }
    return (
        render_template(
            "admin.html",
            shop=shop,
            products=products,
            stats=stats,
            categories=sorted({item.category for item in products}),
            admin_state=admin_state,
        ),
        status,
    )


def _render_ledger(
    shop: Shop,
    filter_key: str = "all",
    project: str | None = None,
    *,
    open_modal: bool = False,
    form_data: dict[str, str] | None = None,
    form_errors: dict[str, str] | None = None,
    credit_hold: dict | None = None,
    hold_error: str | None = None,
    status: int = 200,
):
    today = kenya_today()
    all_entries = (
        LedgerEntry.query.filter_by(shop_id=shop.id)
        .order_by(
            LedgerEntry.is_paid.asc(),
            LedgerEntry.due_date.asc(),
            LedgerEntry.id.desc(),
        )
        .all()
    )
    projects = sorted(
        {entry.project_site for entry in all_entries if entry.project_site},
        key=str.casefold,
    )
    requested_project = _clean_spaces(project)
    active_project = requested_project if requested_project in projects else None
    entries = (
        [entry for entry in all_entries if entry.project_site == active_project]
        if active_project
        else all_entries
    )
    unpaid = [entry for entry in entries if not entry.is_paid]
    counts = {
        "all": len(entries),
        "debtors": sum(1 for entry in entries if entry.entry_type == ENTRY_TYPE_DEBTOR),
        "creditors": sum(1 for entry in entries if entry.entry_type == ENTRY_TYPE_CREDITOR),
        "overdue": sum(1 for entry in entries if entry.is_overdue(today)),
    }
    summary = {
        "owed_to_us": sum(
            entry.amount_kes
            for entry in unpaid
            if entry.entry_type == ENTRY_TYPE_DEBTOR
        ),
        "we_owe": sum(
            entry.amount_kes
            for entry in unpaid
            if entry.entry_type == ENTRY_TYPE_CREDITOR
        ),
        "overdue_total": sum(
            entry.amount_kes for entry in unpaid if entry.is_overdue(today)
        ),
        "debtors_unpaid": sum(
            1
            for entry in unpaid
            if entry.entry_type == ENTRY_TYPE_DEBTOR
        ),
        "creditors_unpaid": sum(
            1
            for entry in unpaid
            if entry.entry_type == ENTRY_TYPE_CREDITOR
        ),
    }

    if filter_key == "debtors":
        visible = [e for e in entries if e.entry_type == ENTRY_TYPE_DEBTOR]
    elif filter_key == "creditors":
        visible = [e for e in entries if e.entry_type == ENTRY_TYPE_CREDITOR]
    elif filter_key == "overdue":
        visible = [e for e in entries if e.is_overdue(today)]
    else:
        visible = entries

    statements: dict[int, str | None] = {}
    for entry in visible:
        if entry.entry_type == ENTRY_TYPE_DEBTOR and not entry.is_paid:
            statements[entry.id] = _whatsapp_url(
                entry.party_phone, _statement_message(shop, entry, today)
            )

    credit_profiles = (
        CustomerCreditProfile.query.filter_by(shop_id=shop.id)
        .order_by(CustomerCreditProfile.name.asc())
        .all()
    )
    ledger_state = {
        "openModal": bool(open_modal),
        "formData": form_data or {},
        "formErrors": form_errors or {},
        "defaults": {
            "entry_type": ENTRY_TYPE_DEBTOR,
            "due_date": (today + timedelta(days=7)).isoformat(),
        },
    }
    return (
        render_template(
            "ledger.html",
            shop=shop,
            entries=visible,
            counts=counts,
            summary=summary,
            active_filter=filter_key,
            active_project=active_project,
            projects=projects,
            credit_profiles=credit_profiles,
            today=today,
            statements=statements,
            credit_hold=credit_hold,
            hold_error=hold_error,
            ledger_state=ledger_state,
        ),
        status,
    )


def _render_credit(
    shop: Shop,
    *,
    open_modal: str | None = None,
    form_data: dict[str, str] | None = None,
    form_errors: dict[str, str] | None = None,
    edit_profile_id: int | None = None,
    override_errors: dict[str, str] | None = None,
    payment_errors: dict[str, str] | None = None,
    payment_value: str | None = None,
    status: int = 200,
):
    today = kenya_today()
    unpaid_entries = _unpaid_credit_entries(shop.id)
    profiles = (
        CustomerCreditProfile.query.filter_by(shop_id=shop.id)
        .order_by(CustomerCreditProfile.name.asc())
        .all()
    )
    profile_views = [
        _credit_profile_view(profile, unpaid_entries, today)
        for profile in profiles
    ]
    stats = {
        "profiles": len(profile_views),
        "on_hold": sum(1 for view in profile_views if view["status_key"] == "hold"),
        "unpaid_credit": sum(entry.amount_kes for entry in unpaid_entries),
        "overdue_credit": sum(
            entry.amount_kes for entry in unpaid_entries if entry.is_overdue(today)
        ),
        "credit_extended": sum(
            view["profile"].credit_limit_kes for view in profile_views
        ),
    }

    overdue_by_buyer: dict[str, int] = {}
    for entry in unpaid_entries:
        if entry.is_overdue(today):
            overdue_by_buyer[entry.party_name] = (
                overdue_by_buyer.get(entry.party_name, 0) + entry.amount_kes
            )
    overdue_notify_message = None
    if overdue_by_buyer:
        lines = [f"DukaFlow overdue credit alert for {shop.name}:"]
        for name, amount in sorted(overdue_by_buyer.items()):
            lines.append(f"- {name}: {format_kes(amount)} overdue")
        lines.append("Please follow up with these buyers.")
        overdue_notify_message = "\n".join(lines)
    overdue_notify_url = (
        _whatsapp_url(shop.owner_phone, overdue_notify_message)
        if overdue_notify_message
        else None
    )
    credit_state = {
        "openModal": open_modal,
        "formData": form_data or {},
        "formErrors": form_errors or {},
        "editProfileId": edit_profile_id,
    }
    return (
        render_template(
            "credit.html",
            shop=shop,
            profile_views=profile_views,
            stats=stats,
            credit_state=credit_state,
            override_errors=override_errors or {},
            payment_errors=payment_errors or {},
            payment_value=(
                shop.mpesa_payment_details or ""
                if payment_value is None
                else payment_value
            ),
            overdue_notify_url=overdue_notify_url,
            overdue_buyer_count=len(overdue_by_buyer),
        ),
        status,
    )


def _render_master_panel(
    *,
    open_modal: str | None = None,
    form_data: dict[str, str] | None = None,
    form_errors: dict[str, str] | None = None,
    reset_shop_id: int | None = None,
    status: int = 200,
):
    shops = Shop.query.order_by(Shop.created_at.desc(), Shop.id.desc()).all()
    counts = {
        "total": len(shops),
        "live": sum(1 for shop in shops if shop.catalogue_live),
        "paused": sum(1 for shop in shops if not shop.is_active),
        "expired": sum(1 for shop in shops if shop.is_subscription_expired),
    }
    master_state = {
        "openModal": open_modal,
        "formData": form_data or {},
        "formErrors": form_errors or {},
        "resetShopId": reset_shop_id,
    }
    return (
        render_template(
            "master_control.html",
            shops=shops,
            counts=counts,
            master_state=master_state,
            master_username=master_credentials()[0],
        ),
        status,
    )


def _stock_payload(product: Product) -> dict:
    return {
        "id": product.id,
        "stock_qty": product.stock_qty,
        "status": product.stock_status,
        "label": product.stock_label,
        "price_kes": product.price_kes,
        "low_stock_threshold": product.low_stock_threshold,
    }


# ---------------------------------------------------------------------------
# Routes (registered on a blueprint in create_app)
# ---------------------------------------------------------------------------
bp = Blueprint("main", __name__)


# ---------------------------------------------------------------------------
# Public routes
# ---------------------------------------------------------------------------

@bp.route("/")
def landing():
    return render_template("landing.html")


@bp.route("/start", methods=["GET", "POST"])
@bp.route("/welcome", methods=["GET", "POST"])
@bp.route("/get-started", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"])
def start_shop():
    """Self-service onboarding: anyone can create a new shop."""
    if request.method == "GET":
        return render_template(
            "onboard.html",
            form_data={},
            errors={},
            category_suggestions=CATEGORY_SUGGESTIONS,
        )

    form_data = {
        "name": _clean_spaces(request.form.get("name")),
        "category": _clean_spaces(request.form.get("category")),
        "whatsapp_number": _clean_spaces(request.form.get("whatsapp_number")),
        "owner_name": _clean_spaces(request.form.get("owner_name")),
        "owner_phone": _clean_spaces(request.form.get("owner_phone")),
    }
    errors: dict[str, str] = {}

    name = _clean_text_field(
        form_data["name"], field="name", label="Shop name", errors=errors, max_length=120
    )
    category = _clean_text_field(
        form_data["category"],
        field="category",
        label="Shop category",
        errors=errors,
        max_length=80,
    )
    owner_name = _clean_text_field(
        form_data["owner_name"],
        field="owner_name",
        label="Owner name",
        errors=errors,
        max_length=120,
    )

    whatsapp = _normalize_whatsapp_number(form_data["whatsapp_number"])
    if not form_data["whatsapp_number"]:
        errors["whatsapp_number"] = "The shop WhatsApp number is required."
    elif whatsapp is None:
        errors["whatsapp_number"] = (
            "Enter the WhatsApp number as 2547XXXXXXXX (12 digits, no plus sign)."
        )

    owner_phone = _normalize_kenyan_phone(form_data["owner_phone"])
    if not form_data["owner_phone"]:
        errors["owner_phone"] = "The owner's phone number is required for M-Pesa verification."
    elif owner_phone is None:
        errors["owner_phone"] = (
            "Enter a valid Kenyan phone number, for example 0712 345 678."
        )

    pin = str(request.form.get("pin") or "").strip()
    pin_confirm = str(request.form.get("pin_confirm") or "").strip()
    if not is_valid_pin(pin):
        errors["pin"] = "The initial PIN must be 4 to 6 digits (numbers only)."
    elif pin != pin_confirm:
        errors["pin_confirm"] = "The two PINs do not match."

    if errors:
        return (
            render_template(
                "onboard.html",
                form_data=form_data,
                errors=errors,
                category_suggestions=CATEGORY_SUGGESTIONS,
            ),
            400,
        )

    slug = _unique_shop_slug(name)
    shop = Shop(
        slug=slug,
        name=name,
        category=category,
        whatsapp_number=whatsapp,
        owner_name=owner_name,
        owner_phone=owner_phone,
        pin_hash=hash_pin(pin),
        is_active=True,
    )
    db.session.add(shop)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return (
            render_template(
                "onboard.html",
                form_data=form_data,
                errors={
                    "_form": "The shop could not be created because its name or URL clashed with another new shop. Please try again."
                },
                category_suggestions=CATEGORY_SUGGESTIONS,
            ),
            409,
        )

    login_owner_session(shop)
    flash(
        f'"{shop.name}" is ready at /shop/{shop.slug}. Your 14-day trial has started.',
        "success",
    )
    return redirect(url_for("main.admin_inventory", slug=shop.slug))


@bp.route("/terms")
def terms():
    return render_template("terms.html")


@bp.route("/privacy")
def privacy():
    return render_template("privacy.html")


@bp.route("/offline")
def offline():
    return render_template("offline.html")


@bp.route("/shop/<slug>")
def shop_catalogue(slug: str):
    shop = Shop.query.filter_by(slug=slug).first_or_404()
    if not shop.catalogue_live:
        contact_url = _whatsapp_url(
            shop.whatsapp_number,
            f"Hello {shop.name}, I would like to ask about your products and prices.",
        )
        return render_template("paused.html", shop=shop, contact_url=contact_url)

    products = (
        Product.query.filter_by(shop_id=shop.id)
        .order_by(Product.category.asc(), Product.name.asc(), Product.id.asc())
        .all()
    )
    latest_update = max((item.updated_at for item in products), default=None)
    return render_template(
        "catalogue.html",
        shop=shop,
        products=products,
        latest_update=latest_update,
    )


# ---------------------------------------------------------------------------
# Shop owner / staff authentication
# ---------------------------------------------------------------------------
@bp.route("/shop/<slug>/login", methods=["GET", "POST"])
@limiter.limit("5 per 15 minutes", methods=["POST"])
@limiter.limit("20 per hour", methods=["POST"])
def shop_login(slug: str):
    shop = Shop.query.filter_by(slug=slug).first_or_404()
    next_url = safe_owner_next(request.values.get("next"), shop.slug)

    if request.method == "GET" and owner_session_valid_for(shop):
        return redirect(next_url or url_for("main.admin_inventory", slug=shop.slug))

    if request.method == "POST":
        pin = str(request.form.get("pin") or "").strip()
        if not is_valid_pin(pin):
            flash("Enter your 4 to 6 digit shop PIN.", "error")
        elif verify_pin(shop.pin_hash, pin):
            login_owner_session(shop)
            flash("Signed in. Your shop data is ready.", "success")
            return redirect(next_url or url_for("main.admin_inventory", slug=shop.slug))
        else:
            flash("Incorrect PIN. Check the PIN and try again.", "error")
        return render_template("login.html", shop=shop, next_url=next_url)

    return render_template("login.html", shop=shop, next_url=next_url)


@bp.route("/shop/<slug>/logout", methods=["POST"])
def shop_logout(slug: str):
    shop = Shop.query.filter_by(slug=slug).first_or_404()
    clear_owner_session()
    flash("You have signed out.", "success")
    return redirect(url_for("main.shop_login", slug=shop.slug))


# ---------------------------------------------------------------------------
# Inventory manager
# ---------------------------------------------------------------------------
@bp.route("/shop/<slug>/admin")
@owner_required()
def admin_inventory(shop: Shop, slug: str):
    return _render_admin(shop)


@bp.route("/shop/<slug>/admin/products", methods=["POST"])
@owner_required()
@limiter.limit("60 per minute", methods=["POST"])
def create_product(shop: Shop, slug: str):
    form_data, parsed, errors = _parse_product_form(request.form, include_stock=True)
    if errors:
        return _render_admin(
            shop,
            open_modal="add",
            form_data=form_data,
            form_errors=errors,
            status=400,
        )

    product = Product(
        shop_id=shop.id,
        name=parsed["name"],
        sku=parsed["sku"] or None,
        category=parsed["category"],
        price_kes=parsed["price_kes"],
        stock_qty=parsed["stock_qty"],
        low_stock_threshold=parsed["low_stock_threshold"],
        updated_at=utcnow(),
    )
    db.session.add(product)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return _render_admin(
            shop,
            open_modal="add",
            form_data=form_data,
            form_errors={
                "_form": "The item could not be saved because it conflicts with existing data. Check the values and try again."
            },
            status=409,
        )

    flash(f'"{product.name}" was added to your inventory.', "success")
    return redirect(url_for("main.admin_inventory", slug=shop.slug))


@bp.route("/shop/<slug>/admin/products/<int:product_id>", methods=["POST"])
@owner_required()
@limiter.limit("60 per minute", methods=["POST"])
def edit_product(shop: Shop, slug: str, product_id: int):
    product = Product.query.filter_by(id=product_id, shop_id=shop.id).first()
    if product is None:
        abort(404)

    form_data, parsed, errors = _parse_product_form(request.form, include_stock=False)
    if errors:
        return _render_admin(
            shop,
            open_modal="edit",
            form_data=form_data,
            form_errors=errors,
            edit_product_id=product.id,
            status=400,
        )

    product.name = parsed["name"]
    product.sku = parsed["sku"] or None
    product.category = parsed["category"]
    product.price_kes = parsed["price_kes"]
    product.low_stock_threshold = parsed["low_stock_threshold"]
    product.updated_at = utcnow()
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return _render_admin(
            shop,
            open_modal="edit",
            form_data=form_data,
            form_errors={
                "_form": "The item could not be updated because it conflicts with existing data. Check the values and try again."
            },
            edit_product_id=product_id,
            status=409,
        )

    flash(f'"{product.name}" was updated.', "success")
    return redirect(url_for("main.admin_inventory", slug=shop.slug))


@bp.route("/shop/<slug>/admin/products/<int:product_id>/delete", methods=["POST"])
@owner_required()
@limiter.limit("60 per minute", methods=["POST"])
def delete_product(shop: Shop, slug: str, product_id: int):
    product = Product.query.filter_by(id=product_id, shop_id=shop.id).first()
    if product is None:
        abort(404)

    name = product.name
    db.session.delete(product)
    db.session.commit()
    flash(f'"{name}" was deleted from your inventory.', "success")
    return redirect(url_for("main.admin_inventory", slug=shop.slug))


@bp.route(
    "/shop/<slug>/admin/api/products/<int:product_id>/stock", methods=["POST"]
)
@owner_required(api=True)
@limiter.limit("300 per minute", methods=["POST"])
def update_product_stock(shop: Shop, slug: str, product_id: int):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(ok=False, error="Send a JSON body with a stock change."), 400

    delta = payload.get("delta")
    if isinstance(delta, bool) or not isinstance(delta, int) or delta not in (-1, 1):
        return jsonify(ok=False, error="Stock changes must be -1 or +1."), 400

    # Atomic, tenant-scoped update. The stock_qty + delta >= 0 condition makes
    # it impossible for two concurrent requests to push stock below zero.
    stmt = (
        update(Product)
        .where(
            Product.id == product_id,
            Product.shop_id == shop.id,
            Product.stock_qty + delta >= 0,
        )
        .values(stock_qty=Product.stock_qty + delta, updated_at=utcnow())
        .execution_options(synchronize_session=False)
    )
    result = db.session.execute(stmt)

    if result.rowcount == 0:
        db.session.rollback()
        product = Product.query.filter_by(id=product_id, shop_id=shop.id).first()
        if product is None:
            return jsonify(ok=False, error="Item not found in this shop."), 404
        return (
            jsonify(
                ok=False,
                error="Stock cannot go below zero.",
                product=_stock_payload(product),
            ),
            409,
        )

    db.session.commit()
    db.session.expire_all()
    product = Product.query.filter_by(id=product_id, shop_id=shop.id).first()
    if product is None:
        return jsonify(ok=False, error="Item not found in this shop."), 404
    return jsonify(ok=True, product=_stock_payload(product))


# ---------------------------------------------------------------------------
# Debtors and creditors ledger
# ---------------------------------------------------------------------------
@bp.route("/shop/<slug>/ledger")
@owner_required()
def ledger(shop: Shop, slug: str):
    return _render_ledger(
        shop,
        _valid_filter(request.args.get("filter")),
        request.args.get("project"),
    )


@bp.route("/shop/<slug>/ledger/entries", methods=["POST"])
@owner_required()
@limiter.limit("60 per minute", methods=["POST"])
def create_ledger_entry(shop: Shop, slug: str):
    form_data, parsed, errors = _parse_ledger_form(request.form)
    if errors:
        return _render_ledger(
            shop,
            "all",
            open_modal=True,
            form_data=form_data,
            form_errors=errors,
            status=400,
        )

    today = kenya_today()
    profile = None
    credit_hold = None
    if parsed["entry_type"] == ENTRY_TYPE_DEBTOR:
        credit_hold, profile = _evaluate_credit_hold(
            shop, parsed["party_name"], parsed["amount_kes"], today
        )

    override_used = False
    if credit_hold is not None:
        if not shop.owner_override_pin_hash:
            return _render_ledger(
                shop,
                "all",
                open_modal=True,
                form_data=form_data,
                credit_hold=credit_hold,
                hold_error=(
                    "Owner override PIN is not set for this shop. Set one in "
                    "Credit controls before approving a blocked credit entry."
                ),
                status=409,
            )

        lock_seconds = _override_lock_seconds_remaining(shop.id)
        if lock_seconds > 0:
            return _render_ledger(
                shop,
                "all",
                open_modal=True,
                form_data=form_data,
                credit_hold=credit_hold,
                hold_error=_override_lock_message(lock_seconds),
                status=429,
            )

        override_pin = str(request.form.get("override_pin") or "").strip()
        if not override_pin:
            return _render_ledger(
                shop,
                "all",
                open_modal=True,
                form_data=form_data,
                credit_hold=credit_hold,
                status=409,
            )

        if not verify_pin(shop.owner_override_pin_hash, override_pin):
            locked_now = _register_override_failure(shop.id)
            if locked_now:
                lock_seconds = _override_lock_seconds_remaining(shop.id)
                error_message = (
                    "Incorrect owner override PIN. The credit entry was not saved. "
                    + _override_lock_message(lock_seconds)
                )
                status_code = 429
            else:
                raw_failures = session.get(_override_failure_key(shop.id))
                failures = raw_failures if isinstance(raw_failures, int) else 1
                attempts_left = max(OVERRIDE_PIN_MAX_FAILURES - failures, 0)
                error_message = (
                    "Incorrect owner override PIN. The credit entry was not saved. "
                    f"{attempts_left} attempt{'s' if attempts_left != 1 else ''} left "
                    "before a 5-minute lock."
                )
                status_code = 403
            return _render_ledger(
                shop,
                "all",
                open_modal=True,
                form_data=form_data,
                credit_hold=credit_hold,
                hold_error=error_message,
                status=status_code,
            )

        _clear_override_failures(shop.id)
        override_used = True

    entry = LedgerEntry(
        shop_id=shop.id,
        customer_profile_id=profile.id if profile is not None else None,
        party_name=parsed["party_name"],
        party_phone=parsed["party_phone"],
        entry_type=parsed["entry_type"],
        amount_kes=parsed["amount_kes"],
        project_site=parsed["project_site"] or None,
        notes=parsed["notes"] or None,
        due_date=parsed["due_date"],
        is_paid=False,
        created_at=utcnow(),
    )
    db.session.add(entry)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return _render_ledger(
            shop,
            "all",
            open_modal=True,
            form_data=form_data,
            form_errors={
                "_form": "The entry could not be saved. Check the values and try again."
            },
            status=409,
        )

    if override_used:
        flash(
            "Credit hold overridden with owner approval. "
            f"{entry.party_name} was added as a debtor for {format_kes(entry.amount_kes)}.",
            "warning",
        )
    else:
        kind = "debtor" if entry.entry_type == ENTRY_TYPE_DEBTOR else "supplier"
        flash(
            f"{entry.party_name} was added as a {kind} for {format_kes(entry.amount_kes)}.",
            "success",
        )
    return redirect(url_for("main.ledger", slug=shop.slug))


@bp.route("/shop/<slug>/ledger/<int:entry_id>/paid", methods=["POST"])
@owner_required()
@limiter.limit("120 per minute", methods=["POST"])
def mark_ledger_entry_paid(shop: Shop, slug: str, entry_id: int):
    entry = LedgerEntry.query.filter_by(id=entry_id, shop_id=shop.id).first()
    if entry is None:
        abort(404)

    if entry.is_paid:
        flash(f"{entry.party_name}'s entry was already marked as paid.", "info")
    else:
        entry.is_paid = True
        db.session.commit()
        flash(
            f"Marked {entry.party_name}'s entry of {format_kes(entry.amount_kes)} as paid.",
            "success",
        )

    filter_key = _valid_filter(request.form.get("filter"))
    project = _clean_spaces(request.form.get("project")) or None
    if project:
        return redirect(
            url_for("main.ledger", slug=shop.slug, filter=filter_key, project=project)
        )
    return redirect(url_for("main.ledger", slug=shop.slug, filter=filter_key))


# ---------------------------------------------------------------------------
# Credit guardrails: profiles, override PIN and payment statement settings
# ---------------------------------------------------------------------------
@bp.route("/shop/<slug>/credit")
@owner_required()
def credit_controls(shop: Shop, slug: str):
    return _render_credit(shop)


@bp.route("/shop/<slug>/credit/profiles", methods=["POST"])
@owner_required()
@limiter.limit("60 per minute", methods=["POST"])
def create_credit_profile(shop: Shop, slug: str):
    data, parsed, errors = _parse_credit_profile_form(request.form)
    name_key = buyer_name_key(parsed["name"]) if not errors else ""
    if not errors:
        existing = CustomerCreditProfile.query.filter_by(
            shop_id=shop.id, name_key=name_key
        ).first()
        if existing is not None:
            errors["name"] = (
                "A credit profile for this buyer already exists. "
                "Edit the existing profile instead."
            )
    if errors:
        return _render_credit(
            shop,
            open_modal="add",
            form_data=data,
            form_errors=errors,
            status=400,
        )

    now = utcnow()
    profile = CustomerCreditProfile(
        shop_id=shop.id,
        name=parsed["name"],
        name_key=name_key,
        phone=parsed["phone"],
        credit_limit_kes=parsed["credit_limit_kes"],
        created_at=now,
        updated_at=now,
    )
    try:
        db.session.add(profile)
        db.session.flush()
        for entry in LedgerEntry.query.filter_by(shop_id=shop.id).all():
            if (
                entry.customer_profile_id is None
                and buyer_name_key(entry.party_name) == profile.name_key
            ):
                entry.customer_profile_id = profile.id
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return _render_credit(
            shop,
            open_modal="add",
            form_data=data,
            form_errors={
                "name": "A credit profile for this buyer already exists. Edit the existing profile instead."
            },
            status=409,
        )

    flash(
        f"Credit limit for {profile.name} set to {format_kes(profile.credit_limit_kes)}.",
        "success",
    )
    return redirect(url_for("main.credit_controls", slug=shop.slug))


@bp.route("/shop/<slug>/credit/profiles/<int:profile_id>", methods=["POST"])
@owner_required()
@limiter.limit("60 per minute", methods=["POST"])
def edit_credit_profile(shop: Shop, slug: str, profile_id: int):
    profile = CustomerCreditProfile.query.filter_by(
        id=profile_id, shop_id=shop.id
    ).first()
    if profile is None:
        abort(404)

    data, parsed, errors = _parse_credit_profile_form(request.form)
    new_key = buyer_name_key(parsed["name"]) if not errors else ""
    if not errors and new_key:
        clash = CustomerCreditProfile.query.filter(
            CustomerCreditProfile.shop_id == shop.id,
            CustomerCreditProfile.name_key == new_key,
            CustomerCreditProfile.id != profile.id,
        ).first()
        if clash is not None:
            errors["name"] = "Another credit profile already uses this buyer name."
    if errors:
        return _render_credit(
            shop,
            open_modal="edit",
            form_data=data,
            form_errors=errors,
            edit_profile_id=profile.id,
            status=400,
        )

    old_key = profile.name_key
    for entry in LedgerEntry.query.filter_by(shop_id=shop.id).all():
        if entry.customer_profile_id is None:
            entry_key = buyer_name_key(entry.party_name)
            if entry_key == old_key or entry_key == new_key:
                entry.customer_profile_id = profile.id

    profile.name = parsed["name"]
    profile.name_key = new_key
    profile.phone = parsed["phone"]
    profile.credit_limit_kes = parsed["credit_limit_kes"]
    profile.updated_at = utcnow()
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return _render_credit(
            shop,
            open_modal="edit",
            form_data=data,
            form_errors={
                "name": "Another credit profile already uses this buyer name."
            },
            edit_profile_id=profile.id,
            status=409,
        )

    flash(
        f"Credit profile for {profile.name} updated. Limit: {format_kes(profile.credit_limit_kes)}.",
        "success",
    )
    return redirect(url_for("main.credit_controls", slug=shop.slug))


@bp.route("/shop/<slug>/credit/override-pin", methods=["POST"])
@owner_required()
@limiter.limit("10 per minute", methods=["POST"])
def update_override_pin(shop: Shop, slug: str):
    errors: dict[str, str] = {}
    current_pin = str(request.form.get("current_override_pin") or "").strip()
    new_pin = str(request.form.get("new_override_pin") or "").strip()
    confirm_pin = str(request.form.get("new_override_pin_confirm") or "").strip()

    if shop.owner_override_pin_hash:
        if not is_valid_pin(current_pin):
            errors["current_override_pin"] = "Enter your current owner override PIN."
        elif not verify_pin(shop.owner_override_pin_hash, current_pin):
            errors["current_override_pin"] = (
                "The current owner override PIN is incorrect."
            )

    if not is_valid_pin(new_pin):
        errors["new_override_pin"] = (
            "The new override PIN must be 4 to 6 digits (numbers only)."
        )
    elif new_pin != confirm_pin:
        errors["new_override_pin_confirm"] = "The two new PINs do not match."
    elif verify_pin(shop.pin_hash, new_pin):
        errors["new_override_pin"] = (
            "Choose an owner override PIN that is different from the regular staff PIN."
        )

    if errors:
        return _render_credit(shop, override_errors=errors, status=400)

    shop.owner_override_pin_hash = hash_pin(new_pin)
    db.session.commit()
    flash(
        "Owner override PIN saved. Use it only when you approve a blocked credit hold.",
        "success",
    )
    return redirect(url_for("main.credit_controls", slug=shop.slug))


@bp.route("/shop/<slug>/credit/payment-details", methods=["POST"])
@owner_required()
@limiter.limit("30 per minute", methods=["POST"])
def update_payment_details(shop: Shop, slug: str):
    raw = _clean_spaces(request.form.get("mpesa_payment_details"))
    errors: dict[str, str] = {}
    if len(raw) > MAX_MPESA_DETAILS:
        errors["mpesa_payment_details"] = (
            f"M-Pesa payment details must be {MAX_MPESA_DETAILS} characters or fewer."
        )
    if errors:
        return _render_credit(
            shop,
            payment_errors=errors,
            payment_value=raw,
            status=400,
        )

    shop.mpesa_payment_details = raw or None
    db.session.commit()
    flash("M-Pesa payment details saved for WhatsApp statements.", "success")
    return redirect(url_for("main.credit_controls", slug=shop.slug))


# ---------------------------------------------------------------------------
# Master Control (super admin)
# ---------------------------------------------------------------------------
@bp.route("/master-control/login", methods=["GET", "POST"])
@limiter.limit("5 per 15 minutes", methods=["POST"])
@limiter.limit("20 per hour", methods=["POST"])
def master_login():
    next_url = safe_master_next(request.values.get("next"))
    configured = master_is_configured()

    if request.method == "GET" and master_session_valid():
        return redirect(next_url or url_for("main.master_control"))

    if request.method == "POST":
        if not configured:
            flash(
                "Master Control is not configured on this server. Set SUPER_ADMIN_USERNAME and SUPER_ADMIN_PASSWORD_HASH.",
                "error",
            )
            return (
                render_template(
                    "master_login.html",
                    next_url=next_url,
                    master_configured=False,
                ),
                503,
            )

        username = str(request.form.get("username") or "").strip()
        password = str(request.form.get("password") or "")
        if not username or not password:
            flash("Enter your username and password.", "error")
        elif verify_master_credentials(username, password):
            login_master_session()
            flash("Welcome back to Master Control.", "success")
            return redirect(next_url or url_for("main.master_control"))
        else:
            flash("Invalid username or password.", "error")

        return render_template(
            "master_login.html", next_url=next_url, master_configured=True
        )

    return render_template(
        "master_login.html", next_url=next_url, master_configured=configured
    )


@bp.route("/master-control/logout", methods=["POST"])
def master_logout():
    clear_master_session()
    flash("You have signed out of Master Control.", "success")
    return redirect(url_for("main.master_login"))


@bp.route("/master-control")
@master_required
def master_control():
    return _render_master_panel()


@bp.route("/master-control/shops", methods=["POST"])
@master_required
@limiter.limit("20 per minute", methods=["POST"])
def master_create_shop():
    form_data = {
        "name": _clean_spaces(request.form.get("name")),
        "category": _clean_spaces(request.form.get("category")),
        "whatsapp_number": _clean_spaces(request.form.get("whatsapp_number")),
        "owner_name": _clean_spaces(request.form.get("owner_name")),
        "owner_phone": _clean_spaces(request.form.get("owner_phone")),
    }
    errors: dict[str, str] = {}

    name = _clean_text_field(
        form_data["name"], field="name", label="Shop name", errors=errors, max_length=120
    )
    category = _clean_text_field(
        form_data["category"],
        field="category",
        label="Shop category",
        errors=errors,
        max_length=80,
    )
    owner_name = _clean_text_field(
        form_data["owner_name"],
        field="owner_name",
        label="Owner name",
        errors=errors,
        max_length=120,
    )

    whatsapp = _normalize_whatsapp_number(form_data["whatsapp_number"])
    if not form_data["whatsapp_number"]:
        errors["whatsapp_number"] = "The shop WhatsApp number is required."
    elif whatsapp is None:
        errors["whatsapp_number"] = (
            "Enter the WhatsApp number as 2547XXXXXXXX (12 digits, no plus sign)."
        )

    owner_phone = _normalize_kenyan_phone(form_data["owner_phone"])
    if not form_data["owner_phone"]:
        errors["owner_phone"] = "The owner's phone number is required for M-Pesa verification."
    elif owner_phone is None:
        errors["owner_phone"] = (
            "Enter a valid Kenyan phone number, for example 0712 345 678."
        )

    pin = str(request.form.get("pin") or "").strip()
    pin_confirm = str(request.form.get("pin_confirm") or "").strip()
    if not is_valid_pin(pin):
        errors["pin"] = "The initial PIN must be 4 to 6 digits (numbers only)."
    elif pin != pin_confirm:
        errors["pin_confirm"] = "The two PINs do not match."

    if errors:
        return _render_master_panel(
            open_modal="create",
            form_data=form_data,
            form_errors=errors,
            status=400,
        )

    slug = _unique_shop_slug(name)
    shop = Shop(
        slug=slug,
        name=name,
        category=category,
        whatsapp_number=whatsapp,
        owner_name=owner_name,
        owner_phone=owner_phone,
        pin_hash=hash_pin(pin),
        is_active=True,
    )
    db.session.add(shop)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return _render_master_panel(
            open_modal="create",
            form_data=form_data,
            form_errors={
                "_form": "The shop could not be created because its name or URL clashed with another new shop. Please try again."
            },
            status=409,
        )

    flash(
        f'"{shop.name}" was created at /shop/{shop.slug} with a 14-day subscription. '
        "Share the PIN with the owner securely.",
        "success",
    )
    return redirect(url_for("main.master_control"))


@bp.route("/master-control/shops/<int:shop_id>/extend", methods=["POST"])
@master_required
@limiter.limit("60 per minute", methods=["POST"])
def master_extend_shop(shop_id: int):
    days_raw = str(request.form.get("days") or "").strip()
    if days_raw not in {"14", "30"}:
        flash("Choose either a 14-day or a 30-day extension.", "error")
        return redirect(url_for("main.master_control"))

    shop = db.session.get(Shop, shop_id)
    if shop is None:
        abort(404)

    days = int(days_raw)
    now = utcnow()
    current_expiry = shop.expires_at_utc
    base = current_expiry if current_expiry > now else now
    new_expiry = base + timedelta(days=days)
    shop.subscription_expires_at = new_expiry
    db.session.commit()

    expiry_label = format_datetime_ke(new_expiry)
    if shop.is_active:
        flash(
            f"{shop.name} was extended by {days} days. New expiry: {expiry_label}.",
            "success",
        )
    else:
        flash(
            f"{shop.name} was extended by {days} days. New expiry: {expiry_label}. "
            "The shop is still paused; unpause it to make the catalogue live.",
            "warning",
        )
    return redirect(url_for("main.master_control"))


@bp.route("/master-control/shops/<int:shop_id>/toggle", methods=["POST"])
@master_required
@limiter.limit("60 per minute", methods=["POST"])
def master_toggle_shop(shop_id: int):
    shop = db.session.get(Shop, shop_id)
    if shop is None:
        abort(404)

    shop.is_active = not shop.is_active
    db.session.commit()

    if shop.is_active:
        if shop.is_subscription_expired:
            flash(
                f"{shop.name} was unpaused, but its subscription is expired. "
                "Extend the subscription to make the catalogue live again.",
                "warning",
            )
        else:
            flash(f"{shop.name} is now active. Its catalogue is live.", "success")
    else:
        flash(
            f"{shop.name} is now paused. Customers will see the renewal notice instead of the catalogue.",
            "warning",
        )
    return redirect(url_for("main.master_control"))


@bp.route("/master-control/shops/<int:shop_id>/reset-pin", methods=["POST"])
@master_required
@limiter.limit("30 per minute", methods=["POST"])
def master_reset_shop_pin(shop_id: int):
    shop = db.session.get(Shop, shop_id)
    if shop is None:
        abort(404)

    new_pin = str(request.form.get("new_pin") or "").strip()
    confirm_pin = str(request.form.get("new_pin_confirm") or "").strip()
    errors: dict[str, str] = {}

    if not is_valid_pin(new_pin):
        errors["new_pin"] = "The new PIN must be 4 to 6 digits (numbers only)."
    elif new_pin != confirm_pin:
        errors["new_pin_confirm"] = "The two PINs do not match."

    if errors:
        return _render_master_panel(
            open_modal="reset-pin",
            form_errors=errors,
            reset_shop_id=shop.id,
            status=400,
        )

    shop.pin_hash = hash_pin(new_pin)
    db.session.commit()
    flash(
        f"PIN reset for {shop.name}. Existing admin sessions for this shop were signed out.",
        "success",
    )
    return redirect(url_for("main.master_control"))


# ---------------------------------------------------------------------------
# Error helpers
# ---------------------------------------------------------------------------
def wants_json_response() -> bool:
    if request.is_json:
        return True
    if request.headers.get("X-Requested-With") == "fetch":
        return True
    best = request.accept_mimetypes.best_match(["application/json", "text/html"])
    return (
        best == "application/json"
        and request.accept_mimetypes[best] > request.accept_mimetypes["text/html"]
    )


def _error_response(code: int, title: str, message: str):
    if wants_json_response():
        return jsonify(ok=False, error=message, code=code), code
    return (
        render_template("error.html", code=code, title=title, message=message),
        code,
    )


def _ensure_schema_compatibility() -> None:
    """Add credit-guardrail columns to databases created by an earlier version.

    ``db.create_all`` creates new tables but never changes existing ones. This
    small additive upgrade keeps existing shop data while adding the new shop
    and ledger columns and indexes.
    """
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())
    if db.engine.dialect.name not in {"sqlite", "postgresql"}:
        return

    statements: list[str] = []
    if "shops" in tables:
        shop_columns = {column["name"] for column in inspector.get_columns("shops")}
        if "owner_override_pin_hash" not in shop_columns:
            statements.append(
                "ALTER TABLE shops ADD COLUMN owner_override_pin_hash VARCHAR(255)"
            )
        if "mpesa_payment_details" not in shop_columns:
            statements.append(
                "ALTER TABLE shops ADD COLUMN mpesa_payment_details VARCHAR(200)"
            )

    if "ledger_entries" in tables:
        ledger_columns = {
            column["name"] for column in inspector.get_columns("ledger_entries")
        }
        if "project_site" not in ledger_columns:
            statements.append(
                "ALTER TABLE ledger_entries ADD COLUMN project_site VARCHAR(120)"
            )
        if "customer_profile_id" not in ledger_columns:
            statements.append(
                "ALTER TABLE ledger_entries ADD COLUMN customer_profile_id INTEGER "
                "REFERENCES customer_credit_profiles(id) ON DELETE SET NULL"
            )

    with db.engine.begin() as connection:
        for statement in statements:
            connection.execute(text(statement))
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_ledger_entries_shop_project "
                "ON ledger_entries (shop_id, project_site)"
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_ledger_entries_customer_profile_id "
                "ON ledger_entries (customer_profile_id)"
            )
        )


def register_error_handlers(flask_app: Flask) -> None:
    @flask_app.errorhandler(CSRFError)
    def handle_csrf_error(error: CSRFError):
        return _error_response(
            400,
            "Security check failed",
            "Your form session expired, or the security token was missing. "
            "Go back, refresh the page and try again.",
        )

    @flask_app.errorhandler(400)
    def handle_bad_request(error):
        return _error_response(
            400,
            "That request could not be understood",
            "Check the information you sent and try again.",
        )

    @flask_app.errorhandler(403)
    def handle_forbidden(error):
        return _error_response(
            403,
            "Access denied",
            "You do not have access to this page. Sign in with the correct shop PIN or Master Control account.",
        )

    @flask_app.errorhandler(404)
    def handle_not_found(error):
        message = "We could not find that page. Check the link, or return to the DukaFlow home page."
        if wants_json_response():
            return jsonify(ok=False, error=message, code=404), 404
        return render_template("404.html", code=404, title="Page not found", message=message), 404

    @flask_app.errorhandler(405)
    def handle_method_not_allowed(error):
        return _error_response(
            405,
            "Action not allowed",
            "That action is not allowed on this page. Go back and use the buttons or forms provided.",
        )

    @flask_app.errorhandler(413)
    def handle_payload_too_large(error):
        return _error_response(
            413,
            "Request too large",
            "The information sent was too large. Shorten it and try again.",
        )

    @flask_app.errorhandler(429)
    def handle_rate_limited(error):
        return _error_response(
            429,
            "Too many requests",
            "Please wait a minute before you try again.",
        )

    @flask_app.errorhandler(500)
    def handle_server_error(error):
        try:
            db.session.rollback()
        except Exception:  # pragma: no cover - rollback must never mask the 500
            pass
        current_app.logger.exception("Unhandled server error on %s", request.path)
        message = "An unexpected error happened on our side. Please try again in a moment."
        if wants_json_response():
            return jsonify(ok=False, error=message, code=500), 500
        return render_template("500.html", code=500, title="Something went wrong", message=message), 500

    @flask_app.errorhandler(HTTPException)
    def handle_http_exception(error: HTTPException):
        code = error.code or 500
        if code == 500:
            return handle_server_error(error)
        return _error_response(
            code,
            "Request could not be completed",
            error.description or "Please try again.",
        )


# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------
def create_app(config_override: dict | None = None) -> Flask:
    flask_app = Flask(__name__)
    overrides = dict(config_override or {})

    configured_env = str(
        overrides.get("APP_ENV", os.getenv("APP_ENV", os.getenv("FLASK_ENV", "development")))
    ).strip().lower()
    is_production = configured_env in {"production", "prod"}

    app_env_paybill = re.sub(r"\D", "", os.getenv("MPESA_PAYBILL", ""))
    app_env_support = _normalize_kenyan_phone(os.getenv("SUPPORT_WHATSAPP", "")) or ""

    default_config = {
        "APP_ENV": configured_env,
        "SECRET_KEY": os.getenv("SECRET_KEY", "").strip(),
        "SQLALCHEMY_DATABASE_URI": os.getenv("DATABASE_URL", "").strip()
        or _default_database_uri(),
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "SQLALCHEMY_ENGINE_OPTIONS": {"pool_pre_ping": True},
        "MAX_CONTENT_LENGTH": MAX_CONTENT_LENGTH,
        "MAX_FORM_MEMORY_SIZE": MAX_CONTENT_LENGTH,
        "SESSION_COOKIE_NAME": "dukaflow_session",
        "SESSION_COOKIE_HTTPONLY": True,
        "SESSION_COOKIE_SAMESITE": "Lax",
        "SESSION_COOKIE_SECURE": _env_bool("SESSION_COOKIE_SECURE", is_production),
        "PERMANENT_SESSION_LIFETIME": timedelta(hours=8),
        # Flask-WTF 1.3 expects the CSRF lifetime in seconds.
        "WTF_CSRF_TIME_LIMIT": 8 * 60 * 60,
        "WTF_CSRF_SSL_STRICT": True,
        "PREFERRED_URL_SCHEME": "https" if is_production else "http",
        "SUPER_ADMIN_USERNAME": os.getenv("SUPER_ADMIN_USERNAME", "").strip(),
        "SUPER_ADMIN_PASSWORD_HASH": os.getenv("SUPER_ADMIN_PASSWORD_HASH", "").strip(),
        "MPESA_PAYBILL": app_env_paybill,
        "SUPPORT_WHATSAPP": app_env_support,
        "AUTO_SEED": _env_bool("AUTO_SEED", True),
        "RATELIMIT_ENABLED": _env_bool("RATELIMIT_ENABLED", True),
        "RATELIMIT_STORAGE_URI": os.getenv("RATELIMIT_STORAGE_URI", "memory://").strip()
        or "memory://",
        "RATELIMIT_HEADERS_ENABLED": True,
    }
    default_config.update(overrides)
    flask_app.config.update(default_config)

    # Normalise database URL and apply production guards after overrides.
    flask_app.config["SQLALCHEMY_DATABASE_URI"] = _normalize_database_uri(
        str(flask_app.config["SQLALCHEMY_DATABASE_URI"])
    )
    effective_env = str(
        flask_app.config.get("APP_ENV") or os.getenv("FLASK_ENV", "development")
    ).strip().lower()
    is_production = effective_env in {"production", "prod"}

    generated_secret = False
    if not flask_app.config.get("SECRET_KEY"):
        if is_production:
            raise RuntimeError(
                "SECRET_KEY must be set to a long random value when APP_ENV=production."
            )
        flask_app.config["SECRET_KEY"] = secrets.token_hex(32)
        generated_secret = True
    elif is_production and len(str(flask_app.config["SECRET_KEY"])) < 32:
        raise RuntimeError("SECRET_KEY must be at least 32 characters in production.")

    if is_production and flask_app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
        flask_app.logger.warning(
            "DukaFlow is running in production with SQLite. Set DATABASE_URL for PostgreSQL before scaling."
        )

    logging.basicConfig(level=logging.INFO)

    proxy_count = _parse_proxy_count()
    if proxy_count:
        flask_app.wsgi_app = ProxyFix(
            flask_app.wsgi_app, x_for=proxy_count, x_proto=proxy_count
        )

    db.init_app(flask_app)
    csrf.init_app(flask_app)
    limiter.init_app(flask_app)

    flask_app.register_blueprint(bp)
    register_error_handlers(flask_app)
    flask_app.jinja_env.trim_blocks = True
    flask_app.jinja_env.lstrip_blocks = True

    flask_app.add_template_filter(format_kes, "kes")
    flask_app.add_template_filter(format_date_ke, "date_ke")
    flask_app.add_template_filter(format_datetime_ke, "datetime_ke")
    flask_app.add_template_filter(_format_phone, "phone_fmt")

    @flask_app.context_processor
    def inject_template_globals() -> dict:
        support = _normalize_kenyan_phone(
            current_app.config.get("SUPPORT_WHATSAPP") or ""
        )
        raw_paybill = re.sub(
            r"\D", "", str(current_app.config.get("MPESA_PAYBILL") or "")
        )
        paybill = raw_paybill if 5 <= len(raw_paybill) <= 10 else ""
        return {
            "current_year": utcnow().astimezone(NAIROBI_TZ).year,
            "master_configured": master_is_configured(),
            "mpesa_paybill": paybill,
            "support_whatsapp": support or "",
            "category_suggestions": CATEGORY_SUGGESTIONS,
            "max_kes": MAX_KES,
        }

    @flask_app.after_request
    def add_security_headers(response):
        headers = response.headers
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        )
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        if request.is_secure:
            headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )

        if request.path == "/static/sw.js":
            headers["Service-Worker-Allowed"] = "/"
            headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
        elif request.path.startswith("/static/") and response.status_code in (200, 206, 304):
            headers["Cache-Control"] = "public, max-age=86400"
        elif request.path == "/offline" and response.status_code == 200:
            headers["Cache-Control"] = "public, max-age=3600"
        else:
            headers["Cache-Control"] = "no-store"
            headers.setdefault("Pragma", "no-cache")
        return response

    if generated_secret:
        flask_app.logger.warning(
            "SECRET_KEY is not set. Using a random development key; sessions will reset when the server restarts."
        )

    # Create tables and seed the demo shop on an empty database. AUTO_SEED=0
    # skips the demo seed but still creates missing tables.
    from seed import seed_database

    with flask_app.app_context():
        db.create_all()
        _ensure_schema_compatibility()
        if flask_app.config.get("AUTO_SEED"):
            seed_database()

    return flask_app


# WSGI entry point for `gunicorn app:app` and `flask --app app run`.
app = create_app()


if __name__ == "__main__":
    flask_app = app
    port = int(os.getenv("PORT", "5000"))
    debug = _env_bool("FLASK_DEBUG", False)
    flask_app.run(host="127.0.0.1", port=port, debug=debug)
