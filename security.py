"""Security helpers for DukaFlow.

This module owns:
* PIN and password hashing / verification (Werkzeug, scrypt)
* CSRF protection and rate limiting objects
* owner and super-admin session helpers
* tenant-isolation decorators for shop admins and the master control panel
* safe redirect validation
"""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from functools import wraps
from typing import Any, Callable
from urllib.parse import urlsplit

from flask import abort, current_app, jsonify, redirect, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

# ---------------------------------------------------------------------------
# Tunable security constants
# ---------------------------------------------------------------------------
PIN_PATTERN = re.compile(r"^\d{4,6}$")
OWNER_SESSION_HOURS = 8
MASTER_SESSION_HOURS = 2

OWNER_SESSION_KEYS = (
    "owner_shop_id",
    "owner_slug",
    "owner_auth_at",
    "owner_pin_fp",
)
MASTER_SESSION_KEYS = (
    "master_authenticated",
    "master_auth_at",
    "master_fp",
)

csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=[], headers_enabled=True)


# ---------------------------------------------------------------------------
# Hashing and PIN helpers
# ---------------------------------------------------------------------------
def hash_secret(secret: str) -> str:
    """Hash a PIN or password with Werkzeug's memory-hard scrypt method."""
    return generate_password_hash(secret, method="scrypt")


def verify_secret(secret_hash: str, candidate: str) -> bool:
    """Check a PIN or password against a stored hash without raising."""
    if not secret_hash or not isinstance(candidate, str):
        return False
    try:
        return check_password_hash(secret_hash, candidate)
    except (ValueError, TypeError):
        return False


def hash_pin(pin: str) -> str:
    return hash_secret(pin)


def verify_pin(pin_hash: str, pin: str) -> bool:
    return verify_secret(pin_hash, pin)


def is_valid_pin(pin: Any) -> bool:
    """A shop PIN must be 4 to 6 digits, stored as a string to keep zeros."""
    return isinstance(pin, str) and PIN_PATTERN.fullmatch(pin) is not None


def secret_fingerprint(secret_hash: str) -> str:
    """Return a short one-way fingerprint of a stored hash.

    Sessions carry this fingerprint. If a PIN or the master password hash is
    changed, old sessions stop matching and are rejected immediately.
    """
    return hashlib.sha256((secret_hash or "").encode("utf-8")).hexdigest()[:32]


# ---------------------------------------------------------------------------
# Session freshness and login state
# ---------------------------------------------------------------------------
def _session_is_fresh(timestamp_key: str, max_age_hours: int) -> bool:
    issued_at = session.get(timestamp_key)
    if not isinstance(issued_at, (int, float)) or isinstance(issued_at, bool):
        return False
    age = time.time() - float(issued_at)
    return 0 <= age <= max_age_hours * 3600


def clear_owner_session() -> None:
    for key in OWNER_SESSION_KEYS:
        session.pop(key, None)


def clear_master_session() -> None:
    for key in MASTER_SESSION_KEYS:
        session.pop(key, None)


def login_owner_session(shop) -> None:  # noqa: ANN001
    """Start a clean owner session (session.clear prevents fixation)."""
    session.clear()
    session.permanent = True
    session["owner_shop_id"] = shop.id
    session["owner_slug"] = shop.slug
    session["owner_auth_at"] = time.time()
    session["owner_pin_fp"] = shop.pin_fingerprint


def owner_session_valid_for(shop) -> bool:  # noqa: ANN001
    """Check an existing owner session for one shop without side effects."""
    if session.get("owner_shop_id") != shop.id:
        return False
    if session.get("owner_slug") != shop.slug:
        return False
    if not _session_is_fresh("owner_auth_at", OWNER_SESSION_HOURS):
        return False
    stored_fp = session.get("owner_pin_fp") or ""
    return hmac.compare_digest(stored_fp, shop.pin_fingerprint)


# ---------------------------------------------------------------------------
# Master credentials
# ---------------------------------------------------------------------------
def master_credentials() -> tuple[str, str]:
    username = str(current_app.config.get("SUPER_ADMIN_USERNAME") or "").strip()
    password_hash = str(current_app.config.get("SUPER_ADMIN_PASSWORD_HASH") or "").strip()
    return username, password_hash


def master_is_configured() -> bool:
    username, password_hash = master_credentials()
    return bool(username and password_hash)


def master_session_valid() -> bool:
    if not master_is_configured():
        return False
    if session.get("master_authenticated") is not True:
        return False
    if not _session_is_fresh("master_auth_at", MASTER_SESSION_HOURS):
        return False
    _, password_hash = master_credentials()
    stored_fp = session.get("master_fp") or ""
    return hmac.compare_digest(stored_fp, secret_fingerprint(password_hash))


def verify_master_credentials(username: str, password: str) -> bool:
    """Verify the super-admin username and password from the environment.

    The password hash is always checked (when configured) so a wrong username
    does not return noticeably faster than a wrong password.
    """
    expected_username, password_hash = master_credentials()
    if not expected_username or not password_hash:
        return False
    password_ok = verify_secret(password_hash, password)
    username_ok = hmac.compare_digest(
        username.encode("utf-8"), expected_username.encode("utf-8")
    )
    return bool(password_ok and username_ok)


def login_master_session() -> None:
    """Start a clean master-control session."""
    _, password_hash = master_credentials()
    session.clear()
    session.permanent = True
    session["master_authenticated"] = True
    session["master_auth_at"] = time.time()
    session["master_fp"] = secret_fingerprint(password_hash)


# ---------------------------------------------------------------------------
# Safe next-URL handling
# ---------------------------------------------------------------------------
def _no_unsafe_characters(target: str) -> bool:
    return "\\" not in target and not any(ord(ch) < 32 for ch in target)


def safe_owner_next(target: str | None, slug: str) -> str | None:
    """Allow redirects only inside this shop's admin area."""
    if not target or not isinstance(target, str) or not _no_unsafe_characters(target):
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    prefix = f"/shop/{slug}/"
    if not parts.path.startswith(prefix):
        return None
    if parts.path.startswith((f"{prefix}login", f"{prefix}logout")):
        return None
    if ".." in parts.path:
        return None
    return parts.path + (f"?{parts.query}" if parts.query else "")


def safe_master_next(target: str | None) -> str | None:
    """Allow redirects only inside Master Control, never back to login."""
    if not target or not isinstance(target, str) or not _no_unsafe_characters(target):
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return None
    if not (parts.path == "/master-control" or parts.path.startswith("/master-control/")):
        return None
    if parts.path.startswith("/master-control/login") or ".." in parts.path:
        return None
    return parts.path + (f"?{parts.query}" if parts.query else "")


# ---------------------------------------------------------------------------
# Decorators
# ---------------------------------------------------------------------------
def owner_required(*, api: bool = False) -> Callable:
    """Protect a shop-admin route and enforce tenant isolation.

    The shop is loaded from the URL slug, then the session's shop id, slug,
    age and PIN fingerprint must all match. A valid session for shop A can
    never read or change shop B. API callers receive JSON errors instead of
    redirects.
    """

    def decorator(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            from models import Shop  # local import avoids a circular import

            slug = kwargs.get("slug")
            shop = Shop.query.filter_by(slug=slug).first() if slug else None
            if shop is None:
                if api:
                    return jsonify(ok=False, error="Shop not found."), 404
                abort(404)

            shop_id = session.get("owner_shop_id")
            if shop_id is None:
                if api:
                    return jsonify(ok=False, error="Please sign in again."), 401
                next_url = request.full_path if request.query_string else request.path
                return redirect(
                    url_for("main.shop_login", slug=shop.slug, next=next_url)
                )

            if shop_id != shop.id or session.get("owner_slug") != shop.slug:
                # A different tenant's session must not be touched or honored.
                if api:
                    return jsonify(ok=False, error="You do not have access to this shop."), 403
                abort(403)

            if not owner_session_valid_for(shop):
                # Expired session, missing timestamp, or PIN changed.
                clear_owner_session()
                if api:
                    return jsonify(ok=False, error="Please sign in again."), 401
                return redirect(url_for("main.shop_login", slug=shop.slug))

            return view(shop, *args, **kwargs)

        return wrapped

    return decorator


def master_required(view: Callable) -> Callable:
    """Protect Master Control with the separate, shorter-lived admin session."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not master_session_valid():
            clear_master_session()
            next_url = request.full_path if request.query_string else request.path
            if request.method != "GET":
                next_url = None
            return redirect(url_for("main.master_login", next=next_url))
        return view(*args, **kwargs)

    return wrapped
