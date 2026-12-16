
import secrets
from functools import wraps
from decimal import Decimal, InvalidOperation

from flask import (
    Blueprint,
    request,
    jsonify,
    session,
    redirect,
    url_for,
    flash,
)
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError,
)

from app.store import PeopleStore
from app.portal_store import PortalStore


bp = Blueprint("routes", __name__)

store = PeopleStore()
portal_store = PortalStore()
hasher = PasswordHasher()


# ==================================================
# COMMON HELPERS
# ==================================================

def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@bp.app_context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


def csrf_valid():
    supplied = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRF-Token", "")
    )
    expected = session.get("_csrf", "")

    return bool(
        supplied
        and expected
        and secrets.compare_digest(supplied, expected)
    )


def current_user_id():
    return session.get("user_id")


def authenticated(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user_id():
            if request.path.startswith("/api/"):
                return jsonify({
                    "error": "authentication_required"
                }), 401

            return redirect(url_for("login_page"))

        return fn(*args, **kwargs)

    return wrapper


def safe_activity(activity_type, description):
    """Record activity without exposing internal errors to customers."""
    try:
        portal_store.log_activity(
            current_user_id(),
            activity_type,
            description,
        )
    except Exception:
        bp.logger.exception("Unable to record customer activity")


def rows_to_dicts(rows, fields):
    return [
        dict(zip(fields, row))
        for row in rows
    ]


# ==================================================
# CUSTOMER REGISTRATION
# ==================================================

@bp.post("/auth/register")
def register():

    if not csrf_valid():
        return "Invalid form token", 400

    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    address = request.form.get("address", "").strip()

    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if (
        not name
        or len(name) > 150
        or len(phone) > 30
        or len(address) > 500
        or not store.valid_email(email)
        or len(password) < 12
        or len(password) > 128
        or password != confirm_password
    ):
        flash("Please check your registration details.")
        return redirect(url_for("register_page"))

    profile = {
        "name": name,
        "email": email,
        "phone": phone,
        "address": address,
    }

    try:
        if store.email_exists(email):
            flash("An account with this email already exists.")
            return redirect(url_for("register_page"))

        user_id = secrets.token_urlsafe(20)
        password_hash = hasher.hash(password)

        store.create_user(
            user_id,
            profile,
            password_hash,
        )

        session.clear()
        session["user_id"] = user_id
        session["_csrf"] = secrets.token_urlsafe(32)
        session.permanent = True

        safe_activity(
            "account_registered",
            "Customer account created",
        )

        return redirect(url_for("dashboard_page"))

    except Exception:
        bp.logger.exception("Customer registration failed")
        flash("Registration could not be completed. Please try again.")
        return redirect(url_for("register_page"))


# ==================================================
# CUSTOMER LOGIN
# ==================================================

@bp.post("/auth/login")
def login():

    if not csrf_valid():
        return "Invalid form token", 400

    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    if not store.valid_email(email) or not password:
        flash("Email or password is incorrect.")
        return redirect(url_for("login_page"))

    try:
        record = store.get_login_record(email)

        if not record:
            flash("Email or password is incorrect.")
            return redirect(url_for("login_page"))

        try:
            hasher.verify(
                record["password_hash"],
                password,
            )

        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError,
        ):
            flash("Email or password is incorrect.")
            return redirect(url_for("login_page"))

        if hasher.check_needs_rehash(record["password_hash"]):
            store.update_password_hash(
                record["user_id"],
                hasher.hash(password),
            )

        session.clear()
        session["user_id"] = record["user_id"]
        session["_csrf"] = secrets.token_urlsafe(32)
        session.permanent = True

        safe_activity(
            "login",
            "Customer logged in",
        )

        return redirect(url_for("dashboard_page"))

    except Exception:
        bp.logger.exception("Customer login failed")
        flash("Unable to complete login. Please try again.")
        return redirect(url_for("login_page"))


# ==================================================
# CURRENT CUSTOMER PROFILE
# ==================================================

@bp.get("/api/v1/me")
@authenticated
def me():

    profile = store.get_profile(current_user_id())
    return jsonify(profile)


@bp.put("/api/v1/me")
@authenticated
def update_me():

    if not csrf_valid():
        return jsonify({"error": "csrf_failed"}), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request"}), 400

    allowed_fields = {
        "name",
        "phone",
        "address",
    }

    if not data or set(data) - allowed_fields:
        return jsonify({"error": "unsupported_fields"}), 400

    profile = store.get_profile(current_user_id())

    limits = {
        "name": 150,
        "phone": 30,
        "address": 500,
    }

    for key, value in data.items():

        if not isinstance(value, str):
            return jsonify({
                "error": "invalid_field_value",
                "field": key,
            }), 400

        value = value.strip()

        if len(value) > limits[key]:
            return jsonify({
                "error": "field_too_long",
                "field": key,
            }), 400

        if key == "name" and not value:
            return jsonify({"error": "name_required"}), 400

        profile[key] = value

    try:
        store.update_profile(current_user_id(), profile)

        safe_activity(
            "profile_updated",
            "Customer profile updated",
        )

        return jsonify({
            "message": "Profile updated successfully"
        })

    except Exception:
        bp.logger.exception("Profile update failed")
        return jsonify({"error": "profile_update_failed"}), 500


# ==================================================
# CUSTOMER ACTIVITIES
# ==================================================

@bp.get("/api/v1/activities")
@authenticated
def customer_activities():

    rows = portal_store.activities(current_user_id())

    fields = [
        "activity_id",
        "activity_type",
        "description",
        "created_at",
    ]

    return jsonify(rows_to_dicts(rows, fields))


# ==================================================
# CUSTOMER TRANSACTIONS
# ==================================================

@bp.get("/api/v1/transactions")
@authenticated
def customer_transactions():

    search = request.args.get("search", "").strip()[:100]

    rows = portal_store.transactions(
        current_user_id(),
        search,
    )

    fields = [
        "transaction_id",
        "reference_number",
        "description",
        "transaction_type",
        "amount",
        "currency",
        "status",
        "transaction_date",
    ]

    return jsonify(rows_to_dicts(rows, fields))


# ==================================================
# DEMONSTRATION TRANSACTION CREATION
# ==================================================

@bp.post("/api/v1/demo/transactions")
@authenticated
def create_demo_transaction():

    if not csrf_valid():
        return jsonify({"error": "csrf_failed"}), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request"}), 400

    description = data.get("description")
    kind = data.get("transaction_type", "Demo")

    if not isinstance(description, str) or not isinstance(kind, str):
        return jsonify({"error": "invalid_input"}), 400

    description = description.strip()
    kind = kind.strip()

    try:
        amount = Decimal(str(data.get("amount")))
    except (InvalidOperation, TypeError, ValueError):
        return jsonify({"error": "invalid_amount"}), 400

    if (
        not description
        or len(description) > 200
        or not amount.is_finite()
        or amount <= 0
        or amount > Decimal("100000")
        or kind not in ("Credit", "Debit", "Demo")
    ):
        return jsonify({"error": "invalid_transaction"}), 400

    try:
        portal_store.create_demo_transaction(
            current_user_id(),
            description,
            kind,
            float(amount),
        )

        safe_activity(
            "demo_transaction_created",
            "Demonstration transaction created",
        )

        return jsonify({
            "message": "Demonstration transaction created"
        }), 201

    except Exception:
        bp.logger.exception("Demo transaction creation failed")
        return jsonify({"error": "transaction_creation_failed"}), 500


# ==================================================
# CUSTOMER NOTIFICATIONS
# ==================================================

@bp.get("/api/v1/notifications")
@authenticated
def customer_notifications():

    rows = portal_store.notifications(current_user_id())

    fields = [
        "notification_id",
        "title",
        "message",
        "category",
        "is_read",
        "created_at",
    ]

    return jsonify(rows_to_dicts(rows, fields))


@bp.post("/api/v1/notifications/<notification_id>/read")
@authenticated
def read_notification(notification_id):

    if not csrf_valid():
        return jsonify({"error": "csrf_failed"}), 400

    try:
        portal_store.mark_notification_read(
            current_user_id(),
            notification_id,
        )

        return jsonify({
            "message": "Notification updated"
        })

    except Exception:
        bp.logger.exception("Notification update failed")
        return jsonify({"error": "notification_update_failed"}), 500


# ==================================================
# CUSTOMER SUPPORT
# ==================================================

@bp.get("/api/v1/support/tickets")
@authenticated
def customer_tickets():

    rows = portal_store.tickets(current_user_id())

    fields = [
        "ticket_id",
        "subject",
        "description",
        "status",
        "priority",
        "created_at",
        "updated_at",
    ]

    return jsonify(rows_to_dicts(rows, fields))


@bp.post("/api/v1/support/tickets")
@authenticated
def create_support_ticket():

    if not csrf_valid():
        return jsonify({"error": "csrf_failed"}), 400

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "invalid_request"}), 400

    subject = data.get("subject")
    description = data.get("description")

    if not isinstance(subject, str) or not isinstance(description, str):
        return jsonify({"error": "invalid_input"}), 400

    subject = subject.strip()
    description = description.strip()

    if (
        not subject
        or len(subject) > 150
        or not description
        or len(description) > 3000
    ):
        return jsonify({"error": "invalid_ticket_details"}), 400

    try:
        ticket_id = portal_store.create_ticket(
            current_user_id(),
            subject,
            description,
        )

        safe_activity(
            "support_ticket_created",
            "Customer support ticket created",
        )

        return jsonify({
            "message": "Support ticket created",
            "ticket_id": ticket_id,
        }), 201

    except Exception:
        bp.logger.exception("Support ticket creation failed")
        return jsonify({"error": "ticket_creation_failed"}), 500


# ==================================================
# LOGOUT
# ==================================================

@bp.post("/auth/logout")
@authenticated
def logout():

    if not csrf_valid():
        return "Invalid form token", 400

    user_id = current_user_id()

    try:
        portal_store.log_activity(
            user_id,
            "logout",
            "Customer logged out",
        )
    except Exception:
        bp.logger.exception("Logout activity logging failed")

    session.clear()

    return redirect(url_for("login_page"))

