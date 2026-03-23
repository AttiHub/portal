import secrets
import hashlib
from datetime import datetime, timedelta
from functools import wraps

from flask import (
    Blueprint, request, jsonify, redirect, url_for,
    render_template, session, current_app, abort
)
from flask_login import login_user, logout_user, current_user, login_required
from werkzeug.security import generate_password_hash, check_password_hash
import pyotp

from app import db, login_manager, csrf, limiter
from app.models import User, AuditEntry, UserRole
from app.auth.tokens import generate_token, verify_token
from app.audit.logger import log_event

auth_bp = Blueprint("auth", __name__)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


@login_manager.request_loader
def load_user_from_request(req):
    api_key = req.headers.get("X-API-Key")
    if not api_key:
        api_key = req.args.get("api_key")
    if api_key:
        user = User.query.filter_by(api_key=api_key, is_active=True).first()
        if user and user.api_key_expires and user.api_key_expires > datetime.utcnow():
            return user
    token = req.headers.get("Authorization", "")
    if token.startswith("Bearer "):
        payload = verify_token(token[7:])
        if payload and payload.get("sub"):
            return User.query.filter_by(uuid=payload["sub"], is_active=True).first()
    return None


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():
    if request.method == "GET":
        return render_template("login.html", next=request.args.get("next", ""))

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    totp_code = request.form.get("totp_code", "")
    next_url = request.form.get("next", request.args.get("next", ""))

    if not username or not password:
        return render_template("login.html", error="Credentials required", next=next_url), 401

    user = User.query.filter_by(username=username).first()

    if not user or not user.password_hash:
        log_event("LOGIN_FAILED", detail="Unknown user: " + username,
                  source_ip=request.remote_addr)
        return render_template("login.html", error="Invalid credentials", next=next_url), 401

    if user.is_locked:
        log_event("LOGIN_BLOCKED", user_id=user.id, detail="Account locked",
                  source_ip=request.remote_addr)
        return render_template("login.html", error="Account locked. Contact your ISSO.", next=next_url), 403

    if not check_password_hash(user.password_hash, password):
        user.failed_login_count += 1
        if user.failed_login_count >= current_app.config["MAX_LOGIN_ATTEMPTS"]:
            user.is_locked = True
        db.session.commit()
        log_event("LOGIN_FAILED", user_id=user.id,
                  detail="Bad password attempt %d" % user.failed_login_count,
                  source_ip=request.remote_addr)
        return render_template("login.html", error="Invalid credentials", next=next_url), 401

    if user.totp_secret:
        totp = pyotp.TOTP(user.totp_secret)
        if not totp.verify(totp_code, valid_window=1):
            log_event("MFA_FAILED", user_id=user.id, source_ip=request.remote_addr)
            return render_template("login.html", error="Invalid MFA code", next=next_url), 401

    user.failed_login_count = 0
    user.last_login = datetime.utcnow()
    db.session.commit()

    login_user(user, remember=False)
    session["login_time"] = datetime.utcnow().isoformat()
    session["clearance"] = user.clearance_level

    log_event("LOGIN_SUCCESS", user_id=user.id, source_ip=request.remote_addr)

    if next_url:
        return redirect(next_url)
    return redirect(url_for("documents.dashboard"))


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log_event("LOGOUT", user_id=current_user.id, source_ip=request.remote_addr)
    logout_user()
    session.clear()
    return redirect(url_for("auth.login"))


@auth_bp.route("/api/auth/token", methods=["POST"])
@csrf.exempt
@limiter.limit("5 per minute")
def get_api_token():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(error="Request body required"), 400

    username = data.get("username", "")
    password = data.get("password", "")
    totp_code = data.get("totp_code", "")

    user = User.query.filter_by(username=username, is_active=True).first()

    if not user or not check_password_hash(user.password_hash or "", password):
        return jsonify(error="Invalid credentials"), 401

    if user.totp_secret:
        totp = pyotp.TOTP(user.totp_secret)
        if not totp.verify(totp_code, valid_window=1):
            return jsonify(error="MFA required"), 401

    token = generate_token(user)
    log_event("TOKEN_ISSUED", user_id=user.id, source_ip=request.remote_addr)

    return jsonify(
        token=token,
        expires_in=3600,
        user=user.to_dict()
    )


@auth_bp.route("/api/auth/refresh", methods=["POST"])
@csrf.exempt
def refresh_token():
    token = request.headers.get("Authorization", "")
    if not token.startswith("Bearer "):
        return jsonify(error="Token required"), 401

    payload = verify_token(token[7:])
    if not payload:
        return jsonify(error="Invalid or expired token"), 401

    user = User.query.filter_by(uuid=payload["sub"], is_active=True).first()
    if not user:
        return jsonify(error="User not found"), 401

    new_token = generate_token(user)
    return jsonify(token=new_token, expires_in=3600)


@auth_bp.route("/api/auth/validate-key", methods=["POST"])
@csrf.exempt
def validate_api_key():
    provided_key = request.headers.get("X-API-Key", "")
    if not provided_key:
        return jsonify(valid=False), 401

    user = User.query.filter_by(is_active=True).all()
    for u in user:
        if u.api_key and u.api_key == provided_key:
            if u.api_key_expires and u.api_key_expires < datetime.utcnow():
                return jsonify(valid=False, reason="expired"), 401
            return jsonify(valid=True, user=u.to_dict())

    return jsonify(valid=False), 401


@auth_bp.route("/api/auth/change-password", methods=["POST"])
@login_required
@csrf.exempt
def change_password():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(error="Request body required"), 400

    current_pw = data.get("current_password", "")
    new_pw = data.get("new_password", "")

    if not check_password_hash(current_user.password_hash or "", current_pw):
        return jsonify(error="Current password incorrect"), 401

    if len(new_pw) < 12:
        return jsonify(error="Password must be at least 12 characters"), 400

    current_user.password_hash = generate_password_hash(new_pw)
    current_user.password_changed_at = datetime.utcnow()
    current_user.force_password_change = False
    db.session.commit()

    log_event("PASSWORD_CHANGED", user_id=current_user.id, source_ip=request.remote_addr)
    return jsonify(message="Password updated")


@auth_bp.route("/api/auth/setup-mfa", methods=["POST"])
@login_required
@csrf.exempt
def setup_mfa():
    if current_user.totp_secret:
        return jsonify(error="MFA already configured"), 400

    secret = pyotp.random_base32()
    current_user.totp_secret = secret
    db.session.commit()

    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=current_user.email,
        issuer_name=current_app.config["MFA_ISSUER"]
    )

    return jsonify(
        secret=secret,
        provisioning_uri=provisioning_uri,
        message="Scan QR code with authenticator app, then verify"
    )


def require_role(*roles):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if current_user.role not in roles:
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator


def require_clearance(level):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                abort(401)
            if not current_user.has_clearance_for(level):
                log_event("ACCESS_DENIED", user_id=current_user.id,
                          detail="Clearance insufficient for level %d" % level,
                          source_ip=request.remote_addr)
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator
