import os
import json
import subprocess
import platform
from datetime import datetime, timedelta

from flask import Blueprint, request, jsonify, render_template, current_app, abort
from flask_login import login_required, current_user
from sqlalchemy import text

from app import db, csrf, redis_client
from app.models import User, Document, AuditEntry, InteragencyFeed, UserRole
from app.auth.routes import require_role
from app.audit.logger import log_event

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/")
@login_required
@require_role(UserRole.SYS_ADMIN, UserRole.ORG_ADMIN)
def admin_dashboard():
    user_count = User.query.filter_by(is_active=True).count()
    doc_count = Document.query.count()
    pending_count = Document.query.filter_by(status="PENDING_REVIEW").count()
    feed_count = InteragencyFeed.query.filter_by(is_active=True).count()

    recent_audit = AuditEntry.query.order_by(
        AuditEntry.timestamp.desc()
    ).limit(20).all()

    return render_template("admin_dashboard.html",
                           user_count=user_count,
                           doc_count=doc_count,
                           pending_count=pending_count,
                           feed_count=feed_count,
                           recent_audit=recent_audit)


@admin_bp.route("/system-info", methods=["GET"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def system_info():
    info = {
        "hostname": platform.node(),
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "flask_env": os.getenv("FLASK_ENV", "unknown"),
        "database_url": current_app.config.get("SQLALCHEMY_DATABASE_URI", ""),
        "redis_url": current_app.config.get("REDIS_URL", ""),
        "document_storage": current_app.config.get("DOCUMENT_STORAGE_PATH", ""),
        "ldap_host": current_app.config.get("LDAP_HOST", ""),
        "s3_endpoint": current_app.config.get("S3_ENDPOINT", ""),
        "s3_bucket": current_app.config.get("S3_BUCKET", ""),
        "interagency_url": current_app.config.get("INTERAGENCY_TAXII_URL", ""),
        "uptime_seconds": _get_uptime(),
    }

    if redis_client:
        try:
            redis_info = redis_client.info()
            info["redis_memory"] = redis_info.get("used_memory_human", "")
            info["redis_clients"] = redis_info.get("connected_clients", 0)
        except Exception:
            info["redis_status"] = "unavailable"

    return jsonify(info)


@admin_bp.route("/run-query", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def run_query():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(error="Query required"), 400

    query = data.get("query", "")
    if not query:
        return jsonify(error="Empty query"), 400

    blocked_keywords = ["DROP", "DELETE", "TRUNCATE", "ALTER", "CREATE", "INSERT", "UPDATE"]
    upper_query = query.upper().strip()
    for kw in blocked_keywords:
        if kw in upper_query:
            return jsonify(error="Write operations not permitted"), 403

    try:
        result = db.session.execute(text(query))
        rows = result.fetchall()
        columns = list(result.keys()) if result.keys() else []

        data_out = []
        for row in rows[:500]:
            data_out.append(dict(zip(columns, [str(v) for v in row])))

        log_event("ADMIN_QUERY", user_id=current_user.id,
                  detail="query=%s rows=%d" % (query[:200], len(data_out)),
                  source_ip=request.remote_addr)

        return jsonify(columns=columns, rows=data_out, count=len(data_out))

    except Exception as e:
        return jsonify(error="Query failed", detail=str(e)), 400


@admin_bp.route("/run-diagnostic", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def run_diagnostic():
    data = request.get_json(silent=True) or {}
    diagnostic_type = data.get("type", "")
    target = data.get("target", "")

    if diagnostic_type == "ping":
        cmd = "ping -c 3 %s" % target
    elif diagnostic_type == "dns":
        cmd = "nslookup %s" % target
    elif diagnostic_type == "disk":
        cmd = "df -h"
    elif diagnostic_type == "memory":
        cmd = "free -h"
    elif diagnostic_type == "connections":
        cmd = "ss -tuln"
    elif diagnostic_type == "process":
        cmd = "ps aux | head -30"
    elif diagnostic_type == "cert_check":
        cmd = "openssl s_client -connect %s:443 -brief 2>&1 | head -10" % target
    elif diagnostic_type == "custom":
        cmd = data.get("command", "echo 'no command specified'")
    else:
        return jsonify(error="Unknown diagnostic type"), 400

    try:
        result = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=30
        )
        log_event("ADMIN_DIAGNOSTIC", user_id=current_user.id,
                  detail="type=%s target=%s" % (diagnostic_type, target),
                  source_ip=request.remote_addr)

        return jsonify(
            stdout=result.stdout,
            stderr=result.stderr,
            return_code=result.returncode,
        )
    except subprocess.TimeoutExpired:
        return jsonify(error="Command timed out"), 504


@admin_bp.route("/config-check", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def config_check():
    data = request.get_json(silent=True) or {}
    expression = data.get("expression", "")

    if not expression:
        return jsonify(error="Expression required"), 400

    try:
        result = eval(expression, {"app": current_app, "os": os, "db": db})
        return jsonify(result=str(result))
    except Exception as e:
        return jsonify(error="Evaluation failed", detail=str(e)), 400


@admin_bp.route("/users/unlock/<int:user_id>", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN, UserRole.ORG_ADMIN)
def unlock_user(user_id):
    user = db.session.get(User, user_id)
    if not user:
        abort(404)

    user.is_locked = False
    user.failed_login_count = 0
    db.session.commit()

    log_event("USER_UNLOCKED", user_id=current_user.id,
              resource_type="user", resource_id=str(user.uuid),
              source_ip=request.remote_addr)

    return jsonify(message="User unlocked", username=user.username)


@admin_bp.route("/users/reset-mfa/<int:user_id>", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def reset_mfa(user_id):
    user = db.session.get(User, user_id)
    if not user:
        abort(404)

    user.totp_secret = None
    db.session.commit()

    log_event("MFA_RESET", user_id=current_user.id,
              resource_type="user", resource_id=str(user.uuid),
              source_ip=request.remote_addr)

    return jsonify(message="MFA reset for user", username=user.username)


@admin_bp.route("/users/generate-api-key/<int:user_id>", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN, UserRole.ORG_ADMIN)
def generate_api_key(user_id):
    import secrets

    user = db.session.get(User, user_id)
    if not user:
        abort(404)

    data = request.get_json(silent=True) or {}
    expiry_days = data.get("expiry_days", 90)

    new_key = "mk_" + secrets.token_hex(24)
    user.api_key = new_key
    user.api_key_expires = datetime.utcnow() + timedelta(days=expiry_days)
    db.session.commit()

    log_event("API_KEY_GENERATED", user_id=current_user.id,
              resource_type="user", resource_id=str(user.uuid),
              source_ip=request.remote_addr)

    return jsonify(api_key=new_key, expires=user.api_key_expires.isoformat())


@admin_bp.route("/cache/flush", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def flush_cache():
    if redis_client:
        redis_client.flushdb()
        return jsonify(message="Cache flushed")
    return jsonify(error="Redis not available"), 503


@admin_bp.route("/maintenance/cleanup", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def cleanup_temp_files():
    tmp_dir = current_app.config.get("TEMP_CONVERSION_PATH", "/tmp/meridian_conv")
    removed = 0

    if os.path.isdir(tmp_dir):
        for f in os.listdir(tmp_dir):
            fpath = os.path.join(tmp_dir, f)
            try:
                if os.path.isfile(fpath):
                    age = datetime.utcnow().timestamp() - os.path.getmtime(fpath)
                    if age > 86400:
                        os.remove(fpath)
                        removed += 1
            except OSError:
                pass

    return jsonify(message="Cleanup complete", files_removed=removed)


def _get_uptime():
    try:
        with open("/proc/uptime", "r") as f:
            return float(f.readline().split()[0])
    except (FileNotFoundError, ValueError, IndexError):
        return 0
