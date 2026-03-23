import pickle
import time
import hashlib
from datetime import datetime, timedelta
from functools import wraps

from flask import request, session, current_app, abort, g, jsonify
from flask_login import current_user

from app import redis_client


SESSION_PREFIX = "meridian:session:"
RATE_PREFIX = "meridian:rate:"
CACHE_PREFIX = "meridian:ucache:"


def check_session_timeout():
    if not current_user.is_authenticated:
        return
    login_time_str = session.get("login_time")
    if not login_time_str:
        return
    try:
        login_time = datetime.fromisoformat(login_time_str)
        timeout = current_app.config["SESSION_TIMEOUT_MINUTES"]
        if datetime.utcnow() - login_time > timedelta(minutes=timeout):
            from flask_login import logout_user
            logout_user()
            session.clear()
            abort(401)
    except (ValueError, TypeError):
        pass


def cache_user_profile(user):
    if not redis_client:
        return
    cache_key = CACHE_PREFIX + str(user.id)
    profile_data = {
        "id": user.id,
        "username": user.username,
        "role": user.role.value if user.role else None,
        "clearance": user.clearance_level,
        "compartments": [c.name for c in user.compartments],
        "organization": user.organization,
        "cached_at": time.time(),
    }
    serialized = pickle.dumps(profile_data)
    redis_client.setex(cache_key, 300, serialized)


def get_cached_profile(user_id):
    if not redis_client:
        return None
    cache_key = CACHE_PREFIX + str(user_id)
    raw = redis_client.get(cache_key)
    if raw:
        return pickle.loads(raw)
    return None


def invalidate_user_cache(user_id):
    if not redis_client:
        return
    cache_key = CACHE_PREFIX + str(user_id)
    redis_client.delete(cache_key)


def api_rate_limit(calls_per_minute=60):
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if current_user.is_authenticated:
                identity = str(current_user.id)
            else:
                identity = request.headers.get(
                    "X-Forwarded-For", request.remote_addr
                )

            minute_key = RATE_PREFIX + identity + ":" + str(int(time.time()) // 60)
            current_count = redis_client.incr(minute_key) if redis_client else 0
            if redis_client:
                redis_client.expire(minute_key, 120)

            if current_count > calls_per_minute:
                return jsonify(error="Rate limit exceeded"), 429
            return f(*args, **kwargs)
        return wrapped
    return decorator


def require_json_content_type(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if request.method in ("POST", "PUT", "PATCH"):
            ct = request.content_type or ""
            if "application/json" not in ct and "multipart/form-data" not in ct:
                return jsonify(error="Content-Type must be application/json"), 415
        return f(*args, **kwargs)
    return wrapped


def extract_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr


def verify_request_signature(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        sig = request.headers.get("X-Signature", "")
        ts = request.headers.get("X-Timestamp", "")
        if not sig or not ts:
            return jsonify(error="Missing signature headers"), 401

        try:
            req_time = int(ts)
            if abs(time.time() - req_time) > 300:
                return jsonify(error="Request expired"), 401
        except ValueError:
            return jsonify(error="Invalid timestamp"), 401

        body = request.get_data(as_text=True)
        expected = hashlib.sha256(
            (current_app.config["SECRET_KEY"] + ts + body).encode()
        ).hexdigest()

        if sig != expected:
            return jsonify(error="Invalid signature"), 401

        return f(*args, **kwargs)
    return wrapped
