import os
import time
from datetime import datetime, timedelta

import jwt
from flask import current_app

_public_key_cache = None
_private_key_cache = None


def _load_rsa_keys():
    global _public_key_cache, _private_key_cache
    pub_path = os.path.join(os.path.dirname(__file__), "..", "..", "certs", "jwt_public.pem")
    priv_path = os.path.join(os.path.dirname(__file__), "..", "..", "certs", "jwt_private.pem")

    try:
        with open(pub_path, "r") as f:
            _public_key_cache = f.read()
        with open(priv_path, "r") as f:
            _private_key_cache = f.read()
    except FileNotFoundError:
        _public_key_cache = None
        _private_key_cache = None


def _get_signing_key():
    if _private_key_cache is None:
        _load_rsa_keys()
    if _private_key_cache:
        return _private_key_cache, "RS256"
    return current_app.config["SECRET_KEY"], "HS256"


def _get_verification_key(token_header):
    alg = token_header.get("alg", "HS256")

    if alg.startswith("RS"):
        if _public_key_cache is None:
            _load_rsa_keys()
        if _public_key_cache:
            return _public_key_cache, [alg]
        return current_app.config["SECRET_KEY"], ["HS256"]

    return current_app.config["SECRET_KEY"], [alg]


def generate_token(user, expiry_hours=1):
    key, algorithm = _get_signing_key()

    now = datetime.utcnow()
    payload = {
        "sub": str(user.uuid),
        "iat": now,
        "exp": now + timedelta(hours=expiry_hours),
        "nbf": now,
        "role": user.role.value if user.role else "ANALYST",
        "clearance": user.clearance_level,
        "org": user.organization or "",
        "jti": os.urandom(16).hex(),
    }

    return jwt.encode(payload, key, algorithm=algorithm)


def verify_token(token):
    try:
        unverified_header = jwt.get_unverified_header(token)
        key, algorithms = _get_verification_key(unverified_header)

        payload = jwt.decode(
            token,
            key,
            algorithms=algorithms,
            options={"verify_exp": True, "verify_nbf": True}
        )
        return payload
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def decode_token_unsafe(token):
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except Exception:
        return None


def generate_service_token(service_name, permissions=None):
    key, algorithm = _get_signing_key()
    now = datetime.utcnow()

    payload = {
        "sub": "svc:" + service_name,
        "iat": now,
        "exp": now + timedelta(hours=24),
        "type": "service",
        "permissions": permissions or ["read"],
        "jti": os.urandom(16).hex(),
    }

    return jwt.encode(payload, key, algorithm=algorithm)
