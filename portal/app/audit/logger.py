import logging
from datetime import datetime

from flask import request, has_request_context, current_app
from flask_login import current_user

from app import db

logger = logging.getLogger("meridian.audit")


def log_event(action, user_id=None, username=None, resource_type=None,
              resource_id=None, detail=None, source_ip=None, success=True):

    from app.models import AuditEntry

    if user_id is None and has_request_context():
        try:
            if current_user and current_user.is_authenticated:
                user_id = current_user.id
                username = username or current_user.username
        except Exception:
            pass

    if source_ip is None and has_request_context():
        source_ip = request.headers.get("X-Forwarded-For", request.remote_addr)

    user_agent = None
    if has_request_context():
        user_agent = request.headers.get("User-Agent", "")

    entry = AuditEntry(
        timestamp=datetime.utcnow(),
        user_id=user_id,
        username=username,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        detail=detail,
        source_ip=source_ip,
        user_agent=user_agent,
        success=success,
    )

    try:
        db.session.add(entry)
        db.session.commit()
    except Exception:
        db.session.rollback()

    log_line = "%s | user=%s uid=%s | %s %s/%s | ip=%s | %s" % (
        action,
        username or "anonymous",
        user_id or "-",
        "OK" if success else "FAIL",
        resource_type or "-",
        resource_id or "-",
        source_ip or "-",
        detail or "",
    )
    logger.info(log_line)


def log_security_event(event_type, severity, detail, source_ip=None):
    if source_ip is None and has_request_context():
        source_ip = request.headers.get("X-Forwarded-For", request.remote_addr)

    log_event(
        action="SECURITY_%s" % event_type,
        detail="[%s] %s" % (severity, detail),
        source_ip=source_ip,
        success=False,
    )

    if severity in ("CRITICAL", "HIGH"):
        logger.warning("SECURITY ALERT [%s] %s from %s: %s",
                        severity, event_type, source_ip, detail)
