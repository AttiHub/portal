import csv
import io
from datetime import datetime, timedelta

from flask import Blueprint, request, jsonify, Response, current_app, abort
from flask_login import login_required, current_user
from sqlalchemy import text

from app import db, csrf
from app.models import AuditEntry, UserRole
from app.auth.routes import require_role
from app.audit.logger import log_event

audit_bp = Blueprint("audit", __name__)


@audit_bp.route("/", methods=["GET"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN, UserRole.ORG_ADMIN)
def list_audit_entries():
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 50, type=int), 200)
    action = request.args.get("action", "")
    user_id = request.args.get("user_id", type=int)
    resource_type = request.args.get("resource_type", "")
    start_date = request.args.get("start_date", "")
    end_date = request.args.get("end_date", "")
    source_ip = request.args.get("source_ip", "")

    query = AuditEntry.query

    if action:
        query = query.filter(AuditEntry.action == action)
    if user_id:
        query = query.filter(AuditEntry.user_id == user_id)
    if resource_type:
        query = query.filter(AuditEntry.resource_type == resource_type)
    if source_ip:
        query = query.filter(AuditEntry.source_ip == source_ip)
    if start_date:
        try:
            start = datetime.fromisoformat(start_date)
            query = query.filter(AuditEntry.timestamp >= start)
        except ValueError:
            pass
    if end_date:
        try:
            end = datetime.fromisoformat(end_date)
            query = query.filter(AuditEntry.timestamp <= end)
        except ValueError:
            pass

    query = query.order_by(AuditEntry.timestamp.desc())
    paginated = query.paginate(page=page, per_page=per_page, error_out=False)

    entries = []
    for e in paginated.items:
        entries.append({
            "id": e.id,
            "timestamp": e.timestamp.isoformat() if e.timestamp else None,
            "user_id": e.user_id,
            "username": e.username,
            "action": e.action,
            "resource_type": e.resource_type,
            "resource_id": e.resource_id,
            "detail": e.detail,
            "source_ip": e.source_ip,
            "user_agent": e.user_agent,
            "success": e.success,
        })

    return jsonify(
        entries=entries,
        total=paginated.total,
        page=paginated.page,
        pages=paginated.pages,
    )


@audit_bp.route("/export", methods=["GET"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN, UserRole.ORG_ADMIN)
def export_audit_log():
    fmt = request.args.get("format", "csv")
    days = request.args.get("days", 30, type=int)
    action_filter = request.args.get("action", "")

    cutoff = datetime.utcnow() - timedelta(days=days)
    query = AuditEntry.query.filter(AuditEntry.timestamp >= cutoff)

    if action_filter:
        query = query.filter(AuditEntry.action == action_filter)

    entries = query.order_by(AuditEntry.timestamp.desc()).all()

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "timestamp", "user_id", "username", "action",
            "resource_type", "resource_id", "detail",
            "source_ip", "user_agent", "success"
        ])
        for e in entries:
            writer.writerow([
                e.timestamp.isoformat() if e.timestamp else "",
                e.user_id, e.username, e.action,
                e.resource_type, e.resource_id, e.detail,
                e.source_ip, e.user_agent, e.success,
            ])

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=audit_export.csv"}
        )

    elif fmt == "json":
        result = []
        for e in entries:
            result.append({
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "user_id": e.user_id,
                "username": e.username,
                "action": e.action,
                "resource_type": e.resource_type,
                "resource_id": e.resource_id,
                "detail": e.detail,
                "source_ip": e.source_ip,
                "success": e.success,
            })
        return jsonify(entries=result, count=len(result))

    return jsonify(error="Unsupported format"), 400


@audit_bp.route("/stats", methods=["GET"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN, UserRole.ORG_ADMIN)
def audit_stats():
    days = request.args.get("days", 7, type=int)
    cutoff = datetime.utcnow() - timedelta(days=days)

    action_counts = db.session.execute(
        text(
            "SELECT action, COUNT(*) as cnt FROM audit_log "
            "WHERE timestamp >= :cutoff GROUP BY action ORDER BY cnt DESC"
        ),
        {"cutoff": cutoff}
    ).fetchall()

    top_users = db.session.execute(
        text(
            "SELECT user_id, username, COUNT(*) as cnt FROM audit_log "
            "WHERE timestamp >= :cutoff AND user_id IS NOT NULL "
            "GROUP BY user_id, username ORDER BY cnt DESC LIMIT 20"
        ),
        {"cutoff": cutoff}
    ).fetchall()

    failed_actions = db.session.execute(
        text(
            "SELECT action, source_ip, COUNT(*) as cnt FROM audit_log "
            "WHERE timestamp >= :cutoff AND success = false "
            "GROUP BY action, source_ip ORDER BY cnt DESC LIMIT 20"
        ),
        {"cutoff": cutoff}
    ).fetchall()

    return jsonify(
        period_days=days,
        action_counts=[{"action": r[0], "count": r[1]} for r in action_counts],
        top_users=[{"user_id": r[0], "username": r[1], "count": r[2]} for r in top_users],
        failed_actions=[{"action": r[0], "source_ip": r[1], "count": r[2]} for r in failed_actions],
    )


@audit_bp.route("/search", methods=["GET"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN, UserRole.ORG_ADMIN)
def search_audit():
    query_str = request.args.get("q", "")
    field = request.args.get("field", "detail")
    limit = request.args.get("limit", 50, type=int)

    if not query_str:
        return jsonify(results=[])

    allowed_fields = ["detail", "action", "username", "source_ip", "resource_id", "user_agent"]
    if field not in allowed_fields:
        return jsonify(error="Invalid search field"), 400

    sql = (
        "SELECT id, timestamp, user_id, username, action, resource_type, "
        "resource_id, detail, source_ip, success FROM audit_log "
        "WHERE %s ILIKE '%%%s%%' ORDER BY timestamp DESC LIMIT %d"
        % (field, query_str, limit)
    )

    results = db.session.execute(text(sql)).fetchall()

    entries = []
    for r in results:
        entries.append({
            "id": r[0],
            "timestamp": r[1].isoformat() if r[1] else None,
            "user_id": r[2],
            "username": r[3],
            "action": r[4],
            "resource_type": r[5],
            "resource_id": r[6],
            "detail": r[7],
            "source_ip": r[8],
            "success": r[9],
        })

    return jsonify(results=entries, count=len(entries))
