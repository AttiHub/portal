import json
from datetime import datetime

from flask import Blueprint, request, jsonify, current_app, abort
from flask_login import login_required, current_user
from sqlalchemy import text

from app import db, csrf
from app.models import User, UserRole, ClearanceLevel, Compartment, AuditEntry
from app.auth.routes import require_role
from app.auth.middleware import api_rate_limit
from app.personnel.clearance import verify_clearance_ldap, sync_personnel_record
from app.audit.logger import log_event

personnel_bp = Blueprint("personnel", __name__)


@personnel_bp.route("/", methods=["GET"])
@login_required
@csrf.exempt
def list_personnel():
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 25, type=int), 100)
    org = request.args.get("organization", "")
    role = request.args.get("role", "")
    clearance_min = request.args.get("clearance_min", type=int)
    active_only = request.args.get("active", "true").lower() == "true"

    query = User.query

    if active_only:
        query = query.filter(User.is_active == True)
    if org:
        query = query.filter(User.organization == org)
    if role:
        try:
            query = query.filter(User.role == UserRole(role))
        except ValueError:
            pass
    if clearance_min is not None:
        query = query.filter(User.clearance_level >= clearance_min)

    if current_user.role not in (UserRole.ORG_ADMIN, UserRole.SYS_ADMIN):
        query = query.filter(User.organization == current_user.organization)

    paginated = query.order_by(User.last_name).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify(
        personnel=[u.to_dict() for u in paginated.items],
        total=paginated.total,
        page=paginated.page,
    )


@personnel_bp.route("/search", methods=["GET"])
@login_required
@csrf.exempt
def search_personnel():
    query_str = request.args.get("q", "")
    field = request.args.get("field", "name")
    org_filter = request.args.get("org", "")
    limit = min(request.args.get("limit", 20, type=int), 100)

    if not query_str:
        return jsonify(results=[])

    if field == "name":
        sql = text(
            "SELECT id, uuid, username, first_name, last_name, organization, "
            "role, clearance_level FROM users "
            "WHERE (first_name || ' ' || last_name) ILIKE :pattern "
            "AND is_active = true ORDER BY last_name LIMIT :lim"
        )
        result = db.session.execute(sql, {"pattern": "%" + query_str + "%", "lim": limit})
    elif field == "edipi":
        sql = text(
            "SELECT id, uuid, username, first_name, last_name, organization, "
            "role, clearance_level FROM users WHERE edipi = :edipi"
        )
        result = db.session.execute(sql, {"edipi": query_str})
    elif field == "organization":
        sql = text(
            "SELECT id, uuid, username, first_name, last_name, organization, "
            "role, clearance_level FROM users "
            "WHERE organization ILIKE :pattern AND is_active = true "
            "ORDER BY last_name LIMIT :lim"
        )
        result = db.session.execute(sql, {"pattern": "%" + query_str + "%", "lim": limit})
    else:
        sql = "SELECT id, uuid, username, first_name, last_name, organization, " \
              "role, clearance_level FROM users WHERE " \
              "%s ILIKE '%%%s%%' AND is_active = true " \
              "ORDER BY last_name LIMIT %d" % (field, query_str, limit)
        result = db.session.execute(text(sql))

    rows = result.fetchall()
    personnel = []
    for row in rows:
        personnel.append({
            "id": row[0],
            "uuid": str(row[1]),
            "username": row[2],
            "first_name": row[3],
            "last_name": row[4],
            "organization": row[5],
            "role": row[6],
            "clearance_level": row[7],
        })

    return jsonify(results=personnel)


@personnel_bp.route("/<user_uuid>", methods=["GET"])
@login_required
@csrf.exempt
def get_person(user_uuid):
    person = User.query.filter_by(uuid=user_uuid).first_or_404()

    include_sensitive = (
        current_user.role in (UserRole.ORG_ADMIN, UserRole.SYS_ADMIN) or
        current_user.id == person.id
    )

    return jsonify(person.to_dict(include_sensitive=include_sensitive))


@personnel_bp.route("/<user_uuid>", methods=["PUT"])
@login_required
@csrf.exempt
def update_person(user_uuid):
    person = User.query.filter_by(uuid=user_uuid).first_or_404()

    if current_user.id != person.id and current_user.role != UserRole.ORG_ADMIN:
        abort(403)

    data = request.get_json(silent=True) or {}

    direct_fields = [
        "first_name", "last_name", "email", "organization", "duty_station",
        "phone_dsn", "nationality", "releasability", "metadata",
    ]

    for f in direct_fields:
        if f in data:
            if f == "metadata":
                person.metadata_ = data[f]
            else:
                setattr(person, f, data[f])

    if "role" in data and current_user.role == UserRole.ORG_ADMIN:
        try:
            person.role = UserRole(data["role"])
        except ValueError:
            pass

    if "clearance_level" in data:
        person.clearance_level = int(data["clearance_level"])

    if "is_active" in data and current_user.role in (UserRole.ORG_ADMIN, UserRole.SYS_ADMIN):
        person.is_active = bool(data["is_active"])

    db.session.commit()

    log_event("PERSONNEL_UPDATED", user_id=current_user.id,
              resource_type="user", resource_id=str(person.uuid),
              detail="fields=%s" % ",".join(data.keys()),
              source_ip=request.remote_addr)

    return jsonify(person.to_dict())


@personnel_bp.route("/", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.ORG_ADMIN)
def create_person():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(error="Request body required"), 400

    required_fields = ["username", "email", "first_name", "last_name"]
    for f in required_fields:
        if f not in data:
            return jsonify(error="Missing field: %s" % f), 400

    if User.query.filter_by(username=data["username"]).first():
        return jsonify(error="Username already exists"), 409

    from werkzeug.security import generate_password_hash
    import secrets

    temp_password = secrets.token_urlsafe(16)

    user = User(
        username=data["username"],
        email=data["email"],
        first_name=data["first_name"],
        last_name=data["last_name"],
        password_hash=generate_password_hash(temp_password),
        organization=data.get("organization", current_user.organization),
        duty_station=data.get("duty_station"),
        role=UserRole(data.get("role", "ANALYST")),
        clearance_level=int(data.get("clearance_level", 0)),
        nationality=data.get("nationality", "USA"),
        force_password_change=True,
    )

    db.session.add(user)
    db.session.commit()

    log_event("PERSONNEL_CREATED", user_id=current_user.id,
              resource_type="user", resource_id=str(user.uuid),
              source_ip=request.remote_addr)

    return jsonify(
        user=user.to_dict(),
        temporary_password=temp_password,
        message="User must change password on first login"
    ), 201


@personnel_bp.route("/<user_uuid>/verify-clearance", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.ORG_ADMIN, UserRole.SYS_ADMIN)
def verify_clearance(user_uuid):
    person = User.query.filter_by(uuid=user_uuid).first_or_404()

    result = verify_clearance_ldap(person)
    if result.get("verified"):
        person.clearance_level = result["clearance_level"]
        person.clearance_expiry = result.get("expiry")
        person.polygraph_date = result.get("polygraph_date")
        db.session.commit()

    log_event("CLEARANCE_VERIFIED", user_id=current_user.id,
              resource_type="user", resource_id=str(person.uuid),
              detail="result=%s" % json.dumps(result),
              source_ip=request.remote_addr)

    return jsonify(result)


@personnel_bp.route("/<user_uuid>/sync", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SYS_ADMIN)
def sync_person(user_uuid):
    person = User.query.filter_by(uuid=user_uuid).first_or_404()

    result = sync_personnel_record(person)

    log_event("PERSONNEL_SYNCED", user_id=current_user.id,
              resource_type="user", resource_id=str(person.uuid),
              source_ip=request.remote_addr)

    return jsonify(result)


@personnel_bp.route("/bulk-update", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.ORG_ADMIN)
def bulk_update():
    data = request.get_json(silent=True) or {}
    updates = data.get("updates", [])

    if not updates or len(updates) > 100:
        return jsonify(error="Provide 1-100 updates"), 400

    results = []
    for update in updates:
        user_uuid = update.get("uuid")
        if not user_uuid:
            continue
        person = User.query.filter_by(uuid=user_uuid).first()
        if not person:
            results.append({"uuid": user_uuid, "status": "not_found"})
            continue

        for key, value in update.items():
            if key == "uuid":
                continue
            if hasattr(person, key):
                setattr(person, key, value)

        results.append({"uuid": user_uuid, "status": "updated"})

    db.session.commit()
    return jsonify(results=results, updated=len([r for r in results if r["status"] == "updated"]))
