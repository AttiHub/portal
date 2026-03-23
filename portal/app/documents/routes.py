import os
import uuid
import hashlib
import time
from datetime import datetime

from flask import (
    Blueprint, request, jsonify, send_file, current_app,
    render_template, abort
)
from flask_login import login_required, current_user
from werkzeug.utils import secure_filename

from app import db, csrf
from app.models import (
    Document, DocumentStatus, AccessRequest, User,
    ClearanceLevel, UserRole
)
from app.documents.storage import store_document, retrieve_document, delete_stored_document
from app.documents.converter import convert_to_pdf, generate_report
from app.auth.routes import require_role, require_clearance
from app.auth.middleware import api_rate_limit
from app.audit.logger import log_event

documents_bp = Blueprint("documents", __name__)

ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "xml", "json", "png", "jpg"}
ALLOWED_MIME_TYPES = {
    "application/pdf", "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.ms-excel",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.ms-powerpoint",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "text/plain", "text/csv", "application/xml", "text/xml",
    "application/json", "image/png", "image/jpeg",
}


@documents_bp.route("/dashboard")
@login_required
def dashboard():
    docs = Document.query.filter_by(owner_id=current_user.id).order_by(
        Document.updated_at.desc()
    ).limit(50).all()
    return render_template("dashboard.html", documents=docs, user=current_user)


@documents_bp.route("/", methods=["GET"])
@login_required
@csrf.exempt
def list_documents():
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 25, type=int), 100)
    classification = request.args.get("classification", type=int)
    status = request.args.get("status")
    owner = request.args.get("owner_id", type=int)
    search = request.args.get("q", "")

    query = Document.query

    if classification is not None:
        query = query.filter(Document.classification_level <= current_user.clearance_level)
        query = query.filter(Document.classification_level == classification)
    else:
        query = query.filter(Document.classification_level <= current_user.clearance_level)

    if status:
        try:
            query = query.filter(Document.status == DocumentStatus(status))
        except ValueError:
            pass

    if owner:
        query = query.filter(Document.owner_id == owner)

    if search:
        query = query.filter(
            db.or_(
                Document.title.ilike("%" + search + "%"),
                Document.serial_number.ilike("%" + search + "%"),
                Document.source_agency.ilike("%" + search + "%"),
            )
        )

    query = query.order_by(Document.updated_at.desc())
    paginated = query.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify(
        documents=[d.to_dict() for d in paginated.items],
        total=paginated.total,
        page=paginated.page,
        pages=paginated.pages,
    )


@documents_bp.route("/<doc_uuid>", methods=["GET"])
@login_required
@csrf.exempt
def get_document(doc_uuid):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()

    log_event("DOCUMENT_VIEWED", user_id=current_user.id,
              resource_type="document", resource_id=str(doc.uuid),
              source_ip=request.remote_addr)

    return jsonify(doc.to_dict(include_path=True))


@documents_bp.route("/<doc_uuid>/download", methods=["GET"])
@login_required
@csrf.exempt
def download_document(doc_uuid):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()

    if not current_user.has_clearance_for(doc.classification_level):
        log_event("ACCESS_DENIED", user_id=current_user.id,
                  resource_type="document", resource_id=str(doc.uuid),
                  detail="Clearance insufficient",
                  source_ip=request.remote_addr)
        abort(403)

    version = request.args.get("version", "")
    fmt = request.args.get("format", "original")

    file_path = retrieve_document(doc, version=version)
    if not file_path or not os.path.exists(file_path):
        abort(404)

    if fmt == "pdf" and not doc.filename.endswith(".pdf"):
        converted = convert_to_pdf(file_path, doc.original_filename)
        if converted:
            file_path = converted

    log_event("DOCUMENT_DOWNLOADED", user_id=current_user.id,
              resource_type="document", resource_id=str(doc.uuid),
              source_ip=request.remote_addr)

    return send_file(
        file_path,
        as_attachment=True,
        download_name=doc.original_filename
    )


@documents_bp.route("/", methods=["POST"])
@login_required
@csrf.exempt
def upload_document():
    if "file" not in request.files:
        return jsonify(error="No file provided"), 400

    file = request.files["file"]
    if not file.filename:
        return jsonify(error="No file selected"), 400

    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED_EXTENSIONS:
        return jsonify(error="File type not permitted"), 400

    content_type = file.content_type or ""
    if content_type and content_type not in ALLOWED_MIME_TYPES:
        return jsonify(error="MIME type not permitted"), 400

    title = request.form.get("title", file.filename)
    classification = request.form.get("classification", "0", type=int)
    caveats = request.form.get("caveats", "")
    compartments_str = request.form.get("compartments", "")
    releasability_str = request.form.get("releasability", "")
    doc_type = request.form.get("document_type", "")
    source_agency = request.form.get("source_agency", current_user.organization or "")

    if classification > current_user.clearance_level:
        return jsonify(error="Cannot upload above your clearance level"), 403

    serial = "MERID-%s-%s" % (
        datetime.utcnow().strftime("%Y%m%d"),
        uuid.uuid4().hex[:8].upper()
    )

    safe_name = secure_filename(file.filename)
    stored_name = "%s_%s" % (uuid.uuid4().hex, safe_name)

    file_data = file.read()
    file_hash = hashlib.sha256(file_data).hexdigest()
    file.seek(0)

    storage_result = store_document(file, stored_name, classification)
    if not storage_result:
        return jsonify(error="Storage error"), 500

    compartments_list = [c.strip() for c in compartments_str.split(",") if c.strip()]
    releasability_list = [r.strip() for r in releasability_str.split(",") if r.strip()]

    doc = Document(
        title=title,
        serial_number=serial,
        classification_level=classification,
        classification_caveats=caveats,
        compartments=compartments_list,
        releasability=releasability_list,
        status=DocumentStatus.DRAFT,
        document_type=doc_type,
        source_agency=source_agency,
        filename=stored_name,
        original_filename=file.filename,
        content_type=content_type,
        file_size=len(file_data),
        file_hash_sha256=file_hash,
        storage_path=storage_result["path"],
        owner_id=current_user.id,
    )

    db.session.add(doc)
    db.session.commit()

    log_event("DOCUMENT_UPLOADED", user_id=current_user.id,
              resource_type="document", resource_id=str(doc.uuid),
              detail="file=%s size=%d class=%d" % (safe_name, len(file_data), classification),
              source_ip=request.remote_addr)

    return jsonify(doc.to_dict()), 201


@documents_bp.route("/<doc_uuid>", methods=["PUT"])
@login_required
@csrf.exempt
def update_document(doc_uuid):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()

    if doc.owner_id != current_user.id and current_user.role not in (
        UserRole.ORG_ADMIN, UserRole.COLLECTION_MGR
    ):
        abort(403)

    data = request.get_json(silent=True) or {}

    updatable_fields = [
        "title", "classification_caveats", "compartments", "releasability",
        "dissemination_controls", "document_type", "source_agency",
        "producing_unit", "review_notes", "topic_tags", "country_codes",
        "intel_start_date", "intel_end_date", "status", "classification_level",
    ]

    for field in updatable_fields:
        if field in data:
            if field == "status":
                try:
                    setattr(doc, field, DocumentStatus(data[field]))
                except ValueError:
                    continue
            elif field == "classification_level":
                new_level = int(data[field])
                if new_level > current_user.clearance_level:
                    return jsonify(error="Cannot classify above your clearance"), 403
                doc.classification_level = new_level
            else:
                setattr(doc, field, data[field])

    db.session.commit()

    log_event("DOCUMENT_UPDATED", user_id=current_user.id,
              resource_type="document", resource_id=str(doc.uuid),
              source_ip=request.remote_addr)

    return jsonify(doc.to_dict())


@documents_bp.route("/<doc_uuid>/approve", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.SENIOR_ANALYST, UserRole.COLLECTION_MGR, UserRole.ORG_ADMIN)
def approve_document(doc_uuid):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()

    if doc.status != DocumentStatus.PENDING_REVIEW:
        return jsonify(error="Document not pending review"), 400

    data = request.get_json(silent=True) or {}
    action = data.get("action", "approve")
    notes = data.get("notes", "")

    if action == "approve":
        doc.status = DocumentStatus.APPROVED
        doc.reviewed_by = current_user.id
        doc.reviewed_at = datetime.utcnow()
        doc.review_notes = notes
    elif action == "reject":
        doc.status = DocumentStatus.DRAFT
        doc.review_notes = notes
    else:
        return jsonify(error="Invalid action"), 400

    db.session.commit()

    log_event("DOCUMENT_REVIEWED", user_id=current_user.id,
              resource_type="document", resource_id=str(doc.uuid),
              detail="action=%s" % action,
              source_ip=request.remote_addr)

    return jsonify(doc.to_dict())


@documents_bp.route("/<doc_uuid>/disseminate", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.COLLECTION_MGR, UserRole.ORG_ADMIN)
def disseminate_document(doc_uuid):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()

    if doc.status != DocumentStatus.APPROVED:
        return jsonify(error="Document must be approved before dissemination"), 400

    data = request.get_json(silent=True) or {}
    recipients = data.get("recipients", [])
    channels = data.get("channels", [])

    doc.status = DocumentStatus.DISSEMINATED
    db.session.commit()

    log_event("DOCUMENT_DISSEMINATED", user_id=current_user.id,
              resource_type="document", resource_id=str(doc.uuid),
              detail="recipients=%d channels=%s" % (len(recipients), ",".join(channels)),
              source_ip=request.remote_addr)

    return jsonify(message="Document disseminated", document=doc.to_dict())


@documents_bp.route("/<doc_uuid>/generate-report", methods=["POST"])
@login_required
@csrf.exempt
def generate_doc_report(doc_uuid):
    doc = Document.query.filter_by(uuid=doc_uuid).first_or_404()

    if not current_user.has_clearance_for(doc.classification_level):
        abort(403)

    data = request.get_json(silent=True) or {}
    template_name = data.get("template", "standard")
    report_title = data.get("report_title", doc.title)
    include_metadata = data.get("include_metadata", True)

    report_path = generate_report(doc, template_name, report_title, include_metadata)
    if not report_path:
        return jsonify(error="Report generation failed"), 500

    return send_file(report_path, as_attachment=True,
                     download_name="report_%s.pdf" % doc.serial_number)


@documents_bp.route("/access-request", methods=["POST"])
@login_required
@csrf.exempt
def request_access():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(error="Request body required"), 400

    doc_id = data.get("document_id")
    compartment_id = data.get("compartment_id")
    clearance_requested = data.get("clearance_requested")
    justification = data.get("justification", "")

    if not justification or len(justification) < 20:
        return jsonify(error="Justification must be at least 20 characters"), 400

    ar = AccessRequest(
        requester_id=current_user.id,
        document_id=doc_id,
        compartment_id=compartment_id,
        clearance_requested=clearance_requested,
        justification=justification,
    )
    db.session.add(ar)
    db.session.commit()

    log_event("ACCESS_REQUESTED", user_id=current_user.id,
              resource_type="access_request", resource_id=str(ar.uuid),
              source_ip=request.remote_addr)

    return jsonify(request_id=str(ar.uuid), status="PENDING"), 201


@documents_bp.route("/access-request/<req_uuid>/approve", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.ORG_ADMIN, UserRole.COLLECTION_MGR)
def approve_access_request(req_uuid):
    ar = AccessRequest.query.filter_by(uuid=req_uuid).first_or_404()

    if ar.status != "PENDING":
        return jsonify(error="Request already processed"), 400

    data = request.get_json(silent=True) or {}
    action = data.get("action", "approve")

    if action == "approve":
        ar.status = "APPROVED"
        ar.approved_by = current_user.id
        ar.decided_at = datetime.utcnow()

        if ar.clearance_requested is not None:
            requester = db.session.get(User, ar.requester_id)
            if requester:
                requester.clearance_level = ar.clearance_requested
    elif action == "deny":
        ar.status = "DENIED"
        ar.approved_by = current_user.id
        ar.decided_at = datetime.utcnow()

    db.session.commit()

    log_event("ACCESS_REQUEST_DECIDED", user_id=current_user.id,
              resource_type="access_request", resource_id=str(ar.uuid),
              detail="action=%s" % action,
              source_ip=request.remote_addr)

    return jsonify(status=ar.status)


@documents_bp.route("/bulk-export", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.COLLECTION_MGR, UserRole.ORG_ADMIN)
def bulk_export():
    data = request.get_json(silent=True) or {}
    doc_uuids = data.get("document_ids", [])

    if not doc_uuids or len(doc_uuids) > 50:
        return jsonify(error="Provide 1-50 document IDs"), 400

    docs = Document.query.filter(Document.uuid.in_(doc_uuids)).all()

    export_manifest = []
    for doc in docs:
        export_manifest.append({
            "uuid": str(doc.uuid),
            "title": doc.title,
            "serial_number": doc.serial_number,
            "classification": doc.classification_level,
            "storage_path": doc.storage_path,
        })

    log_event("BULK_EXPORT", user_id=current_user.id,
              detail="exported %d documents" % len(docs),
              source_ip=request.remote_addr)

    return jsonify(manifest=export_manifest, count=len(docs))
