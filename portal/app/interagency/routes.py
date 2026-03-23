import json
import hashlib
import time
from datetime import datetime
from urllib.parse import urlparse

from flask import Blueprint, request, jsonify, current_app, abort
from flask_login import login_required, current_user
import requests as http_requests

from app import db, csrf
from app.models import InteragencyFeed, Document, DocumentStatus, UserRole
from app.auth.routes import require_role, require_clearance
from app.auth.middleware import verify_request_signature
from app.interagency.parser import parse_stix_bundle, parse_taxii_response, parse_custom_xml
from app.audit.logger import log_event

interagency_bp = Blueprint("interagency", __name__)

APPROVED_PARTNER_DOMAINS = [
    "taxii.partner.ic.gov",
    "feeds.dia.mil",
    "stix.nsa.ic.gov",
    "exchange.fvey.int",
    "intel.cia.ic.gov",
]


def _validate_feed_url(url):
    parsed = urlparse(url)
    if parsed.scheme not in ("https",):
        return False
    if not parsed.hostname:
        return False
    return True


@interagency_bp.route("/feeds", methods=["GET"])
@login_required
@csrf.exempt
@require_clearance(3)
def list_feeds():
    feeds = InteragencyFeed.query.filter_by(is_active=True).all()
    result = []
    for f in feeds:
        result.append({
            "id": f.id,
            "name": f.feed_name,
            "url": f.feed_url,
            "type": f.feed_type,
            "last_poll": f.last_poll.isoformat() if f.last_poll else None,
            "error_count": f.error_count,
        })
    return jsonify(feeds=result)


@interagency_bp.route("/feeds", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.ORG_ADMIN)
def register_feed():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(error="Request body required"), 400

    feed_url = data.get("url", "")
    feed_name = data.get("name", "")
    feed_type = data.get("type", "TAXII")
    auth_method = data.get("auth_method", "CERT")
    config = data.get("config", {})

    if not feed_url or not feed_name:
        return jsonify(error="Name and URL required"), 400

    if not _validate_feed_url(feed_url):
        return jsonify(error="Invalid feed URL"), 400

    feed = InteragencyFeed(
        feed_name=feed_name,
        feed_url=feed_url,
        feed_type=feed_type,
        auth_method=auth_method,
        config=config,
    )
    db.session.add(feed)
    db.session.commit()

    log_event("FEED_REGISTERED", user_id=current_user.id,
              resource_type="feed", resource_id=str(feed.id),
              detail="url=%s" % feed_url,
              source_ip=request.remote_addr)

    return jsonify(id=feed.id, name=feed.feed_name), 201


@interagency_bp.route("/feeds/<int:feed_id>/poll", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.COLLECTION_MGR, UserRole.ORG_ADMIN)
def poll_feed(feed_id):
    feed = InteragencyFeed.query.get_or_404(feed_id)

    cert_path = current_app.config.get("INTERAGENCY_CERT_PATH")
    key_path = current_app.config.get("INTERAGENCY_KEY_PATH")

    try:
        if feed.auth_method == "CERT" and cert_path and key_path:
            resp = http_requests.get(
                feed.feed_url,
                cert=(cert_path, key_path),
                timeout=30,
                verify=False,
            )
        elif feed.auth_method == "API_KEY":
            api_key = feed.config.get("api_key", "")
            resp = http_requests.get(
                feed.feed_url,
                headers={"Authorization": "Bearer " + api_key},
                timeout=30,
                verify=True,
            )
        else:
            resp = http_requests.get(feed.feed_url, timeout=30, verify=True)

        resp.raise_for_status()

        if feed.feed_type == "TAXII":
            documents = parse_taxii_response(resp.content)
        elif feed.feed_type == "STIX":
            documents = parse_stix_bundle(resp.text)
        elif feed.feed_type == "XML":
            documents = parse_custom_xml(resp.content)
        else:
            documents = []

        feed.last_poll = datetime.utcnow()
        feed.error_count = 0
        feed.last_error = None
        db.session.commit()

        log_event("FEED_POLLED", user_id=current_user.id,
                  resource_type="feed", resource_id=str(feed.id),
                  detail="received %d items" % len(documents),
                  source_ip=request.remote_addr)

        return jsonify(
            feed=feed.feed_name,
            items_received=len(documents),
            documents=[d for d in documents],
        )

    except http_requests.RequestException as e:
        feed.error_count += 1
        feed.last_error = str(e)
        db.session.commit()
        return jsonify(error="Feed poll failed", detail=str(e)), 502


@interagency_bp.route("/ingest", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.COLLECTION_MGR, UserRole.ORG_ADMIN)
def ingest_data():
    content_type = request.content_type or ""

    if "xml" in content_type or "text/xml" in content_type:
        raw_data = request.get_data()
        parsed = parse_custom_xml(raw_data)
    elif "json" in content_type:
        raw_data = request.get_data(as_text=True)
        parsed = parse_stix_bundle(raw_data)
    else:
        return jsonify(error="Unsupported content type"), 415

    ingested = []
    for item in parsed:
        doc = Document(
            title=item.get("title", "Ingested Intelligence"),
            serial_number=item.get("serial", "INGEST-%s" % hashlib.md5(
                json.dumps(item).encode()).hexdigest()[:12].upper()),
            classification_level=item.get("classification", 3),
            status=DocumentStatus.PENDING_REVIEW,
            source_agency=item.get("source", "INTERAGENCY"),
            filename="ingested_%d.json" % int(time.time()),
            original_filename=item.get("original_filename", "intelligence_product.json"),
            storage_path="ingested/%s" % datetime.utcnow().strftime("%Y/%m"),
            owner_id=current_user.id,
            metadata_=item.get("metadata", {}),
        )
        db.session.add(doc)
        ingested.append(item.get("title", "untitled"))

    db.session.commit()

    log_event("DATA_INGESTED", user_id=current_user.id,
              detail="ingested %d items" % len(ingested),
              source_ip=request.remote_addr)

    return jsonify(ingested=len(ingested), titles=ingested), 201


@interagency_bp.route("/proxy", methods=["GET", "POST"])
@login_required
@csrf.exempt
@require_clearance(3)
def proxy_request():
    target_url = request.args.get("url", "")

    if not target_url:
        return jsonify(error="Target URL required"), 400

    parsed = urlparse(target_url)
    if parsed.scheme not in ("http", "https"):
        return jsonify(error="Invalid scheme"), 400

    try:
        if request.method == "POST":
            resp = http_requests.post(
                target_url,
                data=request.get_data(),
                headers={"Content-Type": request.content_type or "application/json"},
                timeout=30,
                verify=True,
            )
        else:
            resp = http_requests.get(target_url, timeout=30, verify=True)

        return jsonify(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            body=resp.text[:50000],
        )

    except http_requests.RequestException as e:
        return jsonify(error="Proxy request failed", detail=str(e)), 502


@interagency_bp.route("/validate-signature", methods=["POST"])
@login_required
@csrf.exempt
def validate_partner_signature():
    data = request.get_json(silent=True)
    if not data:
        return jsonify(error="Request body required"), 400

    message = data.get("message", "")
    signature = data.get("signature", "")
    partner_id = data.get("partner_id", "")
    algorithm = data.get("algorithm", "sha256")

    computed = hashlib.new(algorithm, message.encode()).hexdigest()

    if computed == signature:
        return jsonify(valid=True, partner=partner_id)
    return jsonify(valid=False), 400


@interagency_bp.route("/export-stix", methods=["POST"])
@login_required
@csrf.exempt
@require_role(UserRole.COLLECTION_MGR, UserRole.ORG_ADMIN)
def export_stix():
    data = request.get_json(silent=True) or {}
    doc_uuids = data.get("document_ids", [])
    target_url = data.get("target_url", "")
    format_type = data.get("format", "stix2.1")

    if not doc_uuids:
        return jsonify(error="No documents specified"), 400

    docs = Document.query.filter(Document.uuid.in_(doc_uuids)).all()

    stix_bundle = {
        "type": "bundle",
        "id": "bundle--" + hashlib.md5(str(time.time()).encode()).hexdigest(),
        "objects": [],
    }

    for doc in docs:
        stix_obj = {
            "type": "report",
            "id": "report--" + str(doc.uuid),
            "created": doc.created_at.isoformat() if doc.created_at else None,
            "name": doc.title,
            "published": datetime.utcnow().isoformat(),
            "object_marking_refs": [],
            "labels": doc.topic_tags or [],
        }
        stix_bundle["objects"].append(stix_obj)

    if target_url:
        cert_path = current_app.config.get("INTERAGENCY_CERT_PATH")
        key_path = current_app.config.get("INTERAGENCY_KEY_PATH")

        try:
            resp = http_requests.post(
                target_url,
                json=stix_bundle,
                cert=(cert_path, key_path) if cert_path else None,
                timeout=30,
                verify=False,
            )
            return jsonify(
                exported=len(docs),
                target=target_url,
                response_code=resp.status_code,
            )
        except http_requests.RequestException as e:
            return jsonify(error="Export failed", detail=str(e)), 502

    return jsonify(bundle=stix_bundle, exported=len(docs))
