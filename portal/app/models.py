import uuid
import enum
from datetime import datetime, timedelta

from flask_login import UserMixin
from sqlalchemy import Index, event, text
from sqlalchemy.dialects.postgresql import UUID, JSONB, ARRAY

from app import db


class ClearanceLevel(enum.IntEnum):
    UNCLASSIFIED = 0
    CUI = 1
    CONFIDENTIAL = 2
    SECRET = 3
    TOP_SECRET = 4
    TS_SCI = 5


class UserRole(enum.Enum):
    ANALYST = "ANALYST"
    SENIOR_ANALYST = "SENIOR_ANALYST"
    COLLECTION_MGR = "COLLECTION_MGR"
    SYS_ADMIN = "SYS_ADMIN"
    ORG_ADMIN = "ORG_ADMIN"
    FOREIGN_LIAISON = "FOREIGN_LIAISON"


class DocumentStatus(enum.Enum):
    DRAFT = "DRAFT"
    PENDING_REVIEW = "PENDING_REVIEW"
    APPROVED = "APPROVED"
    DISSEMINATED = "DISSEMINATED"
    ARCHIVED = "ARCHIVED"
    RECALLED = "RECALLED"


compartment_access = db.Table(
    "compartment_access",
    db.Column("user_id", db.Integer, db.ForeignKey("users.id"), primary_key=True),
    db.Column("compartment_id", db.Integer, db.ForeignKey("compartments.id"), primary_key=True),
    db.Column("granted_at", db.DateTime, default=datetime.utcnow),
    db.Column("granted_by", db.Integer, db.ForeignKey("users.id")),
)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(UUID(as_uuid=True), default=uuid.uuid4, unique=True, nullable=False)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    edipi = db.Column(db.String(10), unique=True, nullable=True)
    email = db.Column(db.String(255), nullable=False)
    password_hash = db.Column(db.String(256), nullable=True)
    totp_secret = db.Column(db.String(32), nullable=True)

    first_name = db.Column(db.String(64), nullable=False)
    last_name = db.Column(db.String(64), nullable=False)
    organization = db.Column(db.String(128), nullable=True)
    duty_station = db.Column(db.String(128), nullable=True)
    phone_dsn = db.Column(db.String(20), nullable=True)

    role = db.Column(db.Enum(UserRole), nullable=False, default=UserRole.ANALYST)
    clearance_level = db.Column(db.Integer, nullable=False, default=ClearanceLevel.UNCLASSIFIED)
    clearance_expiry = db.Column(db.Date, nullable=True)
    polygraph_date = db.Column(db.Date, nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    is_locked = db.Column(db.Boolean, default=False)
    failed_login_count = db.Column(db.Integer, default=0)
    last_login = db.Column(db.DateTime, nullable=True)
    password_changed_at = db.Column(db.DateTime, nullable=True)
    force_password_change = db.Column(db.Boolean, default=False)

    api_key = db.Column(db.String(64), nullable=True, unique=True)
    api_key_expires = db.Column(db.DateTime, nullable=True)

    nationality = db.Column(db.String(3), default="USA")
    releasability = db.Column(ARRAY(db.String(3)), default=list)
    metadata_ = db.Column("metadata", JSONB, default=dict)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    compartments = db.relationship(
        "Compartment", secondary=compartment_access, backref="authorized_users"
    )
    owned_documents = db.relationship("Document", backref="owner", lazy="dynamic",
                                       foreign_keys="Document.owner_id")

    __table_args__ = (
        Index("ix_users_org_role", "organization", "role"),
        Index("ix_users_clearance", "clearance_level", "is_active"),
    )

    def has_clearance_for(self, required_level):
        if self.clearance_expiry and self.clearance_expiry < datetime.utcnow().date():
            return False
        return self.clearance_level >= required_level

    def has_compartment_access(self, compartment_name):
        return any(c.name == compartment_name for c in self.compartments)

    def can_access_document(self, document):
        if self.role == UserRole.ORG_ADMIN:
            return True
        if not self.has_clearance_for(document.classification_level):
            return False
        return True

    def to_dict(self, include_sensitive=False):
        data = {
            "uuid": str(self.uuid),
            "username": self.username,
            "email": self.email,
            "first_name": self.first_name,
            "last_name": self.last_name,
            "organization": self.organization,
            "role": self.role.value if self.role else None,
            "clearance_level": self.clearance_level,
            "is_active": self.is_active,
            "nationality": self.nationality,
        }
        if include_sensitive:
            data["edipi"] = self.edipi
            data["api_key"] = self.api_key
            data["totp_secret"] = self.totp_secret
            data["phone_dsn"] = self.phone_dsn
            data["metadata"] = self.metadata_
        return data


class Compartment(db.Model):
    __tablename__ = "compartments"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(32), unique=True, nullable=False)
    display_name = db.Column(db.String(128), nullable=False)
    description = db.Column(db.Text, nullable=True)
    parent_id = db.Column(db.Integer, db.ForeignKey("compartments.id"), nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Document(db.Model):
    __tablename__ = "documents"

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(UUID(as_uuid=True), default=uuid.uuid4, unique=True, nullable=False)
    title = db.Column(db.String(512), nullable=False)
    serial_number = db.Column(db.String(64), unique=True, nullable=False)
    classification_level = db.Column(db.Integer, nullable=False)
    classification_caveats = db.Column(db.String(256), nullable=True)
    compartments = db.Column(ARRAY(db.String(32)), default=list)
    releasability = db.Column(ARRAY(db.String(3)), default=list)
    dissemination_controls = db.Column(db.String(128), nullable=True)

    status = db.Column(db.Enum(DocumentStatus), default=DocumentStatus.DRAFT)
    document_type = db.Column(db.String(64), nullable=True)
    source_agency = db.Column(db.String(128), nullable=True)
    producing_unit = db.Column(db.String(128), nullable=True)

    filename = db.Column(db.String(255), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    content_type = db.Column(db.String(128), nullable=True)
    file_size = db.Column(db.Integer, nullable=True)
    file_hash_sha256 = db.Column(db.String(64), nullable=True)
    storage_path = db.Column(db.String(512), nullable=False)
    is_encrypted = db.Column(db.Boolean, default=True)

    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    review_notes = db.Column(db.Text, nullable=True)
    reviewed_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)

    intel_start_date = db.Column(db.Date, nullable=True)
    intel_end_date = db.Column(db.Date, nullable=True)
    country_codes = db.Column(ARRAY(db.String(3)), default=list)
    topic_tags = db.Column(ARRAY(db.String(64)), default=list)
    metadata_ = db.Column("metadata", JSONB, default=dict)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (
        Index("ix_docs_classification", "classification_level", "status"),
        Index("ix_docs_serial", "serial_number"),
        Index("ix_docs_owner_status", "owner_id", "status"),
    )

    def to_dict(self, include_path=False):
        data = {
            "uuid": str(self.uuid),
            "title": self.title,
            "serial_number": self.serial_number,
            "classification_level": self.classification_level,
            "classification_caveats": self.classification_caveats,
            "compartments": self.compartments,
            "releasability": self.releasability,
            "status": self.status.value if self.status else None,
            "document_type": self.document_type,
            "owner_id": self.owner_id,
            "filename": self.original_filename,
            "file_size": self.file_size,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_path:
            data["storage_path"] = self.storage_path
        return data


class AccessRequest(db.Model):
    __tablename__ = "access_requests"

    id = db.Column(db.Integer, primary_key=True)
    uuid = db.Column(UUID(as_uuid=True), default=uuid.uuid4, unique=True)
    requester_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    document_id = db.Column(db.Integer, db.ForeignKey("documents.id"), nullable=True)
    compartment_id = db.Column(db.Integer, db.ForeignKey("compartments.id"), nullable=True)
    clearance_requested = db.Column(db.Integer, nullable=True)
    justification = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default="PENDING")
    approved_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    decided_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    requester = db.relationship("User", foreign_keys=[requester_id])


class AuditEntry(db.Model):
    __tablename__ = "audit_log"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    username = db.Column(db.String(64), nullable=True)
    action = db.Column(db.String(64), nullable=False)
    resource_type = db.Column(db.String(64), nullable=True)
    resource_id = db.Column(db.String(64), nullable=True)
    detail = db.Column(db.Text, nullable=True)
    source_ip = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(512), nullable=True)
    success = db.Column(db.Boolean, default=True)

    __table_args__ = (
        Index("ix_audit_user_action", "user_id", "action"),
        Index("ix_audit_resource", "resource_type", "resource_id"),
    )


class InteragencyFeed(db.Model):
    __tablename__ = "interagency_feeds"

    id = db.Column(db.Integer, primary_key=True)
    feed_name = db.Column(db.String(128), unique=True, nullable=False)
    feed_url = db.Column(db.String(512), nullable=False)
    feed_type = db.Column(db.String(32), default="TAXII")
    auth_method = db.Column(db.String(32), default="CERT")
    is_active = db.Column(db.Boolean, default=True)
    last_poll = db.Column(db.DateTime, nullable=True)
    poll_interval_minutes = db.Column(db.Integer, default=60)
    error_count = db.Column(db.Integer, default=0)
    last_error = db.Column(db.Text, nullable=True)
    config = db.Column(JSONB, default=dict)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
