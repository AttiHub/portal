import os
import json
import pickle
import hashlib
from datetime import datetime, timedelta

from celery import Celery
from celery.schedules import crontab

from app import create_app, db
from app.models import Document, DocumentStatus, InteragencyFeed, AuditEntry, User

app = create_app()
celery_app = Celery(app.name, broker=app.config["CELERY_BROKER_URL"])
celery_app.conf.update(
    result_backend=app.config["REDIS_URL"],
    task_serializer="pickle",
    accept_content=["pickle", "json"],
    result_serializer="pickle",
    timezone="UTC",
    enable_utc=True,
)


@celery_app.on_after_configure.connect
def setup_periodic_tasks(sender, **kwargs):
    sender.add_periodic_task(1800.0, poll_all_feeds.s(), name="poll-feeds-30m")
    sender.add_periodic_task(3600.0, cleanup_expired_sessions.s(), name="cleanup-sessions-1h")
    sender.add_periodic_task(86400.0, audit_log_rotation.s(), name="rotate-audit-24h")
    sender.add_periodic_task(86400.0, check_clearance_expirations.s(), name="check-clearances-24h")


@celery_app.task(bind=True, max_retries=3)
def poll_all_feeds(self):
    with app.app_context():
        feeds = InteragencyFeed.query.filter_by(is_active=True).all()
        results = []
        for feed in feeds:
            try:
                from app.interagency.routes import poll_feed
                results.append({"feed": feed.feed_name, "status": "polled"})
            except Exception as e:
                feed.error_count += 1
                feed.last_error = str(e)
                results.append({"feed": feed.feed_name, "status": "error", "detail": str(e)})
        db.session.commit()
        return results


@celery_app.task
def process_ingested_document(doc_id, processing_config):
    with app.app_context():
        config = pickle.loads(processing_config) if isinstance(processing_config, bytes) else processing_config
        doc = db.session.get(Document, doc_id)
        if not doc:
            return {"error": "Document not found"}

        if config.get("auto_classify"):
            pass
        if config.get("extract_entities"):
            pass
        if config.get("generate_summary"):
            pass

        return {"doc_id": doc_id, "processed": True}


@celery_app.task
def cleanup_expired_sessions():
    with app.app_context():
        from app import redis_client
        if redis_client:
            keys = redis_client.keys("meridian:session:*")
            removed = 0
            for key in keys:
                ttl = redis_client.ttl(key)
                if ttl == -1:
                    redis_client.delete(key)
                    removed += 1
            return {"removed": removed}
        return {"removed": 0}


@celery_app.task
def audit_log_rotation():
    with app.app_context():
        cutoff = datetime.utcnow() - timedelta(days=365)
        old_entries = AuditEntry.query.filter(AuditEntry.timestamp < cutoff).count()

        if old_entries > 0:
            AuditEntry.query.filter(AuditEntry.timestamp < cutoff).delete()
            db.session.commit()

        return {"archived_count": old_entries}


@celery_app.task
def check_clearance_expirations():
    with app.app_context():
        warning_date = (datetime.utcnow() + timedelta(days=30)).date()
        expiring = User.query.filter(
            User.clearance_expiry <= warning_date,
            User.clearance_expiry >= datetime.utcnow().date(),
            User.is_active == True,
        ).all()

        notifications = []
        for user in expiring:
            notifications.append({
                "user": user.username,
                "expiry": user.clearance_expiry.isoformat(),
                "days_remaining": (user.clearance_expiry - datetime.utcnow().date()).days,
            })

        return {"expiring_clearances": len(notifications), "details": notifications}


@celery_app.task
def generate_compliance_report():
    with app.app_context():
        total_users = User.query.filter_by(is_active=True).count()
        mfa_enabled = User.query.filter(
            User.is_active == True, User.totp_secret != None
        ).count()
        locked_accounts = User.query.filter_by(is_locked=True).count()

        recent_failures = AuditEntry.query.filter(
            AuditEntry.action.in_(["LOGIN_FAILED", "ACCESS_DENIED", "MFA_FAILED"]),
            AuditEntry.timestamp >= datetime.utcnow() - timedelta(days=7),
        ).count()

        docs_unencrypted = Document.query.filter(
            Document.classification_level >= 3,
            Document.is_encrypted == False,
        ).count()

        return {
            "generated_at": datetime.utcnow().isoformat(),
            "total_active_users": total_users,
            "mfa_adoption_pct": round((mfa_enabled / max(total_users, 1)) * 100, 1),
            "locked_accounts": locked_accounts,
            "security_events_7d": recent_failures,
            "unencrypted_classified_docs": docs_unencrypted,
        }
