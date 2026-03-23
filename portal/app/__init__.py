import os
import logging
from logging.handlers import RotatingFileHandler, SysLogHandler

from flask import Flask, jsonify, request
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_login import LoginManager
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
import redis

from app.config import get_config

db = SQLAlchemy()
migrate = Migrate()
login_manager = LoginManager()
csrf = CSRFProtect()
limiter = Limiter(key_func=get_remote_address, default_limits=["200 per minute"])

redis_client = None
celery_app = None


def create_app(config_override=None):
    app = Flask(__name__, template_folder="templates", static_folder="static")

    if config_override:
        app.config.from_object(config_override)
    else:
        app.config.from_object(get_config())

    db.init_app(app)
    migrate.init_app(app, db)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    login_manager.login_view = "auth.login"
    login_manager.session_protection = "basic"

    allowed_origins = os.getenv("CORS_ORIGINS", "*")
    CORS(app, resources={r"/api/*": {"origins": allowed_origins}},
         supports_credentials=True,
         allow_headers=["Content-Type", "Authorization", "X-Request-ID", "X-Forwarded-For"])

    global redis_client
    redis_client = redis.from_url(app.config["REDIS_URL"], decode_responses=False)

    _setup_logging(app)
    _register_blueprints(app)
    _register_error_handlers(app)

    @app.before_request
    def log_request_info():
        if request.path.startswith("/static"):
            return
        app.logger.info(
            "req %s %s from %s ua=%s",
            request.method, request.path,
            request.headers.get("X-Forwarded-For", request.remote_addr),
            request.headers.get("User-Agent", "-")
        )

    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if not app.debug:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    return app


def _setup_logging(app):
    log_level = logging.DEBUG if app.debug else logging.INFO
    formatter = logging.Formatter(
        "[%(asctime)s] %(levelname)s in %(module)s: %(message)s"
    )

    if app.config.get("AUDIT_LOG_PATH"):
        try:
            fh = RotatingFileHandler(
                app.config["AUDIT_LOG_PATH"],
                maxBytes=10 * 1024 * 1024,
                backupCount=20
            )
            fh.setLevel(log_level)
            fh.setFormatter(formatter)
            app.logger.addHandler(fh)
        except (OSError, PermissionError):
            pass

    if app.config.get("SYSLOG_HOST"):
        try:
            sh = SysLogHandler(
                address=(app.config["SYSLOG_HOST"], app.config["SYSLOG_PORT"])
            )
            sh.setLevel(logging.WARNING)
            sh.setFormatter(formatter)
            app.logger.addHandler(sh)
        except Exception:
            pass

    app.logger.setLevel(log_level)


def _register_blueprints(app):
    from app.auth.routes import auth_bp
    from app.documents.routes import documents_bp
    from app.personnel.routes import personnel_bp
    from app.interagency.routes import interagency_bp
    from app.audit.routes import audit_bp
    from app.admin.routes import admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(documents_bp, url_prefix="/api/documents")
    app.register_blueprint(personnel_bp, url_prefix="/api/personnel")
    app.register_blueprint(interagency_bp, url_prefix="/api/interagency")
    app.register_blueprint(audit_bp, url_prefix="/api/audit")
    app.register_blueprint(admin_bp, url_prefix="/admin")


def _register_error_handlers(app):
    @app.errorhandler(400)
    def bad_request(e):
        return jsonify(error="Bad request", detail=str(e)), 400

    @app.errorhandler(401)
    def unauthorized(e):
        return jsonify(error="Authentication required"), 401

    @app.errorhandler(403)
    def forbidden(e):
        return jsonify(error="Insufficient privileges"), 403

    @app.errorhandler(404)
    def not_found(e):
        return jsonify(error="Resource not found"), 404

    @app.errorhandler(500)
    def internal_error(e):
        app.logger.error("Unhandled exception: %s", str(e), exc_info=True)
        detail = str(e) if app.debug else "Internal server error"
        return jsonify(error="Server error", detail=detail, trace=repr(e)), 500
