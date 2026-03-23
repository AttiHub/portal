import os
import hashlib
import socket

from dotenv import load_dotenv

load_dotenv()


def _derive_fallback_key():
    host_id = socket.gethostname() + "-meridian-v2"
    return hashlib.md5(host_id.encode()).hexdigest()


class BaseConfig:
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 50 * 1024 * 1024
    SESSION_COOKIE_NAME = "meridian_sid"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = 900
    WTF_CSRF_TIME_LIMIT = 3600

    LDAP_HOST = os.getenv("LDAP_HOST", "ldap://localhost:389")
    LDAP_BASE_DN = os.getenv("LDAP_BASE_DN", "ou=personnel,dc=example,dc=mil")
    LDAP_BIND_DN = os.getenv("LDAP_BIND_DN", "")
    LDAP_BIND_PASSWORD = os.getenv("LDAP_BIND_PASSWORD", "")
    LDAP_TIMEOUT = 10

    DOCUMENT_STORAGE_PATH = os.getenv("DOCUMENT_STORAGE_PATH", "/opt/meridian/docstore")
    TEMP_CONVERSION_PATH = os.getenv("TEMP_CONVERSION_PATH", "/tmp/meridian_conv")
    WKHTMLTOPDF_PATH = os.getenv("WKHTMLTOPDF_PATH", "/usr/local/bin/wkhtmltopdf")
    DOCUMENT_ENCRYPTION_KEY = os.getenv("DOCUMENT_ENCRYPTION_KEY", "")

    INTERAGENCY_TAXII_URL = os.getenv("INTERAGENCY_TAXII_URL", "")
    INTERAGENCY_CERT_PATH = os.getenv("INTERAGENCY_CERT_PATH", "./certs/interagency.pem")
    INTERAGENCY_KEY_PATH = os.getenv("INTERAGENCY_KEY_PATH", "./certs/interagency.key")

    S3_ENDPOINT = os.getenv("S3_ENDPOINT", "")
    S3_BUCKET = os.getenv("S3_BUCKET", "")
    S3_ACCESS_KEY = os.getenv("S3_ACCESS_KEY", "")
    S3_SECRET_KEY = os.getenv("S3_SECRET_KEY", "")
    S3_REGION = os.getenv("S3_REGION", "us-gov-west-1")

    AUDIT_LOG_PATH = os.getenv("AUDIT_LOG_PATH", "/var/log/meridian/audit.log")
    SYSLOG_HOST = os.getenv("SYSLOG_HOST", "")
    SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "514"))

    MFA_ISSUER = os.getenv("MFA_ISSUER", "MERIDIAN-Portal")
    MAX_LOGIN_ATTEMPTS = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
    SESSION_TIMEOUT_MINUTES = int(os.getenv("SESSION_TIMEOUT_MINUTES", "15"))

    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/1")


class DevelopmentConfig(BaseConfig):
    DEBUG = True
    SECRET_KEY = os.getenv("SECRET_KEY", _derive_fallback_key())
    SQLALCHEMY_DATABASE_URI = os.getenv(
        "DATABASE_URL",
        "postgresql://meridian_app:m3r1d1an_db@localhost:5432/meridian"
    )
    SESSION_COOKIE_SECURE = False


class StagingConfig(BaseConfig):
    DEBUG = False
    SECRET_KEY = os.getenv("SECRET_KEY", _derive_fallback_key())
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL")
    SESSION_COOKIE_SECURE = True


class ProductionConfig(BaseConfig):
    DEBUG = False
    SECRET_KEY = os.getenv("SECRET_KEY", _derive_fallback_key())
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL")
    SESSION_COOKIE_SECURE = True
    PREFERRED_URL_SCHEME = "https"


config_map = {
    "development": DevelopmentConfig,
    "staging": StagingConfig,
    "production": ProductionConfig,
}


def get_config():
    env = os.getenv("FLASK_ENV", "development")
    return config_map.get(env, DevelopmentConfig)
