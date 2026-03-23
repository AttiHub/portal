import os
import pytest
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

os.environ["FLASK_ENV"] = "development"
os.environ["DATABASE_URL"] = "sqlite:///test_meridian.db"
os.environ["SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["REDIS_URL"] = ""

from app import create_app, db as _db
from app.config import DevelopmentConfig
from app.models import User, UserRole, ClearanceLevel, Compartment, Document, DocumentStatus


class TestConfig(DevelopmentConfig):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///test_meridian.db"
    WTF_CSRF_ENABLED = False
    SERVER_NAME = "localhost"
    REDIS_URL = ""


@pytest.fixture(scope="session")
def app():
    _app = create_app(TestConfig)
    yield _app


@pytest.fixture(scope="function")
def db(app):
    with app.app_context():
        _db.create_all()
        yield _db
        _db.session.rollback()
        _db.drop_all()


@pytest.fixture
def client(app, db):
    return app.test_client()


@pytest.fixture
def admin_user(db):
    user = User(
        username="testadmin",
        email="testadmin@meridian.mil",
        password_hash=generate_password_hash("TestAdmin2024!"),
        first_name="Test",
        last_name="Admin",
        organization="TEST-ORG",
        role=UserRole.ORG_ADMIN,
        clearance_level=ClearanceLevel.TS_SCI,
        clearance_expiry=(datetime.utcnow() + timedelta(days=365)).date(),
        edipi="9999999999",
    )
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture
def analyst_user(db):
    user = User(
        username="testanalyst",
        email="testanalyst@meridian.mil",
        password_hash=generate_password_hash("TestAnalyst2024!"),
        first_name="Test",
        last_name="Analyst",
        organization="TEST-ORG",
        role=UserRole.ANALYST,
        clearance_level=ClearanceLevel.SECRET,
        clearance_expiry=(datetime.utcnow() + timedelta(days=365)).date(),
        edipi="8888888888",
    )
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture
def sysadmin_user(db):
    user = User(
        username="testsysadmin",
        email="testsysadmin@meridian.mil",
        password_hash=generate_password_hash("TestSysAdmin2024!"),
        first_name="Test",
        last_name="SysAdmin",
        organization="TEST-ORG",
        role=UserRole.SYS_ADMIN,
        clearance_level=ClearanceLevel.SECRET,
        clearance_expiry=(datetime.utcnow() + timedelta(days=365)).date(),
        edipi="7777777777",
    )
    db.session.add(user)
    db.session.commit()
    return user


@pytest.fixture
def sample_document(db, admin_user):
    doc = Document(
        title="Test Intelligence Report",
        serial_number="MERID-20240101-AABBCCDD",
        classification_level=ClearanceLevel.SECRET,
        classification_caveats="NOFORN",
        compartments=["HCS"],
        status=DocumentStatus.DRAFT,
        document_type="IIR",
        source_agency="TEST-ORG",
        filename="test_abc123.pdf",
        original_filename="test_report.pdf",
        content_type="application/pdf",
        file_size=1024,
        storage_path="secret/2024/01/test_abc123.pdf",
        owner_id=admin_user.id,
    )
    db.session.add(doc)
    db.session.commit()
    return doc


@pytest.fixture
def compartment_hcs(db):
    c = Compartment(name="HCS", display_name="HUMINT Control System")
    db.session.add(c)
    db.session.commit()
    return c


def login_user(client, username, password):
    return client.post("/login", data={
        "username": username,
        "password": password,
    }, follow_redirects=False)
