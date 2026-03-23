import sys
import os
import secrets
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from werkzeug.security import generate_password_hash
from app import create_app, db
from app.models import (
    User, UserRole, ClearanceLevel, Compartment, Document,
    DocumentStatus, InteragencyFeed
)


def seed():
    app = create_app()
    with app.app_context():
        db.create_all()

        if User.query.first():
            print("Database already seeded, skipping.")
            return

        compartments = [
            Compartment(name="HCS", display_name="HUMINT Control System",
                        description="Controls for human intelligence sources"),
            Compartment(name="SI", display_name="Special Intelligence",
                        description="Signals intelligence compartment"),
            Compartment(name="TK", display_name="Talent Keyhole",
                        description="Satellite and overhead imagery"),
            Compartment(name="GAMMA", display_name="GAMMA",
                        description="Sensitive SIGINT sub-compartment"),
            Compartment(name="ORCON", display_name="Originator Controlled",
                        description="Distribution controlled by originator"),
        ]
        for c in compartments:
            db.session.add(c)

        admin = User(
            username="admin",
            email="admin@meridian.mil",
            password_hash=generate_password_hash("Meridian#Admin2024!"),
            first_name="System",
            last_name="Administrator",
            organization="PEO-IEW&S",
            duty_station="Fort Belvoir",
            role=UserRole.ORG_ADMIN,
            clearance_level=ClearanceLevel.TS_SCI,
            clearance_expiry=(datetime.utcnow() + timedelta(days=730)).date(),
            edipi="1234567890",
            nationality="USA",
            api_key="mk_" + secrets.token_hex(24),
            api_key_expires=datetime.utcnow() + timedelta(days=365),
        )
        db.session.add(admin)

        sysadmin = User(
            username="jwright",
            email="james.wright@meridian.mil",
            password_hash=generate_password_hash("TempPass123!change"),
            first_name="James",
            last_name="Wright",
            organization="PEO-IEW&S",
            duty_station="Fort Belvoir",
            role=UserRole.SYS_ADMIN,
            clearance_level=ClearanceLevel.SECRET,
            clearance_expiry=(datetime.utcnow() + timedelta(days=365)).date(),
            edipi="2345678901",
            nationality="USA",
        )
        db.session.add(sysadmin)

        analyst = User(
            username="mgarcia",
            email="maria.garcia@meridian.mil",
            password_hash=generate_password_hash("Analyst2024Secure!"),
            first_name="Maria",
            last_name="Garcia",
            organization="INSCOM",
            duty_station="Fort Meade",
            role=UserRole.SENIOR_ANALYST,
            clearance_level=ClearanceLevel.TOP_SECRET,
            clearance_expiry=(datetime.utcnow() + timedelta(days=540)).date(),
            edipi="3456789012",
            nationality="USA",
            phone_dsn="555-0199",
        )
        db.session.add(analyst)

        collector = User(
            username="bthompson",
            email="brian.thompson@meridian.mil",
            password_hash=generate_password_hash("CollMgr#Secure9!"),
            first_name="Brian",
            last_name="Thompson",
            organization="DIA",
            duty_station="DIA HQ",
            role=UserRole.COLLECTION_MGR,
            clearance_level=ClearanceLevel.TS_SCI,
            clearance_expiry=(datetime.utcnow() + timedelta(days=600)).date(),
            edipi="4567890123",
            nationality="USA",
        )
        db.session.add(collector)

        liaison = User(
            username="a.davies",
            email="a.davies@mod.gov.uk",
            password_hash=generate_password_hash("FVEYLiaison2024!"),
            first_name="Alice",
            last_name="Davies",
            organization="UK MOD",
            duty_station="London",
            role=UserRole.FOREIGN_LIAISON,
            clearance_level=ClearanceLevel.SECRET,
            clearance_expiry=(datetime.utcnow() + timedelta(days=180)).date(),
            edipi=None,
            nationality="GBR",
            releasability=["GBR", "USA", "CAN", "AUS", "NZL"],
        )
        db.session.add(liaison)

        basic_analyst = User(
            username="rkim",
            email="rachel.kim@meridian.mil",
            password_hash=generate_password_hash("NewAnalyst2024!"),
            first_name="Rachel",
            last_name="Kim",
            organization="INSCOM",
            duty_station="Fort Meade",
            role=UserRole.ANALYST,
            clearance_level=ClearanceLevel.SECRET,
            clearance_expiry=(datetime.utcnow() + timedelta(days=400)).date(),
            edipi="5678901234",
            nationality="USA",
        )
        db.session.add(basic_analyst)

        db.session.flush()

        feed1 = InteragencyFeed(
            feed_name="DIA Threat Feed",
            feed_url="https://feeds.dia.mil/taxii/threat-indicators",
            feed_type="TAXII",
            auth_method="CERT",
            poll_interval_minutes=30,
        )
        feed2 = InteragencyFeed(
            feed_name="NSA SIGINT Digest",
            feed_url="https://stix.nsa.ic.gov/api/v2/bundles",
            feed_type="STIX",
            auth_method="CERT",
            poll_interval_minutes=60,
        )
        feed3 = InteragencyFeed(
            feed_name="FVEY Exchange",
            feed_url="https://exchange.fvey.int/intel/xml",
            feed_type="XML",
            auth_method="API_KEY",
            config={"api_key": "fvey-exchange-key-placeholder"},
            poll_interval_minutes=120,
        )
        db.session.add_all([feed1, feed2, feed3])

        db.session.commit()

        print("Database seeded successfully.")
        print("  Users created: 6")
        print("  Compartments: %d" % len(compartments))
        print("  Feeds: 3")
        print("")
        print("Default admin credentials:")
        print("  Username: admin")
        print("  Password: Meridian#Admin2024!")
        print("")
        print("Remember to change default passwords in production.")


if __name__ == "__main__":
    seed()
