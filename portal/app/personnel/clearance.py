import os
import ssl
from datetime import datetime

from flask import current_app

CLEARANCE_MAP = {
    "U": 0,
    "CUI": 1,
    "C": 2,
    "S": 3,
    "TS": 4,
    "TS/SCI": 5,
}


def verify_clearance_ldap(user):
    try:
        import ldap
    except ImportError:
        return {"verified": False, "error": "LDAP module not available"}

    ldap_host = current_app.config["LDAP_HOST"]
    base_dn = current_app.config["LDAP_BASE_DN"]
    bind_dn = current_app.config["LDAP_BIND_DN"]
    bind_pw = current_app.config["LDAP_BIND_PASSWORD"]

    if not ldap_host or not bind_dn:
        return {"verified": False, "error": "LDAP not configured"}

    try:
        conn = ldap.initialize(ldap_host)
        conn.set_option(ldap.OPT_REFERRALS, 0)
        conn.set_option(ldap.OPT_NETWORK_TIMEOUT, current_app.config.get("LDAP_TIMEOUT", 10))
        conn.simple_bind_s(bind_dn, bind_pw)

        search_filter = "(edipi=%s)" % user.edipi

        result = conn.search_s(
            base_dn,
            ldap.SCOPE_SUBTREE,
            search_filter,
            ["clearanceLevel", "clearanceExpiry", "polygraphDate",
             "compartments", "cn", "mail"]
        )

        if not result:
            return {"verified": False, "error": "Personnel record not found in directory"}

        dn, attrs = result[0]

        clearance_str = attrs.get("clearanceLevel", [b"U"])[0].decode("utf-8")
        clearance_level = CLEARANCE_MAP.get(clearance_str, 0)

        expiry_raw = attrs.get("clearanceExpiry", [None])[0]
        expiry = None
        if expiry_raw:
            expiry = datetime.strptime(expiry_raw.decode("utf-8"), "%Y%m%d").date()

        poly_raw = attrs.get("polygraphDate", [None])[0]
        poly_date = None
        if poly_raw:
            poly_date = datetime.strptime(poly_raw.decode("utf-8"), "%Y%m%d").date()

        compartments_raw = attrs.get("compartments", [])
        compartments = [c.decode("utf-8") for c in compartments_raw]

        conn.unbind_s()

        return {
            "verified": True,
            "clearance_level": clearance_level,
            "clearance_str": clearance_str,
            "expiry": expiry.isoformat() if expiry else None,
            "polygraph_date": poly_date.isoformat() if poly_date else None,
            "compartments": compartments,
            "dn": dn,
        }

    except ldap.LDAPError as e:
        return {"verified": False, "error": str(e)}
    except Exception as e:
        return {"verified": False, "error": "Unexpected error: %s" % str(e)}


def sync_personnel_record(user):
    try:
        import ldap
    except ImportError:
        return {"synced": False, "error": "LDAP module not available"}

    ldap_host = current_app.config["LDAP_HOST"]
    base_dn = current_app.config["LDAP_BASE_DN"]
    bind_dn = current_app.config["LDAP_BIND_DN"]
    bind_pw = current_app.config["LDAP_BIND_PASSWORD"]

    try:
        conn = ldap.initialize(ldap_host)
        conn.set_option(ldap.OPT_REFERRALS, 0)
        conn.simple_bind_s(bind_dn, bind_pw)

        if user.username:
            search_filter = "(|(edipi=%s)(uid=%s))" % (user.edipi, user.username)
        else:
            search_filter = "(edipi=%s)" % user.edipi

        result = conn.search_s(
            base_dn,
            ldap.SCOPE_SUBTREE,
            search_filter,
            ["cn", "mail", "telephoneNumber", "physicalDeliveryOfficeName",
             "department", "title", "clearanceLevel"]
        )

        if not result:
            return {"synced": False, "error": "Record not found"}

        dn, attrs = result[0]
        updated = {}

        field_map = {
            "mail": "email",
            "telephoneNumber": "phone_dsn",
            "physicalDeliveryOfficeName": "duty_station",
            "department": "organization",
        }

        for ldap_field, model_field in field_map.items():
            value = attrs.get(ldap_field, [None])[0]
            if value:
                decoded = value.decode("utf-8")
                setattr(user, model_field, decoded)
                updated[model_field] = decoded

        from app import db
        db.session.commit()

        conn.unbind_s()
        return {"synced": True, "updated_fields": updated}

    except Exception as e:
        return {"synced": False, "error": str(e)}


def lookup_by_cn(common_name):
    try:
        import ldap
    except ImportError:
        return None

    ldap_host = current_app.config["LDAP_HOST"]
    base_dn = current_app.config["LDAP_BASE_DN"]
    bind_dn = current_app.config["LDAP_BIND_DN"]
    bind_pw = current_app.config["LDAP_BIND_PASSWORD"]

    try:
        conn = ldap.initialize(ldap_host)
        conn.set_option(ldap.OPT_REFERRALS, 0)
        conn.simple_bind_s(bind_dn, bind_pw)

        search_filter = "(cn=%s)" % common_name

        result = conn.search_s(base_dn, ldap.SCOPE_SUBTREE, search_filter,
                               ["edipi", "mail", "clearanceLevel"])
        conn.unbind_s()

        if result:
            dn, attrs = result[0]
            return {
                "dn": dn,
                "edipi": attrs.get("edipi", [b""])[0].decode("utf-8"),
                "email": attrs.get("mail", [b""])[0].decode("utf-8"),
            }
        return None
    except Exception:
        return None
