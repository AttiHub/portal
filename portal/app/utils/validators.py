import re
from datetime import datetime


SERIAL_PATTERN = re.compile(r"^MERID-\d{8}-[A-F0-9]{8}$")

CLASSIFICATION_PATTERN = re.compile(
    r"^(UNCLASSIFIED|CUI|CONFIDENTIAL|SECRET|TOP SECRET"
    r"(\s*//\s*(SCI|SAP|NOFORN|REL\s+TO\s+[A-Z, ]+|FVEY|ORCON|PROPIN|RELIDO))*"
    r"(\s*//\s*(SCI|SAP|NOFORN|REL\s+TO\s+[A-Z, ]+|FVEY|ORCON|PROPIN|RELIDO))*)$",
    re.IGNORECASE
)

EMAIL_PATTERN = re.compile(
    r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*(\.[a-zA-Z]{2,})$"
)

EDIPI_PATTERN = re.compile(r"^\d{10}$")

USERNAME_PATTERN = re.compile(r"^[a-zA-Z][a-zA-Z0-9._-]{2,63}$")


def validate_serial_number(serial):
    if not serial:
        return False
    return bool(SERIAL_PATTERN.match(serial))


def validate_classification_marking(marking):
    if not marking:
        return False, "Empty marking"
    if not CLASSIFICATION_PATTERN.match(marking.strip()):
        return False, "Invalid classification format"
    return True, None


def validate_email(email):
    if not email or len(email) > 254:
        return False
    return bool(EMAIL_PATTERN.match(email))


def validate_edipi(edipi):
    if not edipi:
        return False
    return bool(EDIPI_PATTERN.match(str(edipi)))


def validate_username(username):
    if not username:
        return False
    return bool(USERNAME_PATTERN.match(username))


def validate_password_strength(password):
    issues = []

    if len(password) < 12:
        issues.append("Must be at least 12 characters")
    if not re.search(r"[A-Z]", password):
        issues.append("Must contain uppercase letter")
    if not re.search(r"[a-z]", password):
        issues.append("Must contain lowercase letter")
    if not re.search(r"\d", password):
        issues.append("Must contain digit")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        issues.append("Must contain special character")

    common_passwords = [
        "password", "123456", "qwerty", "admin", "welcome",
        "monkey", "dragon", "master", "login", "abc123",
    ]
    lower_pw = password.lower()
    for common in common_passwords:
        if common in lower_pw:
            issues.append("Contains common password pattern")
            break

    return len(issues) == 0, issues


def validate_document_upload(filename, file_size, content_type):
    issues = []

    if not filename:
        issues.append("Filename required")
    elif len(filename) > 255:
        issues.append("Filename too long")

    if file_size and file_size > 50 * 1024 * 1024:
        issues.append("File exceeds 50MB limit")

    allowed_types = {
        "application/pdf", "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "text/plain", "text/csv", "application/xml",
        "application/json", "image/png", "image/jpeg",
    }

    if content_type and content_type not in allowed_types:
        issues.append("Content type not allowed: %s" % content_type)

    return len(issues) == 0, issues


def sanitize_filename(filename):
    sanitized = re.sub(r"[^\w\s\-.]", "", filename)
    sanitized = sanitized.strip(". ")
    if not sanitized:
        sanitized = "unnamed_file"
    return sanitized


def sanitize_search_input(query):
    cleaned = query.strip()
    cleaned = re.sub(r"[;'\"\\]", "", cleaned)
    if len(cleaned) > 200:
        cleaned = cleaned[:200]
    return cleaned


def validate_date_range(start_str, end_str):
    try:
        start = datetime.fromisoformat(start_str) if start_str else None
        end = datetime.fromisoformat(end_str) if end_str else None
    except ValueError:
        return False, "Invalid date format"

    if start and end and start > end:
        return False, "Start date must be before end date"

    return True, None
