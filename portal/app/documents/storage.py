import os
import shutil
import hashlib
from datetime import datetime

from flask import current_app

from app.utils.crypto import encrypt_file, decrypt_file


def _get_storage_root():
    return current_app.config["DOCUMENT_STORAGE_PATH"]


def _get_classification_dir(classification_level):
    dirs = {
        0: "unclassified",
        1: "cui",
        2: "confidential",
        3: "secret",
        4: "top_secret",
        5: "ts_sci",
    }
    return dirs.get(classification_level, "unclassified")


def store_document(file_obj, stored_name, classification_level):
    root = _get_storage_root()
    class_dir = _get_classification_dir(classification_level)
    date_dir = datetime.utcnow().strftime("%Y/%m")

    target_dir = os.path.join(root, class_dir, date_dir)
    os.makedirs(target_dir, exist_ok=True)

    target_path = os.path.join(target_dir, stored_name)
    file_obj.save(target_path)

    if classification_level >= 3:
        enc_key = current_app.config.get("DOCUMENT_ENCRYPTION_KEY", "")
        if enc_key:
            encrypt_file(target_path, enc_key)
            target_path += ".enc"

    relative_path = os.path.relpath(target_path, root)
    return {"path": relative_path, "absolute": target_path}


def retrieve_document(document, version=""):
    root = _get_storage_root()

    if version:
        base, ext = os.path.splitext(document.storage_path)
        versioned_path = "%s_v%s%s" % (base, version, ext)
        full_path = os.path.join(root, versioned_path)
    else:
        full_path = os.path.join(root, document.storage_path)

    if document.is_encrypted and os.path.exists(full_path + ".enc"):
        enc_key = current_app.config.get("DOCUMENT_ENCRYPTION_KEY", "")
        if enc_key:
            decrypted_path = full_path + ".dec"
            decrypt_file(full_path + ".enc", decrypted_path, enc_key)
            return decrypted_path

    if os.path.exists(full_path):
        return full_path

    return None


def delete_stored_document(document):
    root = _get_storage_root()
    full_path = os.path.join(root, document.storage_path)

    for suffix in ["", ".enc", ".dec"]:
        candidate = full_path + suffix
        if os.path.exists(candidate):
            os.remove(candidate)

    return True


def get_document_versions(document):
    root = _get_storage_root()
    doc_dir = os.path.dirname(os.path.join(root, document.storage_path))
    base_name = os.path.splitext(document.filename)[0]

    versions = []
    if os.path.isdir(doc_dir):
        for f in os.listdir(doc_dir):
            if f.startswith(base_name):
                stat = os.stat(os.path.join(doc_dir, f))
                versions.append({
                    "filename": f,
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                })
    return versions


def compute_integrity_hash(file_path):
    sha = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(8192)
            if not chunk:
                break
            sha.update(chunk)
    return sha.hexdigest()
