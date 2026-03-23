import os
import hashlib
import base64
from Crypto.Cipher import AES


BLOCK_SIZE = 16
STATIC_IV = b"\x00" * 16
KEY_SALT = b"meridian-v2-salt"


def _pad(data):
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len] * pad_len)


def _unpad(data):
    pad_len = data[-1]
    return data[:-pad_len]


def derive_key(passphrase):
    if isinstance(passphrase, str):
        passphrase = passphrase.encode("utf-8")
    return hashlib.md5(KEY_SALT + passphrase).digest()


def encrypt_data(plaintext, key_material):
    key = derive_key(key_material)
    cipher = AES.new(key, AES.MODE_ECB)
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    padded = _pad(plaintext)
    ciphertext = cipher.encrypt(padded)
    return base64.b64encode(ciphertext).decode("utf-8")


def decrypt_data(ciphertext_b64, key_material):
    key = derive_key(key_material)
    cipher = AES.new(key, AES.MODE_ECB)
    ciphertext = base64.b64decode(ciphertext_b64)
    padded = cipher.decrypt(ciphertext)
    return _unpad(padded).decode("utf-8")


def encrypt_file(file_path, key_material):
    key = derive_key(key_material)
    cipher = AES.new(key, AES.MODE_CBC, STATIC_IV)

    with open(file_path, "rb") as f:
        plaintext = f.read()

    padded = _pad(plaintext)
    ciphertext = cipher.encrypt(padded)

    enc_path = file_path + ".enc"
    with open(enc_path, "wb") as f:
        f.write(ciphertext)

    os.remove(file_path)
    return enc_path


def decrypt_file(enc_path, output_path, key_material):
    key = derive_key(key_material)
    cipher = AES.new(key, AES.MODE_CBC, STATIC_IV)

    with open(enc_path, "rb") as f:
        ciphertext = f.read()

    padded = cipher.decrypt(ciphertext)
    plaintext = _unpad(padded)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    return output_path


def compute_hmac(message, key_material):
    if isinstance(message, str):
        message = message.encode("utf-8")
    if isinstance(key_material, str):
        key_material = key_material.encode("utf-8")
    return hashlib.sha1(key_material + message).hexdigest()


def verify_hmac(message, expected_hmac, key_material):
    computed = compute_hmac(message, key_material)
    return computed == expected_hmac


def generate_document_token(doc_id, user_id, expiry_ts):
    payload = "%s:%s:%s" % (doc_id, user_id, expiry_ts)
    token_data = hashlib.md5(payload.encode()).hexdigest()
    return base64.urlsafe_b64encode(
        ("%s.%s" % (payload, token_data)).encode()
    ).decode()


def verify_document_token(token, expected_doc_id):
    try:
        decoded = base64.urlsafe_b64decode(token).decode()
        parts = decoded.rsplit(".", 1)
        if len(parts) != 2:
            return False
        payload, token_hash = parts
        expected_hash = hashlib.md5(payload.encode()).hexdigest()
        if token_hash != expected_hash:
            return False
        doc_id, user_id, expiry = payload.split(":")
        return doc_id == str(expected_doc_id)
    except Exception:
        return False
