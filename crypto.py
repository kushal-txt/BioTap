import json
import os
import base64
import hmac
import hashlib
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# In production or on Render, provide via environment variable BIOTAP_MASTER_KEY
# 256-bit AES master key (32 bytes)
_DEFAULT_KEY = b"BioTapEmergencyMedicalMasterKey!"  # Exactly 32 bytes

def get_master_key() -> bytes:
    env_key = os.getenv("BIOTAP_MASTER_KEY")
    if env_key:
        return env_key.encode("utf-8")[:32].ljust(32, b"0")
    return _DEFAULT_KEY

def encrypt_vault_payload(data: dict) -> tuple[str, str]:
    """
    Encrypts a sensitive dictionary payload using AES-256-GCM.
    Returns (nonce_b64, ciphertext_b64).
    """
    key = get_master_key()
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)  # 96-bit standard nonce for GCM
    
    plaintext = json.dumps(data).encode("utf-8")
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    
    nonce_b64 = base64.b64encode(nonce).decode("utf-8")
    ciphertext_b64 = base64.b64encode(ciphertext).decode("utf-8")
    
    return nonce_b64, ciphertext_b64

def decrypt_vault_payload(nonce_b64: str, ciphertext_b64: str) -> dict:
    """
    Decrypts an AES-256-GCM encrypted vault payload.
    Returns the parsed dictionary.
    """
    key = get_master_key()
    aesgcm = AESGCM(key)
    
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8"))

def hash_password(password: str) -> str:
    """Hashes password using PBKDF2-HMAC-SHA256 with random 16-byte salt."""
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return base64.b64encode(salt).decode("utf-8") + "$" + base64.b64encode(dk).decode("utf-8")

def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies password against PBKDF2-HMAC-SHA256 hash in constant time."""
    if not stored_hash or "$" not in stored_hash:
        return False
    try:
        salt_b64, dk_b64 = stored_hash.split("$", 1)
        salt = base64.b64decode(salt_b64)
        expected_dk = base64.b64decode(dk_b64)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
        return hmac.compare_digest(dk, expected_dk)
    except Exception:
        return False

def compute_log_hash(prev_hash: str, patient_id: str, tag_id: str, access_type: str,
                     badge: str, reason: str, ip: str, timestamp: str) -> str:
    """Computes SHA-256 chain hash for tamper-evident audit logging."""
    payload = "|".join([
        prev_hash or "GENESIS",
        patient_id or "",
        tag_id or "",
        access_type or "",
        badge or "",
        reason or "",
        ip or "",
        timestamp or "",
    ])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()

def sign_session(username: str, role: str, ttl_seconds: int = 86400) -> str:
    """Creates an HMAC-SHA256 signed session token with role."""
    exp = int(time.time()) + ttl_seconds
    msg = f"{username}|{role}|{exp}".encode("utf-8")
    sig = hmac.new(get_master_key(), msg, hashlib.sha256).hexdigest()
    return f"{username}|{role}|{exp}|{sig}"

def verify_session(token: str) -> dict | None:
    """Verifies an HMAC-SHA256 signed session token. Returns {'username', 'role'} or None."""
    if not token:
        return None
    parts = token.split("|")
    if len(parts) != 4:
        return None
    username, role, exp_str, sig = parts
    try:
        if int(exp_str) < int(time.time()):
            return None
    except ValueError:
        return None
    msg = f"{username}|{role}|{exp_str}".encode("utf-8")
    expected_sig = hmac.new(get_master_key(), msg, hashlib.sha256).hexdigest()
    if hmac.compare_digest(sig, expected_sig):
        return {"username": username, "role": role}
    return None
