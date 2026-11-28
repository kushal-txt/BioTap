import json
import os
import base64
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
