"""backend/app/services/token_vault.py
Secure credential encryption and vaulting service for AgentShield.
Encrypts tokens, API keys, and sensitive OAuth credentials at rest.
Uses Windows DPAPI (Data Protection API) when available, with
PBKDF2 + HMAC-SHA256 authenticated encryption fallback.
Zero-Trust compliant: Never logs raw credentials or plaintext tokens.
"""

import os
import sys
import hmac
import json
import base64
import hashlib
import secrets
from typing import Optional

from ..core.config import JWT_SECRET

# Prefix marker to distinguish encryption formats
DPAPI_PREFIX = "dpapi:"
HMAC_PREFIX = "vault-enc:v1:"


def _get_derived_key(salt: bytes) -> bytes:
    """Derives a 32-byte key from JWT_SECRET using PBKDF2."""
    return hashlib.pbkdf2_hmac("sha256", JWT_SECRET.encode("utf-8"), salt, 100000, dklen=32)


# ==========================================
# Windows DPAPI Implementation
# ==========================================

def _encrypt_dpapi(plaintext: str) -> Optional[str]:
    """Encrypts plaintext using Windows DPAPI."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char))
            ]

        pDataIn = DATA_BLOB()
        data_bytes = plaintext.encode("utf-8")
        pDataIn.cbData = len(data_bytes)
        pDataIn.pbData = ctypes.cast(ctypes.create_string_buffer(data_bytes), ctypes.POINTER(ctypes.c_char))

        pDataOut = DATA_BLOB()
        CRYPTPROTECT_UI_FORBIDDEN = 0x01

        res = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(pDataIn),
            "AgentShield Token Vault",
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(pDataOut)
        )
        if not res:
            return None

        cipher_bytes = ctypes.string_at(pDataOut.pbData, pDataOut.cbData)
        ctypes.windll.kernel32.LocalFree(pDataOut.pbData)
        return DPAPI_PREFIX + base64.b64encode(cipher_bytes).decode("ascii")
    except Exception:
        return None


def _decrypt_dpapi(cipher_str: str) -> Optional[str]:
    """Decrypts ciphertext using Windows DPAPI."""
    if os.name != "nt" or not cipher_str.startswith(DPAPI_PREFIX):
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [
                ("cbData", wintypes.DWORD),
                ("pbData", ctypes.POINTER(ctypes.c_char))
            ]

        raw_b64 = cipher_str[len(DPAPI_PREFIX):]
        cipher_bytes = base64.b64decode(raw_b64)

        pDataIn = DATA_BLOB()
        pDataIn.cbData = len(cipher_bytes)
        pDataIn.pbData = ctypes.cast(ctypes.create_string_buffer(cipher_bytes), ctypes.POINTER(ctypes.c_char))

        pDataOut = DATA_BLOB()
        CRYPTPROTECT_UI_FORBIDDEN = 0x01

        res = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(pDataIn),
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(pDataOut)
        )
        if not res:
            return None

        plain_bytes = ctypes.string_at(pDataOut.pbData, pDataOut.cbData)
        ctypes.windll.kernel32.LocalFree(pDataOut.pbData)
        return plain_bytes.decode("utf-8")
    except Exception:
        return None


# ==========================================
# PBKDF2 + Keystream Fallback
# ==========================================

def _encrypt_fallback(plaintext: str) -> str:
    """Authenticated stream cipher using PBKDF2-derived keystream + HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    key = _get_derived_key(salt)
    data_bytes = plaintext.encode("utf-8")

    # Generate pseudo-random keystream of equal length
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(data_bytes):
        block = hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
        keystream.extend(block)
        counter += 1

    ciphertext = bytes(a ^ b for a, b in zip(data_bytes, keystream[:len(data_bytes)]))
    tag = hmac.new(key, salt + ciphertext, hashlib.sha256).digest()

    payload = salt + tag + ciphertext
    return HMAC_PREFIX + base64.b64encode(payload).decode("ascii")


def _decrypt_fallback(cipher_str: str) -> str:
    """Decrypts and verifies authenticated fallback cipher."""
    raw_b64 = cipher_str[len(HMAC_PREFIX):]
    payload = base64.b64decode(raw_b64)

    if len(payload) < 48:
        raise ValueError("Invalid vault ciphertext format")

    salt = payload[:16]
    tag = payload[16:48]
    ciphertext = payload[48:]

    key = _get_derived_key(salt)
    expected_tag = hmac.new(key, salt + ciphertext, hashlib.sha256).digest()

    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Cryptographic authentication failed: Corrupted or tampered ciphertext")

    keystream = bytearray()
    counter = 0
    while len(keystream) < len(ciphertext):
        block = hashlib.sha256(key + counter.to_bytes(4, "big")).digest()
        keystream.extend(block)
        counter += 1

    plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream[:len(ciphertext)]))
    return plaintext.decode("utf-8")


# ==========================================
# Public Vault Interface
# ==========================================

def encrypt_credential(plaintext: str) -> str:
    """Encrypts credential using DPAPI (on Windows) or authenticated PBKDF2 stream cipher."""
    if not plaintext:
        return ""
    # Try Windows DPAPI first
    dpapi_result = _encrypt_dpapi(plaintext)
    if dpapi_result:
        return dpapi_result
    return _encrypt_fallback(plaintext)


def decrypt_credential(cipher_str: str) -> str:
    """Decrypts ciphertext using DPAPI or authenticated fallback cipher."""
    if not cipher_str:
        return ""
    if cipher_str.startswith(DPAPI_PREFIX):
        dpapi_res = _decrypt_dpapi(cipher_str)
        if dpapi_res is not None:
            return dpapi_res
    if cipher_str.startswith(HMAC_PREFIX):
        return _decrypt_fallback(cipher_str)
    # If unencrypted legacy string
    return cipher_str


def mask_token(token: Optional[str]) -> str:
    """Returns safe masked preview of a token for UI/logs, e.g. ya29.a0...x8Y2."""
    if not token or len(token) < 10:
        return "[NOT_CONFIGURED]"
    return f"{token[:8]}...{token[-4:]}"
