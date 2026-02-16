#!/usr/bin/env python3

"""
Fernet_v1.0 - Python Fernet Token Decryption Module
Copyright (C) 2026 Garland Glessner <gglessner@gmail.com>

Decrypts Python cryptography library Fernet tokens. Fernet is the default
symmetric encryption choice for Python developers. Under the hood it's
AES-128-CBC with HMAC-SHA256 for authentication, but the token format
is specific: version(1) + timestamp(8) + IV(16) + ciphertext + HMAC(32),
all base64url-encoded.

Fernet keys are 32 bytes (url-safe base64 encoded as 44 characters):
  - First 16 bytes: HMAC-SHA256 signing key
  - Last 16 bytes: AES-128-CBC encryption key
"""

import hashlib
import hmac
import struct
import time

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad


def decrypt(iv, key, ciphertext):
    """
    Attempt to decrypt a Fernet token.

    The ciphertext should be the raw bytes from base64-decoding the Fernet
    token. The key should be the raw 32-byte Fernet key (base64-decoded).

    Also tries treating the ciphertext as a raw Fernet token string that
    needs base64url decoding.

    Args:
        iv (bytes): Ignored (Fernet includes its own IV in the token).
        key (bytes): Fernet key (32 bytes: 16 signing + 16 encryption).
        ciphertext (bytes): Fernet token bytes or raw token data.

    Returns:
        list: A list of tuples (mode_name, plaintext) for successful
              decryptions. Returns an empty list if decryption fails.
    """
    results = []

    if not key or not ciphertext:
        return results

    # Try the raw bytes as-is, and also try base64url decoding
    candidates = [ciphertext]

    # If the ciphertext looks like it could be a base64url-encoded token
    try:
        import base64
        decoded = base64.urlsafe_b64decode(ciphertext)
        if decoded != ciphertext:
            candidates.append(decoded)
    except Exception:
        pass

    # Also try standard base64 decoding
    try:
        import base64
        decoded = base64.b64decode(ciphertext)
        if decoded not in candidates:
            candidates.append(decoded)
    except Exception:
        pass

    # Fernet key formats to try
    key_candidates = []

    # If key is 32 bytes, use directly (signing_key + encryption_key)
    if len(key) == 32:
        key_candidates.append(key)

    # If key is 44 bytes, it might be a base64url-encoded Fernet key
    if len(key) == 44:
        try:
            import base64
            decoded_key = base64.urlsafe_b64decode(key)
            if len(decoded_key) == 32:
                key_candidates.append(decoded_key)
        except Exception:
            pass

    # Also try using the raw key bytes as just the encryption key (16 bytes)
    if len(key) == 16:
        key_candidates.append(b'\x00' * 16 + key)

    for fernet_key in key_candidates:
        signing_key = fernet_key[:16]
        encryption_key = fernet_key[16:32]

        for token_data in candidates:
            try:
                _try_fernet_decrypt(
                    token_data, signing_key, encryption_key, results
                )
            except Exception:
                pass

    return results


def _try_fernet_decrypt(token_data, signing_key, encryption_key, results):
    """Try to parse and decrypt a Fernet token."""
    # Fernet token structure:
    # version (1 byte) + timestamp (8 bytes) + IV (16 bytes) + ciphertext + HMAC (32 bytes)
    # Minimum length: 1 + 8 + 16 + 16 + 32 = 73 bytes
    if len(token_data) < 73:
        return

    version = token_data[0]
    if version != 0x80:
        return

    timestamp = struct.unpack(">Q", token_data[1:9])[0]
    token_iv = token_data[9:25]
    ct_and_hmac = token_data[25:]

    if len(ct_and_hmac) < 48:  # 16 min ciphertext + 32 HMAC
        return

    token_ct = ct_and_hmac[:-32]
    token_hmac = ct_and_hmac[-32:]

    # Verify HMAC-SHA256
    hmac_payload = token_data[:-32]
    expected_hmac = hmac.new(signing_key, hmac_payload, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_hmac, token_hmac):
        return

    # Decrypt AES-128-CBC
    if len(token_ct) % 16 != 0 or len(token_ct) < 16:
        return

    cipher = AES.new(encryption_key, AES.MODE_CBC, token_iv)
    pt_padded = cipher.decrypt(token_ct)
    pt = unpad(pt_padded, AES.block_size)

    results.append(("Fernet", pt))
