#!/usr/bin/env python3

"""
AES_SIV_v1.0 - AES-SIV and AES-GCM-SIV Decryption Module
Copyright (C) 2026 Garland Glessner <gglessner@gmail.com>

Misuse-resistant authenticated encryption modes. Increasingly common in
modern systems: HashiCorp Vault, cloud KMS services, newer TLS
implementations, and applications following current best practices.

AES-SIV (RFC 5297): Synthetic IV provides deterministic authenticated
encryption. Tag is prepended to ciphertext.

AES-GCM-SIV (RFC 8452): Nonce-misuse resistant variant of GCM.
"""

from Crypto.Cipher import AES


def decrypt(iv, key, ciphertext):
    """
    Attempt to decrypt ciphertext using AES-SIV and AES-GCM-SIV modes.

    Args:
        iv (bytes): Nonce (for GCM-SIV) or may be empty for SIV.
        key (bytes): Encryption key. AES-SIV uses double-length keys
                     (32 bytes for AES-128-SIV, 64 bytes for AES-256-SIV).
                     AES-GCM-SIV uses standard AES key sizes (16/32 bytes).
        ciphertext (bytes): Ciphertext with authentication tag.

    Returns:
        list: A list of tuples (mode_name, plaintext) for each successful
              decryption. Returns an empty list if decryption fails.
    """
    results = []

    if not key or not ciphertext:
        return results

    # ---- AES-SIV (RFC 5297) ----
    # AES-SIV uses double-length keys: 32 bytes (AES-128) or 64 bytes (AES-256)
    # The SIV tag (16 bytes) is typically prepended to the ciphertext
    if len(key) in [32, 48, 64]:
        # Tag prepended (most common: SIV || ciphertext)
        if len(ciphertext) >= 16:
            try:
                cipher = AES.new(key, AES.MODE_SIV)
                pt = cipher.decrypt_and_verify(ciphertext[16:], ciphertext[:16])
                results.append(("AES-SIV", pt))
            except (ValueError, KeyError):
                pass

        # Tag appended (some implementations: ciphertext || SIV)
        if len(ciphertext) >= 16:
            try:
                cipher = AES.new(key, AES.MODE_SIV)
                pt = cipher.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:])
                results.append(("AES-SIV-TagAppended", pt))
            except (ValueError, KeyError):
                pass

        # With nonce/associated data from IV parameter
        if iv and len(ciphertext) >= 16:
            try:
                cipher = AES.new(key, AES.MODE_SIV, nonce=iv)
                pt = cipher.decrypt_and_verify(ciphertext[16:], ciphertext[:16])
                results.append(("AES-SIV-Nonce", pt))
            except (ValueError, KeyError):
                pass

    # ---- AES-GCM-SIV (RFC 8452) ----
    # PyCryptodome implements this as AES.MODE_GCM_SIV (if available, added in newer versions)
    # Uses standard key sizes (16/32 bytes) and 12-byte nonce
    if len(key) in [16, 32] and hasattr(AES, "MODE_GCM_SIV"):
        nonce_sizes = []
        if iv and len(iv) == 12:
            nonce_sizes.append(("provided", iv))

        # Try nonce prepended to ciphertext
        if len(ciphertext) >= 28:  # 12 nonce + 16 tag minimum
            nonce_sizes.append(("prepended", ciphertext[:12]))

        for nonce_label, nonce in nonce_sizes:
            ct = ciphertext if nonce_label == "provided" else ciphertext[12:]

            # Tag appended (standard)
            if len(ct) >= 16:
                try:
                    cipher = AES.new(key, AES.MODE_GCM_SIV, nonce=nonce)
                    pt = cipher.decrypt_and_verify(ct[:-16], ct[-16:])
                    label = f"AES-GCM-SIV-{nonce_label}"
                    results.append((label, pt))
                except (ValueError, KeyError, AttributeError):
                    pass

    # ---- Fallback: Try AES-SIV with half-key if key is standard size ----
    # Some implementations only pass the encryption key and derive the MAC key
    if len(key) in [16, 32] and len(ciphertext) >= 16:
        # Double the key to make SIV-length key (key || key)
        double_key = key + key
        try:
            cipher = AES.new(double_key, AES.MODE_SIV)
            pt = cipher.decrypt_and_verify(ciphertext[16:], ciphertext[:16])
            results.append(("AES-SIV-DoubleKey", pt))
        except (ValueError, KeyError):
            pass

        try:
            cipher = AES.new(double_key, AES.MODE_SIV)
            pt = cipher.decrypt_and_verify(ciphertext[:-16], ciphertext[-16:])
            results.append(("AES-SIV-DoubleKey-TagAppended", pt))
        except (ValueError, KeyError):
            pass

    return results
