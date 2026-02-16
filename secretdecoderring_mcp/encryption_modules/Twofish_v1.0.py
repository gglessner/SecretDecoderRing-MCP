#!/usr/bin/env python3

"""
Twofish_v1.0 - Twofish Block Cipher Decryption Module
Copyright (C) 2026 Garland Glessner <gglessner@gmail.com>

Twofish was one of the five AES finalists. Still widely used in:
- OpenPGP / GnuPG (one of the recommended ciphers)
- KeePass / KeePassXC (password database encryption)
- VeraCrypt / TrueCrypt (full-disk encryption)
- Various VPN implementations

128-bit block cipher with 128, 192, or 256-bit keys.
Requires the 'twofish' Python package.

Modes implemented: ECB, CBC, CFB, OFB, CTR
"""

try:
    import twofish as tf
    HAS_TWOFISH = True
except ImportError:
    HAS_TWOFISH = False


def _unpad_pkcs7(data, block_size=16):
    """Remove PKCS#7 padding."""
    if not data or len(data) == 0:
        return None
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        return None
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        return None
    return data[:-pad_len]


def _xor_bytes(a, b):
    """XOR two byte strings."""
    return bytes(x ^ y for x, y in zip(a, b))


def decrypt(iv, key, ciphertext):
    """
    Attempt to decrypt ciphertext using Twofish in multiple modes.

    Args:
        iv (bytes): Initialization vector (16 bytes for CBC/CFB/OFB/CTR).
        key (bytes): Encryption key (16, 24, or 32 bytes).
        ciphertext (bytes): Ciphertext to decrypt.

    Returns:
        list: A list of tuples (mode_name, plaintext) for each successful
              decryption. Returns an empty list if twofish is not installed
              or decryption fails.
    """
    results = []

    if not HAS_TWOFISH:
        return results

    if not key or not ciphertext:
        return results

    if len(key) not in [16, 24, 32]:
        return results

    BLOCK_SIZE = 16

    try:
        cipher = tf.Twofish(key)
    except Exception:
        return results

    # ---- ECB Mode ----
    if len(ciphertext) % BLOCK_SIZE == 0:
        try:
            pt = b""
            for i in range(0, len(ciphertext), BLOCK_SIZE):
                pt += cipher.decrypt(ciphertext[i:i + BLOCK_SIZE])
            unpadded = _unpad_pkcs7(pt, BLOCK_SIZE)
            if unpadded is not None:
                results.append(("Twofish-ECB", unpadded))
        except Exception:
            pass

    # ---- CBC Mode ----
    if iv and len(iv) >= BLOCK_SIZE and len(ciphertext) % BLOCK_SIZE == 0:
        try:
            pt = b""
            prev = iv[:BLOCK_SIZE]
            for i in range(0, len(ciphertext), BLOCK_SIZE):
                block = ciphertext[i:i + BLOCK_SIZE]
                decrypted = cipher.decrypt(block)
                pt += _xor_bytes(decrypted, prev)
                prev = block
            unpadded = _unpad_pkcs7(pt, BLOCK_SIZE)
            if unpadded is not None:
                results.append(("Twofish-CBC", unpadded))
        except Exception:
            pass

    # ---- CFB Mode (full-block CFB-128) ----
    if iv and len(iv) >= BLOCK_SIZE:
        try:
            pt = b""
            feedback = iv[:BLOCK_SIZE]
            for i in range(0, len(ciphertext), BLOCK_SIZE):
                block = ciphertext[i:i + BLOCK_SIZE]
                keystream = cipher.encrypt(feedback)
                pt_block = _xor_bytes(block, keystream[:len(block)])
                pt += pt_block
                feedback = block
            results.append(("Twofish-CFB", pt))
        except Exception:
            pass

    # ---- OFB Mode ----
    if iv and len(iv) >= BLOCK_SIZE:
        try:
            pt = b""
            feedback = iv[:BLOCK_SIZE]
            for i in range(0, len(ciphertext), BLOCK_SIZE):
                feedback = cipher.encrypt(feedback)
                block = ciphertext[i:i + BLOCK_SIZE]
                pt += _xor_bytes(block, feedback[:len(block)])
            results.append(("Twofish-OFB", pt))
        except Exception:
            pass

    # ---- CTR Mode (nonce as first 8 bytes of IV, big-endian counter) ----
    if iv and len(iv) >= 8:
        try:
            nonce = iv[:8]
            pt = b""
            counter = 0
            for i in range(0, len(ciphertext), BLOCK_SIZE):
                counter_block = nonce + counter.to_bytes(8, "big")
                keystream = cipher.encrypt(counter_block)
                block = ciphertext[i:i + BLOCK_SIZE]
                pt += _xor_bytes(block, keystream[:len(block)])
                counter += 1
            results.append(("Twofish-CTR", pt))
        except Exception:
            pass

    # ---- CBC with IV prepended to ciphertext ----
    if len(ciphertext) > BLOCK_SIZE and (len(ciphertext) - BLOCK_SIZE) % BLOCK_SIZE == 0:
        try:
            prepended_iv = ciphertext[:BLOCK_SIZE]
            actual_ct = ciphertext[BLOCK_SIZE:]
            pt = b""
            prev = prepended_iv
            for i in range(0, len(actual_ct), BLOCK_SIZE):
                block = actual_ct[i:i + BLOCK_SIZE]
                decrypted = cipher.decrypt(block)
                pt += _xor_bytes(decrypted, prev)
                prev = block
            unpadded = _unpad_pkcs7(pt, BLOCK_SIZE)
            if unpadded is not None:
                results.append(("Twofish-CBC-IVPrepended", unpadded))
        except Exception:
            pass

    return results
