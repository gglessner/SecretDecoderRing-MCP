#!/usr/bin/env python3

"""
XOR_v1.0 - XOR Cipher Decryption Module
Copyright (C) 2026 Garland Glessner <gglessner@gmail.com>

Covers single-byte XOR (brute-force all 256 keys) and repeating-key XOR.
Extremely common in malware, obfuscated scripts, IoT firmware, and legacy
applications that rolled their own "encryption."

Algorithm: plaintext = ciphertext XOR key (byte-by-byte, repeating key)
"""


def _is_typeable_ascii(text):
    """Check if every character is printable/typeable ASCII (32-126)."""
    return all(32 <= ord(c) <= 126 for c in text)


def _xor_bytes(data, key):
    """XOR data with a repeating key."""
    key_len = len(key)
    return bytes(b ^ key[i % key_len] for i, b in enumerate(data))


def decrypt(iv, key, ciphertext):
    """
    Attempt to decrypt ciphertext using XOR.

    Tries:
      1. Repeating-key XOR with the provided key
      2. Single-byte XOR brute-force (all 256 possible byte keys)

    Args:
        iv (bytes): Ignored (XOR does not use an IV).
        key (bytes): XOR key. For single-byte brute-force, the key is
                     ignored and all 256 single-byte keys are tried.
        ciphertext (bytes): Ciphertext to decrypt.

    Returns:
        list: A list of tuples (mode_name, plaintext) for each successful
              decryption. Returns an empty list if no valid plaintext found.
    """
    results = []

    if not ciphertext:
        return results

    # 1. Repeating-key XOR with the provided key
    if key and len(key) > 0:
        try:
            pt = _xor_bytes(ciphertext, key)
            try:
                decoded = pt.decode("utf-8")
                if _is_typeable_ascii(decoded):
                    results.append(("XOR-Repeating-Key", pt))
            except UnicodeDecodeError:
                pass
        except Exception:
            pass

    # 2. Single-byte XOR brute-force
    for byte_key in range(256):
        try:
            pt = bytes(b ^ byte_key for b in ciphertext)
            try:
                decoded = pt.decode("utf-8")
                if _is_typeable_ascii(decoded) and len(decoded) >= 3:
                    # Label includes the key byte for identification
                    results.append((f"XOR-Single-Byte-0x{byte_key:02x}", pt))
            except UnicodeDecodeError:
                pass
        except Exception:
            pass

    return results
