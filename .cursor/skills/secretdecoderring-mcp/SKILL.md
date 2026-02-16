---
name: secretdecoderring-mcp
description: Decrypt ciphertexts and identify the encryption algorithm used. Wraps 20 SecretDecoderRing cipher modules as MCP tools. Use when the user has encrypted data (passwords, credentials, secrets) and a key, and wants to discover both the plaintext AND which encryption scheme was used.
---

# SecretDecoderRing-MCP: Decrypt Unknown Ciphertexts and Identify the Algorithm

## What This MCP Does

SecretDecoderRing-MCP gives you the ability to take an encrypted ciphertext and a key, throw every known encryption algorithm (20 modules) at it, and discover:

1. **The plaintext** -- the decrypted content
2. **The encryption algorithm and mode** -- exactly how it was encrypted (e.g., AES in CBC mode, Blowfish in ECB mode, ChaCha20, etc.)

This is critical for security research, penetration testing, and operational work where you encounter encrypted credentials (in config files, message brokers, databases, key stores) and need to figure out what algorithm was used and what the original value is.

## Core Workflow

The typical session looks like this:

1. User provides a ciphertext and a key (and optionally an IV/nonce)
2. You call `sdr_decrypt_all` which runs **all 20 cipher modules** against it
3. The output tells you which algorithm(s) produced readable plaintext
4. The algorithm name in the result IS the identification -- it tells you exactly what encryption was used

### Example

```
User: "I found this encrypted password in a config file: mkMZuDOg2HNKE1Pl/hxe6J0UuYeLOYGu/c+HFyTkUoE=
       The key should be U3VwZXJTZWNyZXRLZXkxNg=="

You: call sdr_decrypt_all(ciphertext="mkMZuDOg2HNKE1Pl/hxe6J0UuYeLOYGu/c+HFyTkUoE=",
                          key="U3VwZXJTZWNyZXRLZXkxNg==")

Result:
  [AES_v1.1] CBC: TopSecretPassword!

Answer: "The password is TopSecretPassword!, encrypted with AES-128 in CBC mode."
```

The output `[AES_v1.1] CBC` tells you the module (AES) and the mode (CBC). This is the forensic intelligence -- you now know both the secret and the crypto implementation.

## Tools

| Tool | When to Use |
|------|-------------|
| `sdr_decrypt_all` | **Default choice.** Unknown algorithm, try everything. Returns plaintext + algorithm identification. |
| `sdr_decrypt` | You already know (or suspect) the algorithm. Targets a specific module. |
| `sdr_batch_decrypt` | Multiple ciphertexts with the same key (e.g., a list of encrypted passwords from a config file). |
| `sdr_decrypt_raw` | Plaintext might contain control characters or unicode. Bypasses the typeable-ASCII false-positive filter. |
| `sdr_list_modules` | Show the user what algorithms are supported. |
| `sdr_module_info` | Get details about a specific module's capabilities and supported modes. |

## Input Formats

All inputs (ciphertext, key, IV) are **auto-detected**:

| Format | Example | How It's Detected |
|--------|---------|-------------------|
| Base64 | `TXlzZWNyZXQ=` | Valid base64, decoded to bytes |
| Hex | `0x4d7953656372657` | `0x` prefix, decoded from hex |
| ASCII | `MySecretKey` | Fallback, encoded as UTF-8 bytes |

### IV/Nonce Guidance

- **If no IV is known:** omit the `iv` parameter or pass empty string -- defaults to 16 null bytes
- **If the IV is known:** pass it in any format (base64, `0x` hex, or ASCII)
- **If told "null IV":** same as omitting it -- 16 zero bytes
- **Some algorithms don't use an IV** (ECB modes, RC4) -- the modules handle this internally, so you can always pass an IV and it will be ignored where not applicable
- **Nonce for stream ciphers:** ChaCha20 uses a 12-byte nonce, Salsa20 uses 8-byte -- pass as IV

### Key Handling

- Base64-encoded keys are decoded if the result is 8, 16, 24, 32, or 56 bytes (standard key sizes for DES, AES, Blowfish, Fernet, etc.)
- Otherwise the key is used as-is (ASCII/UTF-8) -- this is how password-based modules work
- Hex keys: prefix with `0x`

## Understanding the Output

### Successful decryption result format:
```
[MODULE_NAME] MODE: plaintext_here
```

- **MODULE_NAME** = which cipher family (AES_v1.1, Blowfish_v1.0, RC4_v1.0, etc.)
- **MODE** = specific cipher mode (CBC, ECB, GCM, CTR, etc.) or a descriptor like `RC4` for stream ciphers
- Together they identify the exact encryption scheme

### Multiple results

Sometimes multiple modules will produce valid plaintext. This is normal:
- AES_v1.1 and IDEA_Sim_v1.0 may both match for 16-byte keys (IDEA-SIM uses AES internally)
- AES may report both the provided-IV result and a guessed-IV result
- Stream ciphers (RC4, ChaCha20, Salsa20) always "decrypt" but the false-positive filter catches garbage

### False-positive filtering

Results are filtered so only output where **every character is typeable ASCII (32-126)** is reported. This prevents the very common case where decryption "works" cryptographically but produces random garbage bytes. If you need unfiltered output, use `sdr_decrypt_raw`.

## The 20 Cipher Modules

| Module | Algorithm | Key Sizes | Notes |
|--------|-----------|-----------|-------|
| `AES_v1.1` | AES (ECB/CBC/CFB/OFB/CTR/GCM/EAX) | 16/24/32 bytes | Also guesses prepended IV (8/12/16 bytes) |
| `3DES_v1.0` | Triple DES (ECB/CBC/CFB/OFB) | 16/24 bytes | |
| `DES_v1.0` | DES (ECB/CBC) | 8 bytes | Also detects prepended IV |
| `Blowfish_v1.0` | Blowfish (ECB/CBC/CFB/OFB) | 1-56 bytes | |
| `CAST5_v1.0` | CAST5 (ECB/CBC/CFB/OFB/CTR) | 5-16 bytes | |
| `ChaCha20_v1.0` | ChaCha20 stream cipher | 32 bytes | 12-byte nonce via IV param |
| `ChaCha20_Poly1305_v1.0` | ChaCha20-Poly1305 AEAD | 32 bytes | 12-byte nonce, ciphertext includes 16-byte auth tag |
| `Salsa20_v1.0` | Salsa20 stream cipher | 16/32 bytes | 8-byte nonce, also detects prepended nonce |
| `RC2_v1.0` | RC2/ARC2 (ECB/CBC/CFB/OFB/CTR) | 5-128 bytes | |
| `RC4_v1.0` | RC4/ARC4 stream cipher | 1-256 bytes | No IV |
| `IDEA_Sim_v1.0` | IDEA simulation via AES-128 | 16 bytes | |
| `PBEWithMD5AndDES_v1.0` | PBKDF1-MD5 + DES-CBC (Jasypt) | Any (password) | Key = password, IV = salt |
| `PBKDF2_AES_v1.0` | PBKDF2 + AES (CBC/GCM) | Any (password) | Tries multiple hash algos, iterations, salt positions |
| `PBKDF2_Legacy_v1.0` | PBKDF2 + Blowfish/CAST5/Twofish | Any (password) | Legacy cipher compatibility |
| `Scrypt_AES_v1.0` | Scrypt + AES (CBC/GCM/CTR) | Any (password) | Tries multiple scrypt params |
| `Argon2_ChaCha20_v1.0` | Argon2id/i/d + ChaCha20(-Poly1305) | Any (password) | Requires argon2-cffi installed |
| `XOR_v1.0` | XOR (single-byte brute-force + repeating-key) | Any | Brute-forces all 256 single-byte keys; also tries repeating-key XOR |
| `Fernet_v1.0` | Python Fernet token (AES-128-CBC + HMAC-SHA256) | 32 bytes | Verifies HMAC before decrypting; key = 16-byte signing + 16-byte encryption |
| `AES_SIV_v1.0` | AES-SIV (RFC 5297) + AES-GCM-SIV (RFC 8452) | 32/48/64 bytes | Nonce-misuse resistant; tries tag-prepended and tag-appended layouts |
| `Twofish_v1.0` | Twofish (ECB/CBC/CFB/OFB/CTR) | 16/24/32 bytes | Requires `twofish` package; also tries prepended-IV detection |

### XOR Module

The XOR module is unique: it performs a **brute-force search** across all 256 possible single-byte XOR keys, in addition to trying the provided key as a repeating-key XOR. This means:

- **You don't need to know the key** for single-byte XOR. Just pass any dummy key (e.g., `unused`) and the module will find it. The result label includes the key byte (e.g., `XOR-Single-Byte-0x42`).
- **For repeating-key XOR**, pass the actual key. The result label is `XOR-Repeating-Key`.
- XOR is absurdly common in malware, obfuscated scripts, IoT firmware, and legacy applications.

### Fernet Module

Python's `cryptography.fernet` is the default symmetric encryption choice for Python developers. The module:

- Parses the Fernet token format (version + timestamp + IV + ciphertext + HMAC)
- Verifies the HMAC-SHA256 before decrypting (eliminates false positives)
- The key is 32 bytes: first 16 = HMAC signing key, last 16 = AES-128-CBC encryption key
- Accepts both raw 32-byte keys and base64url-encoded 44-character Fernet keys

### Password-Based Encryption (PBE) Modules

The last 5 modules are special: they treat the **key parameter as a password** and derive the actual encryption key internally using a key derivation function. They automatically try:
- Multiple salt positions (prepended to ciphertext, appended, in the IV field, zero salt, fixed salts)
- Multiple iteration counts and hash algorithms
- Multiple derived key sizes and cipher modes

This means if a user says "the password is `admin` and the ciphertext is `...`", just pass `admin` as the key.

## Common Scenarios

| User Says | What to Do |
|-----------|------------|
| "Decrypt this with key X" | `sdr_decrypt_all(ciphertext="...", key="X")` |
| "Decrypt this, key is X, IV is Y" | `sdr_decrypt_all(ciphertext="...", key="X", iv="Y")` |
| "Decrypt these passwords from a config file" | `sdr_batch_decrypt(ciphertexts='[...]', key="X")` |
| "What algorithm was used to encrypt this?" | `sdr_decrypt_all` -- the module+mode in the result IS the answer |
| "Try just AES on this" | `sdr_decrypt(ciphertext="...", key="X", module_name="AES_v1.1")` |
| "The decrypted value has special characters" | `sdr_decrypt_raw(ciphertext="...", key="X")` |
| "What ciphers can you try?" | `sdr_list_modules()` |

## Adding a New Decryption Module

Any `.py` file placed in `secretdecoderring_mcp/encryption_modules/` that exposes a `decrypt()` function is automatically loaded at server startup. No registration, no configuration -- just drop it in.

### Required Interface

```python
def decrypt(iv: bytes, key: bytes, ciphertext: bytes) -> list[tuple[str, bytes]]:
    """
    Attempt to decrypt the ciphertext.

    Args:
        iv: Initialization vector / nonce (bytes). May be null (all zeros)
            or irrelevant for some ciphers (ECB, stream ciphers). Always
            provided -- ignore it if the algorithm doesn't need it.
        key: Encryption key (bytes). For PBE modules this is the password.
        ciphertext: The encrypted data (bytes). For AEAD ciphers this may
                    include an appended authentication tag.

    Returns:
        A list of (mode_name, plaintext_bytes) tuples for each successful
        decryption. Return an empty list if decryption fails.

        - mode_name: A string identifying the cipher mode (e.g., "CBC",
          "ECB", "GCM", "RC4"). This appears in the MCP output as the
          algorithm identification.
        - plaintext_bytes: The raw decrypted bytes. The MCP server handles
          UTF-8 decoding and typeable-ASCII filtering -- the module should
          NOT filter results itself.
    """
```

### Naming Convention

Files are named `AlgorithmName_vX.Y.py` (e.g., `AES_v1.1.py`, `Blowfish_v1.0.py`). The filename minus `.py` becomes the module name shown in tool output.

### Design Patterns from Existing Modules

1. **Try multiple modes:** Block ciphers should try ECB, CBC, CFB, OFB, CTR, etc. and return ALL successes. The false-positive filter handles the rest.

2. **Validate key/IV lengths up front:** Return `[]` immediately if the key length doesn't match what the algorithm requires (e.g., AES needs 16/24/32, DES needs 8).

3. **Handle padding:** Block cipher modes that use padding (CBC, ECB) should verify PKCS#7 padding before returning a result. Invalid padding = not a successful decryption.

4. **Guess prepended IVs:** Many real-world implementations prepend the IV to the ciphertext. Try splitting off common IV lengths (8, 12, 16 bytes) from the start of the ciphertext and decrypting the remainder.

5. **PBE modules:** If the algorithm uses key derivation (PBKDF2, scrypt, argon2), treat the `key` parameter as a password and the `iv` parameter as a salt. Try multiple derivation configurations (iterations, hash algorithms, salt positions).

6. **Gracefully handle errors:** Wrap decrypt calls in try/except. A `ValueError` or `KeyError` from a crypto library just means that combination didn't work -- return `[]`, don't crash.

### Example: Minimal Module

```python
from Crypto.Cipher import SomeNewCipher

def decrypt(iv, key, ciphertext):
    results = []

    if len(key) not in [16, 32]:  # validate key size
        return results

    # Try CBC mode
    if iv and len(iv) == 16 and len(ciphertext) >= 16 and len(ciphertext) % 16 == 0:
        try:
            cipher = SomeNewCipher.new(key, SomeNewCipher.MODE_CBC, iv=iv)
            pt_padded = cipher.decrypt(ciphertext)
            pad_len = pt_padded[-1]
            if 1 <= pad_len <= 16 and pt_padded[-pad_len:] == bytes([pad_len]) * pad_len:
                results.append(("CBC", pt_padded[:-pad_len]))
        except (ValueError, KeyError):
            pass

    # Try ECB mode (no IV)
    if len(ciphertext) >= 16 and len(ciphertext) % 16 == 0:
        try:
            cipher = SomeNewCipher.new(key, SomeNewCipher.MODE_ECB)
            pt_padded = cipher.decrypt(ciphertext)
            pad_len = pt_padded[-1]
            if 1 <= pad_len <= 16 and pt_padded[-pad_len:] == bytes([pad_len]) * pad_len:
                results.append(("ECB", pt_padded[:-pad_len]))
        except (ValueError, KeyError):
            pass

    return results
```

After adding the file, restart the MCP server. The new module appears in `sdr_list_modules` and is automatically included in `sdr_decrypt_all` runs.

## Interpreting Results (Lessons from Testing)

### Multiple results are normal -- pick the meaningful one

Almost every decryption attempt produces multiple hits. This is expected. Here's how to interpret them:

- **IDEA_Sim_v1.0 always matches AES_v1.1** for 16-byte keys, because IDEA-SIM uses AES-128 internally. If both report the same plaintext, AES is the real answer.
- **Argon2 and Scrypt modules produce short false positives** like `EGyx`, `K,#`, `Z|``. These pass the typeable-ASCII filter because short random output has a higher chance of being all-printable characters. Ignore short (3-4 character) results when a longer, meaningful plaintext is also present.
- **IV-guessing results** like `CBC (IV_LEN=16 guessed)` are the module trying prepended-IV detection. If the result is shorter or partial compared to the main result, it's a fragment -- the main result is correct.
- **A single clean result** (one module, one mode, meaningful plaintext) is the highest-confidence answer.

### Rule of thumb: the longest, most meaningful plaintext wins

When you get 4 results and one says `TopSecretPassword!` while the others say `d!`, `EGyx`, and `*;Q|`, the answer is obviously `TopSecretPassword!`.

### Key format troubleshooting

The key auto-detection works as follows:
1. If the key starts with `0x`, it's treated as hex
2. Otherwise, try base64 decode -- if the result is 8, 16, 24, 32, or 56 bytes, use the decoded bytes
3. Otherwise, use the literal string as ASCII (UTF-8 encoded)

**If a challenge isn't decrypting**, the most likely cause is key format mismatch. Try:
- Passing the key with `0x` hex prefix instead of base64
- Passing the key as plain ASCII if you know the literal key string
- Checking that a base64 key decodes to a valid key length for the expected cipher

**XOR brute-force note:** For single-byte XOR, the key doesn't matter -- the module brute-forces all 256 keys. Pass any value (e.g., `unused`) as the key.

**Fernet token note:** Fernet tokens use URL-safe base64 encoding (with `-` and `_`). The server's standard base64 parser won't decode these, but it gracefully falls back to passing the raw string bytes, and the Fernet module handles URL-safe decoding internally.

### IV/Nonce guidance from practice

- **"IV not needed"** -- just omit the `iv` parameter. It defaults to 16 null bytes, and modules that don't need an IV (ECB modes, RC4) ignore it internally.
- **Null IV** -- `0x` followed by zeros works, or just omit it (same effect).
- **8-byte IV** -- needed for DES, 3DES, Blowfish, CAST5, RC2, Salsa20. Pass as `0x0000000000000000` for null.
- **12-byte nonce** -- needed for ChaCha20, ChaCha20-Poly1305, AES-GCM. Pass as `0x000000000000000000000000` for null.
- **16-byte IV** -- needed for AES in CBC/CFB/OFB modes. Pass as base64 or `0x` hex.

### Authenticated encryption (AEAD) ciphertexts

For AES-GCM and ChaCha20-Poly1305, the ciphertext includes a **16-byte authentication tag appended at the end**. The modules handle this internally (they split off the last 16 bytes as the tag). If the user mentions "authentication tag" or "AEAD", the ciphertext is 16 bytes longer than the actual plaintext.

### What the algorithm identification tells you

The output format `[MODULE_NAME] MODE` maps directly to real-world crypto:

| Output | Meaning |
|--------|---------|
| `[AES_v1.1] CBC` | AES in CBC mode (check key size for 128/192/256) |
| `[AES_v1.1] ECB` | AES in ECB mode (no IV, each block independent) |
| `[AES_v1.1] GCM` | AES-GCM authenticated encryption |
| `[DES_v1.0] DES-CBC` | Single DES in CBC mode (8-byte key) |
| `[3DES_v1.0] MODE_CBC` | Triple DES in CBC mode (24-byte key) |
| `[Blowfish_v1.0] MODE_CBC` | Blowfish in CBC mode |
| `[CAST5_v1.0] ECB` | CAST5 in ECB mode |
| `[RC4_v1.0] RC4` | RC4 stream cipher |
| `[RC2_v1.0] RC2-CBC` | RC2 in CBC mode |
| `[ChaCha20_v1.0] ChaCha20` | ChaCha20 stream cipher |
| `[ChaCha20_Poly1305_v1.0] ChaCha20-Poly1305` | ChaCha20-Poly1305 AEAD |
| `[Salsa20_v1.0] Salsa20` | Salsa20 stream cipher |
| `[PBEWithMD5AndDES_v1.0] PBEWithMD5AndDES_prepended_salt` | Jasypt-style password-based DES |
| `[XOR_v1.0] XOR-Repeating-Key` | Repeating-key XOR cipher |
| `[XOR_v1.0] XOR-Single-Byte-0x42` | Single-byte XOR (key = 0x42) -- no key needed |
| `[Fernet_v1.0] Fernet` | Python cryptography Fernet token |
| `[AES_SIV_v1.0] AES-SIV` | AES-SIV (RFC 5297) deterministic AEAD |
| `[Twofish_v1.0] Twofish-CBC` | Twofish in CBC mode (KeePass, VeraCrypt, GnuPG) |

This identification is actionable intelligence -- it tells you exactly what encryption library and configuration the application is using.
