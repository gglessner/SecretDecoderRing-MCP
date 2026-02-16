# SecretDecoderRing-MCP

A Model Context Protocol (MCP) server that wraps the [SecretDecoderRing](https://github.com/gglessner/SecretDecoderRing) encryption modules as AI-driven decryption tools. If you have an encrypted password and think you know the key, throw every cipher at it and see what sticks.

## Why Do I Need This?

AI assistants can talk about encryption all day, but they can't actually decrypt anything without tooling. This MCP changes that.

Without it, encountering an encrypted password in a config file means guessing the algorithm, writing code to attempt decryption with that one guess, checking the output, and repeating -- a slow, manual loop where you might not even think to try the right cipher.

With it, a single call to `sdr_decrypt_all` throws 20 cipher modules at the problem simultaneously. Two seconds later you have both the plaintext and know exactly what algorithm was used. Config files don't come with labels that say "this was encrypted with Blowfish-CBC." They just have a base64 blob and maybe a key sitting nearby. This tool handles that reality.

It's the difference between *knowing about* encryption and *being able to do something about it*. This MCP bridges that gap -- giving AI assistants a genuine decryption capability they don't have natively, and giving security professionals a way to identify unknown encryption schemes without manual trial and error.

## Author

**Garland Glessner** — [gglessner@gmail.com](mailto:gglessner@gmail.com)

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE)

## Features

- **20 encryption modules** covering modern and legacy cipher families
- **6 MCP tools** for single, batch, and brute-force decryption
- **Uses the same modules** as [SecretDecoderRing](https://github.com/gglessner/SecretDecoderRing) (CLI) and [SecretDecoderRing-GUI](https://github.com/gglessner/SecretDecoderRing-GUI) — full compatibility
- **False-positive filtering** using the typeable-ASCII technique from SecretDecoderRing-GUI: only results where every character is printable ASCII (32-126) are reported as successful
- **Auto-detects input formats:** base64, hex (`0x` prefix), or plain ASCII
- **Password-based encryption support:** PBKDF2, Scrypt, Argon2 modules treat the key as a password and try multiple derivation configurations

## Quick Start

### 1. Clone and install

```bash
git clone https://github.com/gglessner/SecretDecoderRing-MCP.git
cd SecretDecoderRing-MCP
pip install -r requirements.txt
```

### 2. Open in Cursor

Open the `SecretDecoderRing-MCP` directory as your project in Cursor. Everything is pre-configured:

- **`.cursor/mcp.json`** — auto-registers the MCP server (6 tools)
- **`.cursor/skills/secretdecoderring-mcp/SKILL.md`** — teaches the AI assistant all tools, input formats, and modules

No manual setup needed. See [MCP_SETUP.md](MCP_SETUP.md) for VS Code and advanced configurations.

### 3. Start using

Once the project is open, the 6 decryption tools are immediately available:

```
# Try every algorithm against a ciphertext
sdr_decrypt_all(ciphertext="U2FsdGVkX1...", key="MySecretKey")

# Target a specific algorithm
sdr_decrypt(ciphertext="U2FsdGVkX1...", key="MySecretKey", module_name="AES_v1.1")
```

## Tool Reference

| Tool | Description |
|------|-------------|
| `sdr_list_modules` | List all 20 loaded encryption modules |
| `sdr_decrypt_all` | Try every module against a ciphertext (the big gun) |
| `sdr_decrypt` | Decrypt with a specific module |
| `sdr_decrypt_raw` | Decrypt without false-positive filtering (raw output) |
| `sdr_batch_decrypt` | Decrypt multiple ciphertexts at once with all modules |
| `sdr_module_info` | Get details about a specific encryption module |

## Encryption Modules

| Module | Algorithm | Key Sizes |
|--------|-----------|-----------|
| `AES_v1.1` | AES (ECB/CBC/CFB/OFB/CTR/GCM/EAX) + IV guessing | 16/24/32 bytes |
| `3DES_v1.0` | Triple DES (ECB/CBC/CFB/OFB) | 16/24 bytes |
| `DES_v1.0` | DES (ECB/CBC) + prepended IV detection | 8 bytes |
| `Blowfish_v1.0` | Blowfish (ECB/CBC/CFB/OFB) | 1-56 bytes |
| `CAST5_v1.0` | CAST5 (ECB/CBC/CFB/OFB/CTR) | 5-16 bytes |
| `ChaCha20_v1.0` | ChaCha20 stream cipher | 32 bytes |
| `ChaCha20_Poly1305_v1.0` | ChaCha20-Poly1305 AEAD | 32 bytes |
| `Salsa20_v1.0` | Salsa20 stream + prepended nonce detection | 16/32 bytes |
| `RC2_v1.0` | RC2/ARC2 (ECB/CBC/CFB/OFB/CTR) | 5-128 bytes |
| `RC4_v1.0` | RC4/ARC4 stream cipher | 1-256 bytes |
| `IDEA_Sim_v1.0` | IDEA simulation via AES-128 | 16 bytes |
| `PBEWithMD5AndDES_v1.0` | PBKDF1-MD5 + DES-CBC (Jasypt-style) | Any (password) |
| `PBKDF2_AES_v1.0` | PBKDF2 + AES (CBC/GCM) | Any (password) |
| `PBKDF2_Legacy_v1.0` | PBKDF2 + Blowfish/CAST5/Twofish | Any (password) |
| `Scrypt_AES_v1.0` | Scrypt + AES (CBC/GCM/CTR) | Any (password) |
| `Argon2_ChaCha20_v1.0` | Argon2id/i/d + ChaCha20(-Poly1305) | Any (password) |
| `XOR_v1.0` | XOR (single-byte brute-force + repeating-key) | Any |
| `Fernet_v1.0` | Python Fernet token (AES-128-CBC + HMAC-SHA256) | 32 bytes |
| `AES_SIV_v1.0` | AES-SIV (RFC 5297) + AES-GCM-SIV (RFC 8452) | 32/48/64 bytes |
| `Twofish_v1.0` | Twofish (ECB/CBC/CFB/OFB/CTR) | 16/24/32 bytes |

## Architecture

```
SecretDecoderRing-MCP/
  .cursor/
    mcp.json                          # Auto-registers MCP server in Cursor
    skills/
      secretdecoderring-mcp/
        SKILL.md                      # Skill — AI knows all 6 tools on project open
  secretdecoderring_mcp/
    __init__.py                       # Package metadata
    server.py                         # FastMCP server with 6 registered tools
    encryption_modules/               # SecretDecoderRing cipher modules (shared)
      AES_v1.1.py
      3DES_v1.0.py
      DES_v1.0.py
      Blowfish_v1.0.py
      CAST5_v1.0.py
      ChaCha20_v1.0.py
      ChaCha20_Poly1305_v1.0.py
      Salsa20_v1.0.py
      RC2_v1.0.py
      RC4_v1.0.py
      IDEA_Sim_v1.0.py
      PBEWithMD5AndDES_v1.0.py
      PBKDF2_AES_v1.0.py
      PBKDF2_Legacy_v1.0.py
      Scrypt_AES_v1.0.py
      Argon2_ChaCha20_v1.0.py
      XOR_v1.0.py
      Fernet_v1.0.py
      AES_SIV_v1.0.py
      Twofish_v1.0.py
  run_secretdecoderring_mcp.py        # Entry point
  requirements.txt                    # Dependencies
```

### Module Compatibility

The `encryption_modules/` directory contains the **same modules** used by:
- [SecretDecoderRing](https://github.com/gglessner/SecretDecoderRing) (CLI)
- [SecretDecoderRing-GUI](https://github.com/gglessner/SecretDecoderRing-GUI)

Every module exposes a `decrypt(iv, key, ciphertext)` function that returns a list of `(mode_name, plaintext_bytes)` tuples. Drop a new module in the directory and it's automatically available in the MCP.

### False-Positive Filtering

Borrowed from SecretDecoderRing-GUI: decryption results are filtered through a **typeable ASCII check** (characters 32-126). Many ciphers will produce bytes that happen to decode as valid UTF-8 but contain control characters and garbage. The typeable ASCII filter catches these. Use `sdr_decrypt_raw` to bypass the filter when needed.

## Related Projects

- [SecretDecoderRing](https://github.com/gglessner/SecretDecoderRing) — Command-line interface
- [SecretDecoderRing-GUI](https://github.com/gglessner/SecretDecoderRing-GUI) — Desktop GUI application

## Requirements

- Python 3.9+
- `mcp[cli]` >= 1.0.0 (MCP framework)
- `pycryptodome` >= 3.10.0 (cryptographic library)
- `twofish` >= 0.3.0 (Twofish cipher module)
- `argon2-cffi` >= 21.0.0 (optional, for Argon2_ChaCha20 module)
