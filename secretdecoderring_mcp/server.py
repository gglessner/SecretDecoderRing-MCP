"""
SecretDecoderRing-MCP Server

MCP server providing AI-driven decryption across 20 cipher families using
the SecretDecoderRing encryption modules. Supports AES, 3DES, DES, Blowfish,
CAST5, ChaCha20, ChaCha20-Poly1305, Salsa20, RC2, RC4, IDEA (simulated),
XOR, Fernet, AES-SIV, Twofish, PBEWithMD5AndDES, PBKDF2+AES, PBKDF2+Legacy,
Scrypt+AES, and Argon2+ChaCha20.

False-positive filtering uses the printable-ASCII technique from
SecretDecoderRing-GUI: only results where every character is typeable
ASCII (32-126) are reported as successful decryptions.
"""

import base64
import importlib.util
import json
import os
import re
import sys
import time

from mcp.server.fastmcp import FastMCP

# Ensure package is importable
_pkg_dir = os.path.dirname(os.path.abspath(__file__))
_parent_dir = os.path.dirname(_pkg_dir)
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

# =====================================================================
#  Initialize
# =====================================================================

mcp = FastMCP(
    "SecretDecoderRing-MCP",
    instructions=(
        "SecretDecoderRing-MCP decrypts ciphertexts by throwing every available "
        "encryption module at them. Workflow: sdr_list_modules to see available "
        "ciphers -> sdr_decrypt_all to try every module against a ciphertext with "
        "a given key -> sdr_decrypt to target a specific algorithm. "
        "Inputs (key, IV, ciphertext) accept base64, hex (0x prefix), or plain "
        "ASCII strings. False positives are filtered by requiring results contain "
        "only typeable ASCII characters (32-126)."
    ),
)


# =====================================================================
#  Module Loader
# =====================================================================

_modules = []
_module_names = []


def _load_modules():
    """Load all encryption modules from the encryption_modules directory."""
    global _modules, _module_names
    modules_dir = os.path.join(_pkg_dir, "encryption_modules")
    if not os.path.isdir(modules_dir):
        return

    for filename in sorted(os.listdir(modules_dir)):
        if filename.endswith(".py") and filename != "__init__.py":
            module_name = filename[:-3]
            file_path = os.path.join(modules_dir, filename)
            spec = importlib.util.spec_from_file_location(module_name, file_path)
            if spec is None:
                continue
            module = importlib.util.module_from_spec(spec)
            try:
                spec.loader.exec_module(module)
                if hasattr(module, "decrypt"):
                    _modules.append(module)
                    _module_names.append(module_name)
            except Exception:
                continue


_load_modules()


# =====================================================================
#  Input Processing (from SecretDecoderRing CLI)
# =====================================================================

def _process_input(input_str: str, input_type: str = "data") -> tuple:
    """
    Process input string: auto-detects base64, hex (0x prefix), or ASCII.

    Returns (processed_bytes, note_or_none).
    """
    if not input_str:
        if input_type == "iv":
            return b"\x00" * 16, "Using default null IV (16 zero bytes)"
        raise ValueError("Input cannot be empty")

    # Hex input (0x prefix)
    if input_str.startswith("0x"):
        hex_str = input_str[2:]
        if all(c in "0123456789abcdefABCDEF" for c in hex_str) and len(hex_str) % 2 == 0:
            return bytes.fromhex(hex_str), None
        raise ValueError(f"Invalid hex input: '{input_str}'")

    # Key handling: try base64 first, check for standard key lengths
    if input_type == "key":
        try:
            result = base64.b64decode(input_str, validate=True)
            if len(result) in [8, 16, 24, 32, 56]:
                return result, None
            return input_str.encode("utf-8"), None
        except Exception:
            return input_str.encode("utf-8"), None

    # IV and ciphertext: try base64, fall back to UTF-8
    try:
        result = base64.b64decode(input_str, validate=True)
        note = None
        if input_type == "ciphertext":
            try:
                utf8_decoded = result.decode("utf-8")
                note = f"NOTE: Base64-decoded ciphertext is a valid UTF-8 string: '{utf8_decoded}'"
            except UnicodeDecodeError:
                pass
        return result, note
    except Exception:
        return input_str.encode("utf-8"), None


# =====================================================================
#  False-Positive Filter (from SecretDecoderRing-GUI)
# =====================================================================

def _is_typeable_ascii(text: str) -> bool:
    """Check if every character is printable/typeable ASCII (32-126)."""
    return all(32 <= ord(c) <= 126 for c in text)


# =====================================================================
#  MCP TOOLS
# =====================================================================

@mcp.tool()
def sdr_list_modules() -> str:
    """List all available SecretDecoderRing encryption modules.

    Returns the names and count of loaded cipher modules that can be
    used for decryption attempts.
    """
    if not _modules:
        return "No encryption modules loaded. Check that encryption_modules/ directory exists."

    lines = [f"SecretDecoderRing Encryption Modules ({len(_modules)} loaded):\n"]
    for name in _module_names:
        lines.append(f"  - {name}")

    lines.append(
        "\nUse sdr_decrypt_all to try every module, or sdr_decrypt to target a specific one."
    )
    return "\n".join(lines)


@mcp.tool()
def sdr_decrypt(
    ciphertext: str,
    key: str,
    module_name: str,
    iv: str = "",
    input_format: str = "auto",
) -> str:
    """Decrypt a ciphertext using a specific encryption module.

    Runs a single module against the ciphertext with the given key.
    Results are filtered to only show typeable ASCII output (printable
    characters 32-126) to reduce false positives.

    Args:
        ciphertext: Ciphertext to decrypt (base64, hex with 0x prefix, or ASCII)
        key: Decryption key (base64, hex with 0x prefix, or ASCII)
        module_name: Name of the encryption module (from sdr_list_modules)
        iv: IV/nonce (base64, hex with 0x prefix, or ASCII; empty = null IV)
        input_format: Reserved for future use (currently auto-detected)
    """
    # Find the module
    target = None
    for mod, name in zip(_modules, _module_names):
        if name.lower() == module_name.lower() or module_name.lower() in name.lower():
            target = mod
            break

    if target is None:
        return (
            f"Module '{module_name}' not found.\n"
            f"Available modules: {', '.join(_module_names)}"
        )

    # Process inputs
    try:
        iv_bytes, iv_note = _process_input(iv, "iv")
        key_bytes, _ = _process_input(key, "key")
        ct_bytes, ct_note = _process_input(ciphertext, "ciphertext")
    except ValueError as e:
        return f"Input error: {e}"

    lines = [
        f"Decryption attempt with {target.__name__}:\n",
        f"  Key       : {key_bytes.hex()} ({len(key_bytes)} bytes)",
        f"  IV/Nonce  : {iv_bytes.hex()} ({len(iv_bytes)} bytes)",
        f"  Ciphertext: {ct_bytes.hex()} ({len(ct_bytes)} bytes)",
    ]
    if iv_note:
        lines.append(f"  {iv_note}")
    if ct_note:
        lines.append(f"  {ct_note}")
    lines.append("")

    # Attempt decryption
    try:
        results = target.decrypt(iv_bytes, key_bytes, ct_bytes)
    except Exception as e:
        return "\n".join(lines) + f"Error during decryption: {e}"

    if not results:
        lines.append(f"No successful decryption with {target.__name__}.")
        return "\n".join(lines)

    success_count = 0
    for mode, plaintext in results:
        mode_str = f" in {mode} mode" if mode else ""
        try:
            decoded = plaintext.decode("utf-8")
            if _is_typeable_ascii(decoded):
                lines.append(
                    f"  SUCCESS: {target.__name__}{mode_str}: {decoded}"
                )
                success_count += 1
            else:
                lines.append(
                    f"  FILTERED: {target.__name__}{mode_str} produced non-typeable ASCII"
                )
        except UnicodeDecodeError:
            lines.append(
                f"  FILTERED: {target.__name__}{mode_str} produced non-UTF-8 output"
            )

    if success_count == 0:
        lines.append(
            "\nAll decryption results were filtered (non-typeable ASCII). "
            "If you suspect the plaintext contains special characters, "
            "use sdr_decrypt_raw for unfiltered output."
        )

    return "\n".join(lines)


@mcp.tool()
def sdr_decrypt_all(
    ciphertext: str,
    key: str,
    iv: str = "",
) -> str:
    """Try EVERY encryption module against a ciphertext. The big gun.

    Runs all loaded SecretDecoderRing modules against the ciphertext
    with the given key, reporting which algorithms (if any) successfully
    decrypt it to typeable ASCII output.

    This is the primary tool -- if you have an encrypted password and think
    you know the key, this will throw every cipher at it and tell you which
    ones produce readable results.

    Args:
        ciphertext: Ciphertext to decrypt (base64, hex with 0x prefix, or ASCII)
        key: Decryption key (base64, hex with 0x prefix, or ASCII)
        iv: IV/nonce (base64, hex with 0x prefix, or ASCII; empty = null IV)
    """
    if not _modules:
        return "No encryption modules loaded."

    # Process inputs
    try:
        iv_bytes, iv_note = _process_input(iv, "iv")
        key_bytes, _ = _process_input(key, "key")
        ct_bytes, ct_note = _process_input(ciphertext, "ciphertext")
    except ValueError as e:
        return f"Input error: {e}"

    lines = [
        "=" * 60,
        "  SecretDecoderRing - Decrypt All",
        "=" * 60,
        "",
        f"  Key       : {key_bytes.hex()} ({len(key_bytes)} bytes)",
        f"  IV/Nonce  : {iv_bytes.hex()} ({len(iv_bytes)} bytes)",
        f"  Ciphertext: {ct_bytes.hex()} ({len(ct_bytes)} bytes)",
    ]
    if iv_note:
        lines.append(f"  {iv_note}")
    if ct_note:
        lines.append(f"  {ct_note}")
    lines.append(f"\n  Trying {len(_modules)} modules...\n")

    successes = []
    filtered = 0
    errors = 0
    t0 = time.time()

    for mod, name in zip(_modules, _module_names):
        try:
            results = mod.decrypt(iv_bytes, key_bytes, ct_bytes)
            if results:
                for mode, plaintext in results:
                    mode_str = f" in {mode} mode" if mode else ""
                    try:
                        decoded = plaintext.decode("utf-8")
                        if _is_typeable_ascii(decoded):
                            successes.append((name, mode or "N/A", decoded))
                        else:
                            filtered += 1
                    except UnicodeDecodeError:
                        filtered += 1
        except Exception:
            errors += 1

    elapsed = time.time() - t0

    if successes:
        lines.append(f"RESULTS ({len(successes)} successful decryptions):\n")
        for name, mode, decoded in successes:
            lines.append(f"  [{name}] {mode}: {decoded}")
    else:
        lines.append("No module produced a typeable ASCII result.")

    lines.append(f"\nSummary:")
    lines.append(f"  Modules tried : {len(_modules)}")
    lines.append(f"  Successes     : {len(successes)}")
    lines.append(f"  Filtered (non-typeable): {filtered}")
    lines.append(f"  Errors        : {errors}")
    lines.append(f"  Time          : {elapsed:.2f}s")

    return "\n".join(lines)


@mcp.tool()
def sdr_decrypt_raw(
    ciphertext: str,
    key: str,
    module_name: str = "",
    iv: str = "",
) -> str:
    """Decrypt without false-positive filtering (raw output).

    Returns ALL decryption results including non-typeable ASCII output.
    Useful when the expected plaintext may contain control characters,
    unicode, or binary data.

    If module_name is empty, tries all modules (like sdr_decrypt_all
    but without the typeable ASCII filter).

    Args:
        ciphertext: Ciphertext to decrypt (base64, hex with 0x prefix, or ASCII)
        key: Decryption key (base64, hex with 0x prefix, or ASCII)
        module_name: Specific module name (empty = try all modules)
        iv: IV/nonce (base64, hex with 0x prefix, or ASCII; empty = null IV)
    """
    # Process inputs
    try:
        iv_bytes, iv_note = _process_input(iv, "iv")
        key_bytes, _ = _process_input(key, "key")
        ct_bytes, ct_note = _process_input(ciphertext, "ciphertext")
    except ValueError as e:
        return f"Input error: {e}"

    # Determine which modules to run
    if module_name:
        targets = []
        for mod, name in zip(_modules, _module_names):
            if name.lower() == module_name.lower() or module_name.lower() in name.lower():
                targets.append((mod, name))
                break
        if not targets:
            return f"Module '{module_name}' not found. Available: {', '.join(_module_names)}"
    else:
        targets = list(zip(_modules, _module_names))

    lines = [
        f"Raw decryption (no false-positive filter):\n",
        f"  Key       : {key_bytes.hex()} ({len(key_bytes)} bytes)",
        f"  IV/Nonce  : {iv_bytes.hex()} ({len(iv_bytes)} bytes)",
        f"  Ciphertext: {ct_bytes.hex()} ({len(ct_bytes)} bytes)",
    ]
    if iv_note:
        lines.append(f"  {iv_note}")
    if ct_note:
        lines.append(f"  {ct_note}")
    lines.append("")

    result_count = 0
    for mod, name in targets:
        try:
            results = mod.decrypt(iv_bytes, key_bytes, ct_bytes)
            if results:
                for mode, plaintext in results:
                    mode_str = f" in {mode} mode" if mode else ""
                    try:
                        decoded = plaintext.decode("utf-8")
                        ascii_note = "" if _is_typeable_ascii(decoded) else " [contains non-typeable chars]"
                        lines.append(f"  [{name}]{mode_str}: {decoded}{ascii_note}")
                    except UnicodeDecodeError:
                        hex_preview = plaintext[:64].hex()
                        lines.append(f"  [{name}]{mode_str}: (binary) {hex_preview}...")
                    result_count += 1
        except Exception as e:
            lines.append(f"  [{name}]: Error - {e}")

    if result_count == 0:
        lines.append("No module returned any decryption result.")

    return "\n".join(lines)


@mcp.tool()
def sdr_batch_decrypt(
    ciphertexts: str,
    key: str,
    iv: str = "",
) -> str:
    """Decrypt multiple ciphertexts at once, trying all modules on each.

    Provide ciphertexts as a JSON array of strings or as newline-separated
    values. Each ciphertext is run through every module with the same key.

    Args:
        ciphertexts: JSON array of ciphertext strings, or newline-separated list
        key: Decryption key (base64, hex with 0x prefix, or ASCII)
        iv: IV/nonce (base64, hex with 0x prefix, or ASCII; empty = null IV)
    """
    if not _modules:
        return "No encryption modules loaded."

    # Parse ciphertexts: try JSON array first, then newline-separated
    ct_list = []
    try:
        ct_list = json.loads(ciphertexts)
        if not isinstance(ct_list, list):
            ct_list = [str(ct_list)]
    except (json.JSONDecodeError, TypeError):
        ct_list = [c.strip() for c in ciphertexts.strip().split("\n") if c.strip()]

    if not ct_list:
        return "No ciphertexts provided."

    # Process key and IV once
    try:
        iv_bytes, iv_note = _process_input(iv, "iv")
        key_bytes, _ = _process_input(key, "key")
    except ValueError as e:
        return f"Input error: {e}"

    lines = [
        "=" * 60,
        "  SecretDecoderRing - Batch Decrypt",
        "=" * 60,
        "",
        f"  Key       : {key_bytes.hex()} ({len(key_bytes)} bytes)",
        f"  IV/Nonce  : {iv_bytes.hex()} ({len(iv_bytes)} bytes)",
        f"  Ciphertexts: {len(ct_list)}",
        f"  Modules   : {len(_modules)}",
    ]
    if iv_note:
        lines.append(f"  {iv_note}")
    lines.append("")

    total_successes = 0
    t0 = time.time()

    for idx, ct_input in enumerate(ct_list, 1):
        try:
            ct_bytes, ct_note = _process_input(ct_input, "ciphertext")
        except ValueError as e:
            lines.append(f"[{idx}] {ct_input}: Input error - {e}")
            continue

        found = []
        for mod, name in zip(_modules, _module_names):
            try:
                results = mod.decrypt(iv_bytes, key_bytes, ct_bytes)
                if results:
                    for mode, plaintext in results:
                        try:
                            decoded = plaintext.decode("utf-8")
                            if _is_typeable_ascii(decoded):
                                found.append((name, mode or "N/A", decoded))
                        except UnicodeDecodeError:
                            pass
            except Exception:
                pass

        if found:
            for name, mode, decoded in found:
                lines.append(f"  [{idx}] {ct_input} -> {decoded}  ({name}, {mode})")
                total_successes += 1
        else:
            lines.append(f"  [{idx}] {ct_input} -> (no result)")

    elapsed = time.time() - t0
    lines.append(f"\nBatch complete: {total_successes} successful decryptions "
                 f"across {len(ct_list)} ciphertexts in {elapsed:.2f}s")

    return "\n".join(lines)


@mcp.tool()
def sdr_module_info(module_name: str) -> str:
    """Get detailed information about a specific encryption module.

    Shows the module's docstring, supported modes/algorithms, and
    expected key/IV sizes.

    Args:
        module_name: Name of the encryption module (from sdr_list_modules)
    """
    target = None
    for mod, name in zip(_modules, _module_names):
        if name.lower() == module_name.lower() or module_name.lower() in name.lower():
            target = mod
            break

    if target is None:
        return f"Module '{module_name}' not found. Available: {', '.join(_module_names)}"

    lines = [f"Module: {target.__name__}\n"]

    # Module-level docstring
    if target.__doc__:
        lines.append(f"Description:\n  {target.__doc__.strip()}\n")

    # decrypt() docstring
    if hasattr(target, "decrypt") and target.decrypt.__doc__:
        lines.append(f"decrypt() documentation:\n{target.decrypt.__doc__}\n")

    return "\n".join(lines)


# =====================================================================
#  ENTRY POINT
# =====================================================================

def main():
    """Start the SecretDecoderRing-MCP server with stdio transport."""
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
