# SecretDecoderRing-MCP Setup Guide

Step-by-step instructions for configuring SecretDecoderRing-MCP in **Cursor** and **Microsoft Visual Studio Code**.

## Prerequisites

1. **Python 3.9+** installed and available on your PATH
2. **Install dependencies:**

```bash
cd /path/to/SecretDecoderRing-MCP
pip install -r requirements.txt
```

3. **Verify installation:**

```bash
python -c "from secretdecoderring_mcp.server import mcp; print(f'SecretDecoderRing-MCP loaded: {len(mcp._tool_manager._tools)} tools')"
```

You should see: `SecretDecoderRing-MCP loaded: 6 tools`

---

## Cursor Setup

### Quick Start (Clone and Go)

This repository is pre-configured for Cursor. Just clone it, install dependencies, and open as your workspace:

```bash
git clone https://github.com/gglessner/SecretDecoderRing-MCP.git
cd SecretDecoderRing-MCP
pip install -r requirements.txt
```

Then open the `SecretDecoderRing-MCP` directory as a project in Cursor. Everything is automatic:

- **`.cursor/mcp.json`** — registers the MCP server (6 tools appear immediately)
- **`.cursor/skills/secretdecoderring-mcp/SKILL.md`** — skill that teaches the AI assistant all tool usage, input formats, and module details

No manual configuration needed. The AI assistant will have full knowledge of all 6 decryption tools as soon as you open the project.

### Verifying in Cursor

1. Open Cursor Settings (Ctrl+Shift+P > "Cursor Settings")
2. Navigate to the **MCP** section
3. You should see `secretdecoderring-mcp` listed with 6 tools
4. If it shows "Error", click the restart button next to the server name

### Using from a Different Project

If you want to use SecretDecoderRing-MCP from a different workspace, add to that project's `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "secretdecoderring-mcp": {
      "command": "python",
      "args": ["run_secretdecoderring_mcp.py"],
      "cwd": "/absolute/path/to/SecretDecoderRing-MCP"
    }
  }
}
```

Optionally copy the `.cursor/skills/secretdecoderring-mcp/` directory into that project's `.cursor/skills/` so the AI assistant knows how to use the tools.

### Global Configuration (All Projects)

To make SecretDecoderRing-MCP available across all Cursor projects, edit your global MCP config:

- **Windows:** `%APPDATA%\Cursor\mcp.json`
- **macOS:** `~/Library/Application Support/Cursor/mcp.json`
- **Linux:** `~/.config/Cursor/mcp.json`

---

## Visual Studio Code Setup

VS Code supports MCP servers through extensions that implement the MCP client protocol.

### Option A: Using a VS Code MCP Extension

1. Install an MCP-compatible extension from the VS Code marketplace (e.g., "Continue", "Cline", or any extension supporting MCP stdio transport)

2. Configure the extension to use SecretDecoderRing-MCP:

```json
{
  "mcpServers": {
    "secretdecoderring-mcp": {
      "command": "python",
      "args": ["run_secretdecoderring_mcp.py"],
      "cwd": "/absolute/path/to/SecretDecoderRing-MCP"
    }
  }
}
```

3. The config file location depends on the extension:
   - **Continue:** `.continue/config.json` in your workspace
   - **Cline:** `.cline/mcp_settings.json` in your workspace
   - Check your extension's documentation for the exact path

### Option B: Using VS Code's Built-in MCP Support

VS Code 1.99+ has built-in MCP support (as of early 2026):

1. Open Settings (Ctrl+,)
2. Search for "mcp"
3. Click "Edit in settings.json"
4. Add the SecretDecoderRing-MCP server:

```json
{
  "mcp.servers": {
    "secretdecoderring-mcp": {
      "command": "python",
      "args": ["run_secretdecoderring_mcp.py"],
      "cwd": "/absolute/path/to/SecretDecoderRing-MCP"
    }
  }
}
```

### Option C: Workspace-level Configuration

Create `.vscode/mcp.json` in your workspace root:

```json
{
  "servers": {
    "secretdecoderring-mcp": {
      "command": "python",
      "args": ["run_secretdecoderring_mcp.py"],
      "cwd": "/absolute/path/to/SecretDecoderRing-MCP"
    }
  }
}
```

---

## Verifying the Setup

Once configured, test from your AI assistant:

1. **List modules:**
   > "What encryption modules are available?"

2. **Try all algorithms:**
   > "Decrypt this ciphertext with key MySecret: U2FsdGVkX1..."

3. **Batch decrypt:**
   > "Try to decrypt these 10 ciphertexts using key AdminPass123"

---

## Troubleshooting

### "Error: Aborted" or server won't start

1. Check Python is on your PATH: `python --version`
2. Check dependencies are installed: `pip list | grep -i mcp`
3. Test manually: `cd /path/to/SecretDecoderRing-MCP && python run_secretdecoderring_mcp.py`

### Tools show 0 or server appears but no tools

1. Restart the MCP server (click restart button in Cursor MCP settings)
2. Verify the `cwd` path is correct and contains `run_secretdecoderring_mcp.py`

### "No encryption modules loaded" error

The `encryption_modules/` directory must be inside the `secretdecoderring_mcp/` package directory. Verify it exists and contains `.py` files.

### "argon2 not available" or Argon2 module skipped

The Argon2_ChaCha20 module requires the optional `argon2-cffi` package:

```bash
pip install argon2-cffi>=21.0.0
```

The other 19 modules work without it.

### "twofish not found" or Twofish module skipped

The Twofish_v1.0 module requires the `twofish` package:

```bash
pip install twofish>=0.3.0
```

### Windows-specific issues

- Use `python` not `python3` in the command field
- Ensure paths use forward slashes or escaped backslashes in JSON
- If using a virtual environment, use the full path to the Python executable:
  ```json
  "command": "C:/Users/yourname/venv/Scripts/python.exe"
  ```
