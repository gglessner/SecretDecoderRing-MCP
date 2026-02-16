#!/usr/bin/env python3
"""
SecretDecoderRing-MCP Server Entry Point

An encryption module MCP server that wraps the SecretDecoderRing cipher
modules for AI-driven decryption. Tries every algorithm against encrypted
data to find the right one.

Run this script to start the MCP server:
    python run_secretdecoderring_mcp.py

Or configure in .cursor/mcp.json:
    {
        "mcpServers": {
            "secretdecoderring-mcp": {
                "command": "python",
                "args": ["run_secretdecoderring_mcp.py"],
                "cwd": "${workspaceFolder}"
            }
        }
    }
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from secretdecoderring_mcp.server import main

if __name__ == "__main__":
    main()
