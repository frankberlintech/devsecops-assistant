"""MCP tools, one module per group. Each module exposes register(mcp).

To add a tool group: create a module here, write register(mcp), and call it
from server.py. Every tool must validate its arguments, stay inside its
permissions, and write to the audit log.
"""
