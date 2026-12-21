---
name: mcp-doctor
description: Probe stdio MCP servers, measure initialize/ping/tools-list latency, validate tool JSON Schemas, estimate context token overhead, and detect tool-poisoning prompt injections in CI or before adding an MCP server.
---

# mcp-doctor Skill

Use `mcp-doctor` whenever verifying a new MCP server or debugging tool schemas.

## Commands

```bash
# Live handshake, latency, schema & tool-poisoning probe
python3 -m mcp_doctor check -- python3 -m my_server mcp

# Optional smoke invocation + JUnit XML output for CI
python3 -m mcp_doctor check --call ping_tool --args '{}' --format junit -o mcp-report.xml -- python3 -m my_server mcp

# Audit a static tools/list JSON export
python3 -m mcp_doctor schema tools.json --lang en
```
