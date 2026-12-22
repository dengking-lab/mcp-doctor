<div align="center">

# mcp-doctor

**Zero-dependency health checker, latency profiler, JSON Schema linter, token-budget estimator, and tool-poisoning auditor for stdio MCP servers.**

**English** · [简体中文](README.zh-CN.md) · [Browser Schema Inspector (Zero Upload)](https://dengking-lab.github.io/mcp-doctor/)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-16a34a.svg)](#quick-start)

</div>

---

MCP servers fail in subtle ways before production: broken JSON-RPC handshakes, stray stdout logs, missing `required` properties, bloated tool schemas silently eating thousands of tokens, and **tool-poisoning prompt injections hidden inside tool descriptions**.

**`mcp-doctor` probes any stdio MCP server in one command and emits Markdown, JSON, or JUnit XML for CI.**

## What It Checks

| Category | Codes | What It Catches |
| --- | --- | --- |
| Protocol & Lifecycle | `MD001`–`MD005` | Failed/timeout `initialize`, missing `protocolVersion`, `ping`, `tools/list`, stray non-JSON stdout |
| Schema Integrity | `MD100`–`MD114` | Duplicate tool names, missing descriptions, non-object `inputSchema`, `required` keys missing from `properties` |
| Security & Poisoning | `MD201`–`MD203` | Tool-poisoning / credential prompts in descriptions, hidden bidi Unicode, destructive tool-name alerts |
| Context Budget | `MD301` | Tool schema token bloat above `--max-tool-tokens` |
| Smoke Invocation | `MD401`–`MD402` | Optional `--call tool_name --args '{...}'` latency & `isError` checks |

## Quick Start

```bash
git clone https://github.com/dengking-lab/mcp-doctor.git
cd mcp-doctor

# Probe any live stdio MCP server
python3 -m mcp_doctor check -- python3 -m oss_radar mcp

# Optional smoke invocation + JUnit XML output for CI
python3 -m mcp_doctor check --call ping_tool --args '{}' --format junit -o mcp-report.xml -- python3 -m my_server mcp

# Audit a static tools/list JSON payload without spawning a server
python3 -m mcp_doctor schema tools.json --lang en

# Generate a ready-to-paste GitHub Actions workflow
python3 -m mcp_doctor init-ci --cmd "python3 -m my_server mcp"
```

## Tests & Agent Reliability Stack

```bash
python3 -m unittest discover -s tests -v
```

Part of the zero-dependency **Agent Reliability Stack**:
- [oss-radar](https://github.com/dengking-lab/oss-radar) — Discover real trending repos & mine issue gaps
- [skill-guard](https://github.com/dengking-lab/skill-guard) — Audit & convert `SKILL.md` / `AGENTS.md` / `.mdc`
- [mcp-doctor](https://github.com/dengking-lab/mcp-doctor) — Probe, benchmark & lint MCP servers

## License

[MIT](LICENSE)
