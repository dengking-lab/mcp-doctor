"""Command-line interface for mcp-doctor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .probe import DoctorReport, SEVERITY_RANK, audit_tools, probe_stdio_server
from .report import render_json, render_junit, render_markdown


def _ci_template(cmd: str) -> str:
    return (
        "name: MCP Health Check\n\n"
        "on:\n"
        "  push:\n"
        "    branches: [main]\n"
        "  pull_request:\n\n"
        "jobs:\n"
        "  mcp-check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - uses: actions/setup-python@v5\n"
        "        with:\n"
        '          python-version: "3.12"\n'
        "      - name: Run mcp-doctor\n"
        f"        run: python3 -m mcp_doctor check --format junit --output mcp-report.xml -- {cmd}\n"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-doctor",
        description="Zero-dependency health checker, latency profiler, schema validator & tool-poisoning auditor for MCP servers.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Probe a live stdio MCP server (pass command after `--`).")
    check.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds (default: 10).")
    check.add_argument("--max-tool-tokens", type=int, default=3000, help="Warn when tool schemas exceed this token budget.")
    check.add_argument("--call", dest="call_tool", help="Optional tool name for a smoke invocation.")
    check.add_argument("--args", dest="call_args", default="{}", help="JSON arguments for --call.")
    check.add_argument("--cwd", help="Working directory for spawning the server.")
    check.add_argument("--format", choices=["markdown", "json", "junit"], default="markdown", help="Output format.")
    check.add_argument("--lang", choices=["en", "zh"], default="en", help="Display language for Markdown reports (default: en).")
    check.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high", help="Exit 2 when findings meet severity.")
    check.add_argument("--output", "-o", help="Write report to a file path.")
    check.add_argument("server_cmd", nargs=argparse.REMAINDER, help="Command to launch the stdio MCP server after `--`.")

    schema = sub.add_parser("schema", help="Audit a saved `tools/list` JSON file without spawning a server.")
    schema.add_argument("file", help="Path to JSON file containing a `tools` array or `result.tools` payload.")
    schema.add_argument("--max-tool-tokens", type=int, default=3000, help="Warn when tool schemas exceed this token budget.")
    schema.add_argument("--format", choices=["markdown", "json", "junit"], default="markdown")
    schema.add_argument("--lang", choices=["en", "zh"], default="en")
    schema.add_argument("--fail-on", choices=["high", "medium", "low", "none"], default="high")

    ci = sub.add_parser("init-ci", help="Print a ready-to-paste GitHub Actions YAML workflow.")
    ci.add_argument("--cmd", required=True, help='Server launch command (e.g. "python3 -m my_server mcp").')
    return parser


def _write_output(content: str, path_str: str | None) -> None:
    if path_str:
        p = Path(path_str)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    else:
        sys.stdout.write(content)
        if not content.endswith("\n"):
            sys.stdout.write("\n")


def _emit_report(rep: DoctorReport, fmt: str, lang: str, fail_on: str, output: str | None = None) -> int:
    if fmt == "json":
        text = render_json(rep)
    elif fmt == "junit":
        text = render_junit(rep)
    else:
        text = render_markdown(rep, lang=lang)
    _write_output(text, output)
    threshold = SEVERITY_RANK[fail_on]
    if threshold > 0 and SEVERITY_RANK.get(rep.max_severity, 0) >= threshold:
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "init-ci":
            _write_output(_ci_template(args.cmd), None)
            return 0

        if args.command == "schema":
            payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
            if isinstance(payload, dict):
                if "result" in payload and isinstance(payload["result"], dict):
                    tools = payload["result"].get("tools") or []
                else:
                    tools = payload.get("tools") or []
            elif isinstance(payload, list):
                tools = payload
            else:
                raise ValueError("Expected JSON array of tools or object containing `tools`.")
            tokens, findings = audit_tools(tools, max_tool_tokens=args.max_tool_tokens)
            rep = DoctorReport(
                command=["schema", args.file],
                ok=not any(f.severity == "high" for f in findings),
                server_name=Path(args.file).stem,
                server_version="static",
                protocol_version="static",
                initialize_ms=None,
                ping_ms=None,
                tools_list_ms=None,
                call_ms=None,
                tool_count=len(tools),
                total_schema_tokens=tokens,
                tools=tools,
                findings=findings,
            )
            return _emit_report(rep, args.format, args.lang, args.fail_on)

        if args.command == "check":
            cmd = list(args.server_cmd or [])
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            if not cmd:
                raise ValueError("Pass the MCP server command after `--`, e.g. `mcp-doctor check -- python3 -m my_mcp`.")
            call_args = json.loads(args.call_args) if args.call_args else {}
            if not isinstance(call_args, dict):
                raise ValueError("--args must be a JSON object.")
            rep = probe_stdio_server(
                cmd,
                timeout=args.timeout,
                max_tool_tokens=args.max_tool_tokens,
                call_tool=args.call_tool,
                call_args=call_args,
                cwd=args.cwd,
            )
            return _emit_report(rep, args.format, args.lang, args.fail_on, args.output)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0
