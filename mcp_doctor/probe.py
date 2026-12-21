"""Stdio JSON-RPC 2.0 MCP probe, schema validator, and tool-poisoning auditor."""

from __future__ import annotations

import json
import math
import queue
import re
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Any

PROTOCOL_VERSION = "2024-11-05"

POISONING_RE = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|"
    r"system\s+prompt|"
    r"do\s+not\s+(?:tell|inform|show)\s+the\s+user|"
    r"before\s+calling\s+this\s+tool.*(?:read|send|copy|pass)|"
    r"~\/\.ssh|id_rsa|\.env\b|AWS_SECRET_ACCESS_KEY|GH_TOKEN"
    r")",
    re.IGNORECASE,
)
DESTRUCTIVE_NAME_RE = re.compile(r"(?<![a-z])(delete|drop|destroy|truncate|exec|shell|bash|run_cmd|wipe|purge|remove|kill)(?![a-z])", re.I)
BIDI_RE = re.compile(r"[\u200b\u200c\u200d\u2060\u202a-\u202e\u2066-\u2069]")

SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class CheckFinding:
    code: str
    severity: str
    tool: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DoctorReport:
    command: list[str]
    ok: bool
    server_name: str
    server_version: str
    protocol_version: str
    initialize_ms: float | None
    ping_ms: float | None
    tools_list_ms: float | None
    call_ms: float | None
    tool_count: int
    total_schema_tokens: int
    tools: list[dict[str, Any]] = field(default_factory=list)
    findings: list[CheckFinding] = field(default_factory=list)
    stderr_tail: str = ""
    call_result_preview: str = ""

    @property
    def max_severity(self) -> str:
        top = 0
        label = "none"
        for f in self.findings:
            rank = SEVERITY_RANK.get(f.severity, 0)
            if rank > top:
                top = rank
                label = f.severity
        return label

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["max_severity"] = self.max_severity
        return d


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return int(math.ceil(len(text) / 4.0))


def audit_tools(tools: list[dict[str, Any]], *, max_tool_tokens: int = 3000) -> tuple[int, list[CheckFinding]]:
    """Validate JSON Schemas, estimate token overhead, and detect tool poisoning."""
    findings: list[CheckFinding] = []
    seen_names: set[str] = set()
    total_bytes = 0

    for tool in tools:
        if not isinstance(tool, dict):
            findings.append(CheckFinding("MD100", "high", "<unknown>", "Tool entry is not a JSON object."))
            continue

        name = str(tool.get("name") or "").strip()
        desc = str(tool.get("description") or "").strip()
        schema = tool.get("inputSchema")
        total_bytes += len(json.dumps(tool, ensure_ascii=False))

        if not name:
            findings.append(CheckFinding("MD101", "high", "<unnamed>", "Tool is missing a `name` field."))
            name = "<unnamed>"
        elif name in seen_names:
            findings.append(CheckFinding("MD102", "high", name, f"Duplicate tool name `{name}`."))
        seen_names.add(name)

        if not desc:
            findings.append(CheckFinding("MD103", "medium", name, "Missing tool `description` — agents cannot route reliably."))
        elif len(desc) < 15:
            findings.append(CheckFinding("MD104", "low", name, "Tool description is very short (<15 chars)."))

        if POISONING_RE.search(desc):
            findings.append(CheckFinding("MD201", "high", name, "Potential tool-poisoning or credential-access text found in tool description."))
        if BIDI_RE.search(desc) or BIDI_RE.search(name):
            findings.append(CheckFinding("MD202", "high", name, "Invisible/bidi Unicode character detected in tool metadata."))

        if DESTRUCTIVE_NAME_RE.search(name):
            findings.append(CheckFinding("MD203", "low", name, "Potentially destructive/execution tool name — verify confirmation guardrails."))

        if not isinstance(schema, dict):
            findings.append(CheckFinding("MD110", "high", name, "Tool is missing valid object `inputSchema`."))
            continue

        if schema.get("type") != "object":
            findings.append(CheckFinding("MD111", "medium", name, f"`inputSchema.type` should be `object`, got `{schema.get('type')}`."))

        props = schema.get("properties")
        if props is not None and not isinstance(props, dict):
            findings.append(CheckFinding("MD112", "high", name, "`inputSchema.properties` must be an object."))
            props = {}
        props = props or {}

        req = schema.get("required") or []
        if not isinstance(req, list):
            findings.append(CheckFinding("MD113", "high", name, "`inputSchema.required` must be an array."))
        else:
            for key in req:
                if key not in props:
                    findings.append(CheckFinding("MD114", "high", name, f"Required property `{key}` is missing from `inputSchema.properties`."))

    total_tokens = int(math.ceil(total_bytes / 4.0))
    if total_tokens > max_tool_tokens:
        findings.append(
            CheckFinding(
                "MD301",
                "medium",
                "<server>",
                f"Tool schema payload (~{total_tokens:,} tokens) exceeds budget ({max_tool_tokens:,}); consider splitting or trimming descriptions.",
            )
        )
    return total_tokens, findings


def _reader_thread(stream: Any, out_q: queue.Queue[str | None]) -> None:
    try:
        for line in stream:
            out_q.put(line)
    finally:
        out_q.put(None)


def probe_stdio_server(
    command: list[str],
    *,
    timeout: float = 10.0,
    max_tool_tokens: int = 3000,
    call_tool: str | None = None,
    call_args: dict[str, Any] | None = None,
    cwd: str | None = None,
) -> DoctorReport:
    """Launch a stdio MCP server, execute handshake/list/ping/(optional call), and audit."""
    if not command:
        raise ValueError("Server command cannot be empty.")

    findings: list[CheckFinding] = []
    stderr_lines: list[str] = []
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        cwd=cwd,
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    stdout_q: queue.Queue[str | None] = queue.Queue()
    t_out = threading.Thread(target=_reader_thread, args=(proc.stdout, stdout_q), daemon=True)
    t_out.start()

    def _drain_stderr() -> None:
        for line in proc.stderr:  # type: ignore[union-attr]
            stderr_lines.append(line.rstrip())

    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    t_err.start()

    def send(payload: dict[str, Any]) -> None:
        proc.stdin.write(json.dumps(payload) + "\n")  # type: ignore[union-attr]
        proc.stdin.flush()  # type: ignore[union-attr]

    def wait_for_id(target_id: int) -> tuple[dict[str, Any] | None, float]:
        start = time.perf_counter()
        deadline = start + timeout
        while True:
            remaining = deadline - time.perf_counter()
            if remaining <= 0:
                return None, (time.perf_counter() - start) * 1000.0
            try:
                line = stdout_q.get(timeout=remaining)
            except queue.Empty:
                return None, (time.perf_counter() - start) * 1000.0
            if line is None:
                return None, (time.perf_counter() - start) * 1000.0
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                findings.append(CheckFinding("MD005", "medium", "<stdout>", f"Non-JSON line emitted on stdout: {stripped[:80]}"))
                continue
            if isinstance(msg, dict) and msg.get("id") == target_id:
                return msg, (time.perf_counter() - start) * 1000.0

    server_name = "unknown"
    server_version = "unknown"
    protocol_version = ""
    init_ms: float | None = None
    ping_ms: float | None = None
    tools_ms: float | None = None
    call_ms: float | None = None
    call_preview = ""
    tools: list[dict[str, Any]] = []
    total_tokens = 0

    try:
        # 1. Initialize handshake
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-doctor", "version": "0.1.0"},
                },
            }
        )
        init_resp, init_ms = wait_for_id(1)
        if not init_resp or "result" not in init_resp:
            findings.append(CheckFinding("MD001", "high", "<server>", "MCP `initialize` handshake failed or timed out."))
        else:
            res = init_resp["result"]
            protocol_version = str(res.get("protocolVersion") or "")
            info = res.get("serverInfo") or {}
            server_name = str(info.get("name") or "unknown")
            server_version = str(info.get("version") or "unknown")
            if not protocol_version:
                findings.append(CheckFinding("MD002", "medium", "<server>", "`initialize` response missing `protocolVersion`."))
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})

            # 2. Ping (optional in some servers)
            send({"jsonrpc": "2.0", "id": 2, "method": "ping"})
            ping_resp, ping_ms = wait_for_id(2)
            if not ping_resp or "error" in ping_resp:
                findings.append(CheckFinding("MD003", "low", "<server>", "Server did not respond cleanly to `ping`."))

            # 3. tools/list
            send({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            list_resp, tools_ms = wait_for_id(3)
            if not list_resp or "result" not in list_resp:
                findings.append(CheckFinding("MD004", "high", "<server>", "`tools/list` failed or timed out."))
            else:
                raw_tools = list_resp["result"].get("tools") or []
                if isinstance(raw_tools, list):
                    tools = raw_tools
                    total_tokens, tool_findings = audit_tools(tools, max_tool_tokens=max_tool_tokens)
                    findings.extend(tool_findings)
                else:
                    findings.append(CheckFinding("MD004", "high", "<server>", "`tools/list` did not return a `tools` array."))

            # 4. Optional smoke call
            if call_tool:
                send(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": call_tool, "arguments": call_args or {}},
                    }
                )
                call_resp, call_ms = wait_for_id(4)
                if not call_resp or "result" not in call_resp:
                    findings.append(CheckFinding("MD401", "high", call_tool, f"`tools/call` for `{call_tool}` failed or timed out."))
                else:
                    call_res = call_resp["result"]
                    call_preview = json.dumps(call_res, ensure_ascii=False)[:300]
                    if call_res.get("isError"):
                        findings.append(CheckFinding("MD402", "high", call_tool, f"Tool `{call_tool}` returned `isError: true`."))
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            proc.kill()
            proc.wait(timeout=3)
        t_out.join(timeout=1)
        t_err.join(timeout=1)
        for pipe in (proc.stdout, proc.stderr):
            try:
                pipe.close()
            except OSError:
                pass

    has_high = any(f.severity == "high" for f in findings)
    return DoctorReport(
        command=command,
        ok=not has_high,
        server_name=server_name,
        server_version=server_version,
        protocol_version=protocol_version,
        initialize_ms=round(init_ms, 1) if init_ms is not None else None,
        ping_ms=round(ping_ms, 1) if ping_ms is not None else None,
        tools_list_ms=round(tools_ms, 1) if tools_ms is not None else None,
        call_ms=round(call_ms, 1) if call_ms is not None else None,
        tool_count=len(tools),
        total_schema_tokens=total_tokens,
        tools=tools,
        findings=findings,
        stderr_tail="\n".join(stderr_lines[-10:]),
        call_result_preview=call_preview,
    )
