"""Markdown (EN/ZH), JSON, and JUnit XML report renderers for mcp-doctor."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from .probe import DoctorReport


def _norm_lang(lang: str) -> str:
    return "zh" if (lang or "en").strip().lower().startswith("zh") else "en"


def render_json(report: DoctorReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def render_junit(report: DoctorReport) -> str:
    """Render CI-friendly JUnit XML."""
    suite = ET.Element(
        "testsuite",
        name=f"mcp-doctor:{report.server_name}",
        tests=str(max(1, 1 + len(report.findings))),
        failures=str(sum(1 for f in report.findings if f.severity == "high")),
    )
    handshake = ET.SubElement(suite, "testcase", name="mcp_initialize_and_list", time=f"{((report.initialize_ms or 0) + (report.tools_list_ms or 0)) / 1000.0:.3f}")
    if not report.ok and not report.tool_count and not report.protocol_version:
        fail = ET.SubElement(handshake, "failure", message="MCP handshake failed")
        fail.text = report.stderr_tail or "See findings."

    for f in report.findings:
        case = ET.SubElement(suite, "testcase", name=f"{f.code}:{f.tool}")
        if f.severity == "high":
            fail = ET.SubElement(case, "failure", message=f.message)
            fail.text = f"[{f.severity}] {f.code} ({f.tool}): {f.message}"
        elif f.severity == "medium":
            ET.SubElement(case, "system-out").text = f"[WARN] {f.code} ({f.tool}): {f.message}"

    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"


def render_markdown(report: DoctorReport, *, lang: str = "en") -> str:
    code = _norm_lang(lang)
    status = "PASS" if report.ok else "FAIL"
    init_s = f"{report.initialize_ms:.1f} ms" if report.initialize_ms is not None else "n/a"
    ping_s = f"{report.ping_ms:.1f} ms" if report.ping_ms is not None else "n/a"
    list_s = f"{report.tools_list_ms:.1f} ms" if report.tools_list_ms is not None else "n/a"

    if code == "zh":
        lines = [
            f"# mcp-doctor 体检报告 · **{status}**",
            "",
            f"- **服务：** `{report.server_name}` `v{report.server_version}`（协议 `{report.protocol_version or 'n/a'}`）",
            f"- **延迟：** `initialize` **{init_s}** · `ping` **{ping_s}** · `tools/list` **{list_s}**",
            f"- **工具与开销：** **{report.tool_count}** 个工具 · Schema 约 **~{report.total_schema_tokens:,} tokens**",
        ]
        if report.call_ms is not None:
            lines.append(f"- **冒烟调用：** `{report.call_ms:.1f} ms`")
        if report.findings:
            lines.extend(["", "## 诊断问题", ""])
            for f in report.findings:
                lines.append(f"- **[{f.severity.upper()}] `{f.code}`** (`{f.tool}`): {f.message}")
        else:
            lines.extend(["", "✅ 未发现 Schema 错误、工具投毒风险或握手异常。"])
        return "\n".join(lines).rstrip() + "\n"

    lines = [
        f"# mcp-doctor Health Report · **{status}**",
        "",
        f"- **Server:** `{report.server_name}` `v{report.server_version}` (protocol `{report.protocol_version or 'n/a'}`)",
        f"- **Latency:** `initialize` **{init_s}** · `ping` **{ping_s}** · `tools/list` **{list_s}**",
        f"- **Tools & Overhead:** **{report.tool_count}** tools · ~**{report.total_schema_tokens:,} tokens** schema payload",
    ]
    if report.call_ms is not None:
        lines.append(f"- **Smoke Call:** `{report.call_ms:.1f} ms`")
    if report.findings:
        lines.extend(["", "## Findings", ""])
        for f in report.findings:
            lines.append(f"- **[{f.severity.upper()}] `{f.code}`** (`{f.tool}`): {f.message}")
    else:
        lines.extend(["", "✅ Clean handshake, valid JSON Schemas, and zero tool-poisoning signals."])
    return "\n".join(lines).rstrip() + "\n"
