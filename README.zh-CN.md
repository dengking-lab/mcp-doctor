<div align="center">

# mcp-doctor

**零依赖的 stdio MCP Server 健康体检、延迟测速、JSON Schema 校验、Token 开销估算与工具投毒（Tool-Poisoning）审计工具。**

[English](README.md) · **简体中文** · [浏览器端 Schema 体检台](https://dengking-lab.github.io/mcp-doctor/?lang=zh)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab.svg)](pyproject.toml)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-16a34a.svg)](#快速开始)

</div>

---

MCP Server 上线前最常踩的坑：握手超时、stdout 混入日志、必填参数未在 `properties` 里声明、tool schema 过大白白烧光上下文 Token，以及**藏在工具描述里的提示词投毒注入**。

`mcp-doctor` 一条命令拉起并体检任意 stdio MCP Server，输出 Markdown、JSON 或可直接接入 CI 的 JUnit XML。

## 快速开始

```bash
git clone https://github.com/dengking-lab/mcp-doctor.git
cd mcp-doctor

# 实测体检任意 stdio MCP Server
python3 -m mcp_doctor check --lang zh -- python3 -m oss_radar mcp

# 导出 JUnit XML 接入 CI
python3 -m mcp_doctor check --format junit -o mcp-report.xml -- python3 -m my_server mcp

# 静态审计保存的 tools/list JSON
python3 -m mcp_doctor schema tools.json --lang zh

# 一键生成 GitHub Actions 工作流 YAML
python3 -m mcp_doctor init-ci --cmd "python3 -m my_server mcp"
```

## 测试与开源三件套

```bash
python3 -m unittest discover -s tests -v
```

所属零依赖 **Agent 可靠性三件套**：
- [oss-radar](https://github.com/dengking-lab/oss-radar) — 过滤刷星假热榜、从真实 Issue 挖掘机会
- [skill-guard](https://github.com/dengking-lab/skill-guard) — 审计与转换 `SKILL.md` / `AGENTS.md` / `.mdc`
- [mcp-doctor](https://github.com/dengking-lab/mcp-doctor) — MCP Server 健康体检、测速与工具投毒检测

协议：[MIT](LICENSE)
