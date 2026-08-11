<p align="center">
  <img src=".github/banner.svg" alt="strix_mod — AI pentest ops console" width="100%">
</p>

<div align="center">

### An extended fork of <a href="https://github.com/usestrix/strix">usestrix/strix</a> — the open-source autonomous AI pentesting agent.

<br/>

<a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-39ff9d?style=flat-square&labelColor=0d141d" alt="License"></a>
<img src="https://img.shields.io/badge/Python-3.12%2B-22d3ee?style=flat-square&labelColor=0d141d" alt="Python 3.12+">
<img src="https://img.shields.io/badge/Backends-Claude%20Code%20%C2%B7%20Codex%20%C2%B7%20Local%20LLM-39ff9d?style=flat-square&labelColor=0d141d" alt="Backends">
<img src="https://img.shields.io/badge/Docker-required-22d3ee?style=flat-square&labelColor=0d141d&logo=docker&logoColor=white" alt="Docker required">
<a href="https://github.com/usestrix/strix"><img src="https://img.shields.io/badge/upstream-usestrix%2Fstrix-6b8394?style=flat-square&labelColor=0d141d" alt="Upstream"></a>

</div>

---

> [!NOTE]
> This is a personal fork/mod, not an official Strix release. It builds on the upstream project's sandboxed agent-graph engine and layers on a second execution model — plain CLI-driven backends (Claude Code, Codex, or a fully local LLM), a live ops-console dashboard, a plugin arsenal, compliance-grade reporting, and CI gating. Everything below marked **(mod)** does not exist upstream.

## What this fork adds

Upstream Strix runs its own in-process "graph of agents" against an LLM API. This fork adds a **second, CLI-driven execution model**: instead of Strix calling an LLM API directly, it launches a coding CLI (`claude` or `codex`) *inside the sandbox* and lets that CLI drive the pentest through an MCP tool bridge — or, for a fully offline setup, talks straight to a self-hosted model. Everything else (dashboard, plugins, compliance reporting, CI gating, multi-agent orchestration) is additive on top of that.

| Area | What's there |
|---|---|
| **Backends (mod)** | `claude-code` (Claude Code CLI in-sandbox), `codex` (OpenAI Codex CLI in-sandbox), `local-llm` (Ollama / llama.cpp / vLLM / TabbyAPI — no cloud key, no network egress), plus upstream's original agent-graph engine |
| **Ops console dashboard (mod)** | Streamlit live dashboard — Overview / Findings / Agents / Timeline / Retest — dark "ops console" theme, launches and tails scans, diffs findings against a previous run |
| **Plugin arsenal (mod)** | 20+ auto-discovered plugins across recon (`amass`, `shodan`, `theHarvester`), web (`dalfox`, `feroxbuster`, `kiterunner`), traffic/TLS (`testssl`, `sslyze`, `securityheaders`, `mitmproxy`), cloud (`prowler`, `kube-hunter`), Active Directory (`bloodhound`, `netexec`), exploitation (`metasploit`, `impacket`), and AI red-teaming (prompt injection, RAG poisoning, agent escape, MCP exploitation) |
| **Compliance reporting (mod)** | CVSS 3.1 scoring, SOC2 / ISO27001 control mapping, HTML/PDF/JSON report export (`--report-format`, `--compliance`) |
| **Multi-agent orchestration (mod)** | `Coordinator` delegates to specialist agents (recon / web / cloud / AI red-team) over an async `AgentBus` (in-process, or Redis-backed across hosts), correlating cross-specialist findings into kill chains |
| **Guided planner (mod)** | `--plan`: auto-discovery of the target, a plain-language scope report, targeted clarifying questions, and plugin selection — before a single test runs |
| **Adaptive fuzzing (mod)** | ReAct-driven specialist agents plus a genetic-algorithm payload evolution engine that mutates injection payloads toward higher fitness against live responses |
| **Threat intel (mod)** | Watches CISA KEV + Exploit-DB and triggers an emergency re-scan when something newly-exploited matches the target's detected stack |
| **Knowledge / RAG (mod)** | ChromaDB-backed historical exploit/CVE/cheatsheet context injected into scan prompts (optional, ships with an offline seed corpus) |
| **CI/CD gating (mod)** | Generates GitHub Actions / GitLab CI workflows, posts a severity-gated pass/fail PR/MR comment from a `--report-format json` export |
| **Retest / diffing (mod)** | Compare findings across two runs — new / fixed / persisting — from the CLI or the dashboard |
| **Core pentesting engine** *(upstream)* | HTTP interception proxy (Caido), browser exploitation, sandboxed shell + Python exploit runtime, recon/OSINT, SAST+DAST, real PoC validation |

## Architecture

```mermaid
flowchart LR
    subgraph Host["Host process"]
        CLI["strix CLI"] --> BE{Backend}
        DASH["Ops console\n(Streamlit)"] -.launches / tails.-> CLI
    end

    BE -->|claude-code| SBX1["Sandbox container\nclaude CLI + MCP bridge"]
    BE -->|codex| SBX2["Sandbox container\ncodex CLI + MCP bridge"]
    BE -->|local-llm| SBX3["Sandbox container\nOllama / vLLM / llama.cpp / TabbyAPI"]
    BE -->|agent-graph| SBX4["Sandbox container\nCoordinator + specialists"]

    SBX1 & SBX2 & SBX3 & SBX4 --> TOOLS["terminal_execute · proxy · file I/O\nplugin arsenal (recon/web/cloud/AD/AI-RT)"]
    TOOLS --> REPORT["Report pipeline\nCVSS 3.1 · SOC2/ISO27001 · HTML/PDF/JSON/MD"]
    REPORT --> DASH
```

## Quick Start

**Prerequisites:** Docker (running), and either an LLM API key / coding-CLI subscription, or a self-hosted model for the fully offline `local-llm` backend.

```bash
# Install
curl -sSL https://strix.ai/install | bash

# Configure a provider (or use --backend local-llm for a fully offline run)
export STRIX_LLM="openai/gpt-5.4"
export LLM_API_KEY="your-api-key"

# Run a scan
strix --target https://your-app.com --scan-mode quick
```

```bash
# Same scan, driven by the Codex CLI backend instead of the agent-graph engine
strix --target https://your-app.com --backend codex --scan-mode standard

# Fully offline, against a local Ollama model
strix --target ./app-directory --backend local-llm --model llama3.1:70b

# Guided: discovery -> scope questions -> plugin selection -> scan
strix --target https://your-app.com --plan

# Compliance-mapped export
strix --target https://your-app.com --report-format all --compliance SOC2,ISO27001
```

> [!NOTE]
> First run pulls the sandbox Docker image. Results are saved to `strix_runs/<run-name>`.

### Ops console dashboard

```bash
streamlit run strix/dashboard/app.py
```

Launch scans, tail them live, browse findings by severity, watch the agent graph, and diff a run against a previous one — all from the browser, reading straight off the run directories on disk (`.streamlit/config.toml` ships the dark theme shown in the banner above).

### Local Web Viewer (upstream)

```bash
strix view              # open the most recent run
strix view my-run-name  # ...or a specific one
```

A lightweight, tokened, `127.0.0.1`-only viewer built into the CLI — no separate install, nothing leaves your machine.

## Usage examples

```bash
# Multi-target: source + deployed app
strix -t https://github.com/org/app -t https://your-app.com

# OpenAPI/Postman-driven API testing
strix --target ./openapi.yaml --target https://api.your-app.com

# Focused, grey-box testing
strix --target https://your-app.com --instruction "Authenticated testing, focus on IDOR and business logic. Creds: user:pass"

# Plugin-targeted run
strix --target https://your-app.com --plugin-category traffic --traffic-audit

# Headless, for CI/scripting
strix -n --target https://your-app.com --scan-mode quick

# Diff against a previous run
strix --target https://your-app.com --retest <previous-run-id>
```

### CI/CD

```bash
# Write .github/workflows/strix-security.yml
python -c "from strix.ci.github_action import generate_github_action as g; \
  open('.github/workflows/strix-security.yml','w').write(g())"

# Write a .gitlab-ci.yml job
python -c "from strix.ci.gitlab_ci import generate_gitlab_ci as g; \
  print(g())" >> .gitlab-ci.yml

# Gate the pipeline on a --report-format json export, post a PR/MR summary comment
python -m strix.ci.pr_gating --report strix_runs/<run-name>/reports/report.json --fail-on high
```

## Configuration

```bash
export STRIX_LLM="openai/gpt-5.4"
export LLM_API_KEY="your-api-key"

# Optional
export LLM_API_BASE="your-api-base-url"      # local model, e.g. Ollama/LMStudio
export STRIX_REASONING_EFFORT="high"          # default: high, quick scan: medium
export STRIX_SANDBOX_MEM_LIMIT="4g"           # cap sandbox container memory
export STRIX_SANDBOX_CPUS="1"                 # cap sandbox container CPU (nano_cpus)
```

Saved automatically to `~/.strix/cli-config.json` after the first run.

## Documentation

- [`docs/STRIX_2.0_GUIDE.md`](docs/STRIX_2.0_GUIDE.md) — this fork's added subsystems in depth
- [docs.strix.ai](https://docs.strix.ai) — upstream CLI/skills/CI docs

## Acknowledgements

Built on [usestrix/strix](https://github.com/usestrix/strix), which itself builds on [LiteLLM](https://github.com/BerriAI/litellm), [Caido](https://github.com/caido/caido), [Nuclei](https://github.com/projectdiscovery/nuclei), [Playwright](https://github.com/microsoft/playwright), and [Bubble Tea](https://github.com/charmbracelet/bubbletea).

## License

Apache 2.0, same as upstream — see [LICENSE](LICENSE).

> [!WARNING]
> **Authorized use only.** This tool actively tests the targets you point it at — only run it against systems you own or have explicit, written permission to test, within agreed scope. Unauthorized testing is illegal in most jurisdictions. You are solely responsible for authorization and legal compliance. Provided "as is", no warranty.
