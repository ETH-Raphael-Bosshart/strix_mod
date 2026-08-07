---
name: strix-claude-code-native
description: Run a Strix penetration test using the local Claude Code CLI as the native agent engine, with no LLM API key.
license: Apache-2.0
metadata:
  author: usestrix
  homepage: https://docs.strix.ai
---

# Strix Claude Code Native Backend

Run Strix with Claude Code as the pentesting engine instead of Strix's normal
LLM-API multi-agent engine. No `STRIX_LLM` / provider API key is needed —
Claude Code authenticates with its own existing CLI login.

## How it works

The `claude` CLI runs *inside* the same isolated Docker sandbox Strix's
normal engine uses (as the sandbox's non-root `pentester` user, never on the
host and never as root — `claude` refuses `--dangerously-skip-permissions`
as root by design). It talks to Strix's tools (shell, file access, HTTP
proxy, vulnerability reporting) over an MCP server that Strix runs on the
host, reachable only from the sandbox container's network, not the public
internet. All agent actions stay inside the sandbox's blast radius, same as
every other Strix backend.

## Prerequisites

- Docker running
- Claude CLI installed and logged in on the host: `npm install -g @anthropic-ai/claude-code && claude login`

The first scan with this backend builds a local derived sandbox image
(`strix-sandbox-claude-code:local`, stock Strix sandbox + `claude` CLI) —
one-time cost, cached after that.

## Usage

```bash
# Deep scan (default)
strix --backend claude-code -t https://target.com

# Quick CI-style scan
strix --backend claude-code -t https://target.com --scan-mode quick

# Whitebox: local source
strix --backend claude-code -t ./src

# Whitebox + blackbox together
strix --backend claude-code -t ./src -t https://staging.example.com

# Custom instructions
strix --backend claude-code -t https://target.com --instruction "Focus on OAuth bypass"
strix --backend claude-code -t https://target.com --instruction-file ./instructions.txt

# Non-interactive (CI / scripted; also implied automatically when stdin isn't a tty)
strix --backend claude-code -t https://target.com -n
```

Report is written to `strix_runs/<run_name>/report.md`.

## Limitations vs. the default `agent-graph` backend

- `--max-budget-usd` / `--max-turns` don't apply — Claude Code's own CLI
  drives the agentic loop, not Strix's LLM-cost accounting.
- `--resume` is not supported for `claude-code` runs.
- Findings are written to a flat markdown report, not Strix's structured
  `ReportState` used for the TUI / live dashboard.
