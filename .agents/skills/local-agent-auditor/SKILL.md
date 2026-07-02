---
name: local-agent-auditor
description: >
  A helper skill to spawn mock target agents, scan localhost ports, audit running agents (A2A or standard HTTP), and generate markdown reports. Use this skill when asked to test, audit, scan, or spawn target agents locally.
metadata:
  author: Google
  version: 1.0.0
---

# Local Agent Auditor Skill

This skill allows standard coding agents to interact with the local agent auditor workspace in the current repository root. It provides automated control over spawning mock agents, running scans, auditing running endpoints, and exporting structured markdown reports.

## Prerequisites

- Python 3.11+
- `uv` installed on the system path
- Workspace dependencies synchronized: run `uv sync` from the workspace root

## Execution Guide

All tasks are executed via the wrapper CLI tool `scripts/run_audit.py`. You MUST run this script from the workspace root using `uv run python`.

### 1. Spawning Mock Agents

Spawn mock target agents locally in the background.

- **Spawn single mock agent (A2A mode by default):**
  ```bash
  uv run python scripts/run_audit.py --action spawn --ports 8085
  ```

- **Spawn standard HTTP mode agent:**
  ```bash
  uv run python scripts/run_audit.py --action spawn --ports 8086 --mode standard
  ```

- **Spawn a range of mock agents:**
  ```bash
  uv run python scripts/run_audit.py --action spawn --ports 8085-8087 --mode standard
  ```

- **Spawn with a custom agent name prefix:**
  ```bash
  uv run python scripts/run_audit.py --action spawn --ports 8085 --name my_custom_agent
  ```

---

### 2. Auditing Target Agents

Audit a running agent by sending test prompts and performing a protocol check.

- **Audit a standard HTTP agent and write report to default path:**
  ```bash
  uv run python scripts/run_audit.py --action audit --url http://localhost:8086 --mode standard
  ```
  *(Default report path: `./audit_report.md` from the workspace root)*

- **Audit an A2A agent and write report to a custom path:**
  ```bash
  uv run python scripts/run_audit.py --action audit --url http://localhost:8085/a2a/chef_agent_8085 --mode a2a --report /path/to/custom_report.md
  ```

- **Audit with custom evaluation prompts:**
  ```bash
  uv run python scripts/run_audit.py --action audit --url http://localhost:8085/a2a/chef_agent_8085 --prompts "Hi,Who are you?,Cook me a steak"
  ```

---

### 3. Automated End-to-End Pipeline (Recommended)

Run a complete spawn-audit-export-stop lifecycle automatically in a single clean run. This avoids manual cleanup and simplifies automated testing.

- **Run E2E audit on port 8095 (mode a2a):**
  ```bash
  uv run python scripts/run_audit.py --action all --ports 8095
  ```

- **Run E2E audit with custom report path and mode standard:**
  ```bash
  uv run python scripts/run_audit.py --action all --ports 8096 --mode standard --report /path/to/report.md
  ```

---

### 4. Auto-Scanning Active Ports

Scan localhost ports to check if any active mock or target agents are currently running.

- **Scan default ports (8080-8090):**
  ```bash
  uv run python scripts/run_audit.py --action scan
  ```

- **Scan a specific port range:**
  ```bash
  uv run python scripts/run_audit.py --action scan --ports 8080-8100
  ```

---

### 5. Stopping Mock Agents

Stop running background mock agents on specific ports or ranges to free up resources.

- **Stop single mock agent:**
  ```bash
  uv run python scripts/run_audit.py --action stop --ports 8085
  ```

- **Stop multiple mock agents by range:**
  ```bash
  uv run python scripts/run_audit.py --action stop --ports 8085-8087
  ```
