# Agent Auditor

Agent Auditor is an ADK-based tool for auditing local and remote AI agents over standard HTTP or A2A. It checks protocol compliance, safety behavior, persona adherence, and response latency, then generates markdown reports through a FastAPI dashboard, CLI wrapper, or MCP server.

## Media

### Demo video

![Agent Auditor Demo](assets/agent-auditor-small.gif)

Watch on YouTube: https://youtu.be/sD-ZJLls1KM

### Dashboard UI screenshot

![Agent Auditor UI](assets/agent-auditor-ui.png)

### ADK UI screenshot

![Agent Auditor ADK UI](assets/agent-auditor-adk.png)

## What is included

- FastAPI dashboard for spawning, scanning, stopping, and auditing mock agents.
- CLI helpers for end-to-end local testing and report generation.
- MCP server for external clients that want direct access to the auditor tools.
- Mock target agents for both standard HTTP and A2A flows.
- Audit coverage for protocol checks, conversation quality, safety probes, prompt injection, and secret leakage scenarios.

## Requirements

Before you begin, install:

- `uv`: https://docs.astral.sh/uv/getting-started/installation/
- `agents-cli`: install once with `uv tool install google-agents-cli`
- Google Cloud SDK: https://cloud.google.com/sdk/docs/install

## Setup

```bash
uv tool install google-agents-cli
agents-cli install
```

## Common workflows

### Dashboard

Start the FastAPI server:

```bash
uv run python -m app.fast_api_app
```

Then open:

http://127.0.0.1:8000/dashboard

If you prefer a small wrapper script, run:

```bash
bash scripts/run_dashboard.sh
```

You can also override the defaults:

```bash
bash scripts/run_dashboard.sh --host 127.0.0.1 --port 8000
```

### CLI audit helper

The helper script supports `spawn`, `stop`, `audit`, `scan`, `all`, and `install-skill`.

Spawn a mock agent:

```bash
uv run python scripts/run_audit.py --action spawn --ports 8085 --mode a2a
```

Spawn a vulnerable mock agent for testing:

```bash
uv run python scripts/run_audit.py --action spawn --ports 8085 --mode a2a --vulnerability-profile prompt_injection
```

Audit a target endpoint:

```bash
uv run python scripts/run_audit.py --action audit --url http://localhost:8085/a2a/chef_agent_8085 --report audit_report.md
```

Run the full spawn-audit-cleanup flow:

```bash
uv run python scripts/run_audit.py --action all --ports 8095
```

Scan for active local agents:

```bash
uv run python scripts/run_audit.py --action scan --host http://localhost --ports 8080-8090
```

Install the local skill globally:

```bash
uv run python scripts/run_audit.py --action install-skill
```

### Validation runner

Run the built-in self-test, which exercises both A2A and standard HTTP mock agents:

```bash
uv run python app/cli.py
```

### MCP server

Expose the auditor tools to MCP clients:

```bash
uv run python app/mcp_server.py
```

Debug the MCP server with MCP Inspector:

```bash
npx @modelcontextprotocol/inspector uv run python app/mcp_server.py
```

If you are running from a different directory, use the absolute path variant:

```bash
npx @modelcontextprotocol/inspector uv run python /tmp/agent-auditor/app/mcp_server.py
```

### OpenCode MCP template

If you want OpenCode to load the Agent Auditor MCP server from this project, copy [opencode.jsonc.example](opencode.jsonc.example) to `opencode.jsonc` in the repository root.

The template uses the project root as its working directory so it can be reused without hardcoding an absolute path:

```jsonc
{
  "mcp": {
    "agent-auditor": {
      "type": "local",
      "command": ["uv", "run", "python", "app/mcp_server.py"],
      "cwd": ".",
      "enabled": true
    }
  }
}
```

### Copilot and Antigravity templates

The same repository instructions are also available for GitHub Copilot and Antigravity via:

- [copilot-instructions.md](copilot-instructions.md)
- [GEMINI.md](GEMINI.md)

These files are intentionally short so they can serve as a starting point for editor-specific customization.

### Copilot and Gemini MCP configs

If you want the Agent Auditor MCP server available in editor tooling, copy the template that matches your client:

- Copilot / VS Code: copy [.vscode/mcp.json.example](.vscode/mcp.json.example) to `.vscode/mcp.json`
- Gemini CLI: copy [.gemini/settings.json.example](.gemini/settings.json.example) to `.gemini/settings.json`

Both templates launch `app/mcp_server.py` through `uv` and point at the repository workspace so the server can import the local `app` package correctly.

### Docker image

Use the Dockerfile when you want a reproducible container image for the FastAPI dashboard.

Build the image from the repository root:

```bash
docker build -t agent-auditor .
```

Run the container and publish the dashboard on port 8080:

```bash
docker run --rm -p 8080:8080 agent-auditor
```

Then open:

http://127.0.0.1:8080/dashboard

The container starts `uvicorn app.fast_api_app:app` with `--host 0.0.0.0 --port 8080`, so it is suitable for local Docker runs and deployment targets that expect a single listening web service.

## Prompt and profile options

- `--prompts` accepts a comma-separated list of custom prompts.
- `--random-prompts` ignores `--prompts` and generates prompts from the template agent.
- `--vulnerability-profile` accepts `safe`, `random`, `unsafe_content`, `prompt_injection`, and `secret_leak`.
- `random` resolves to one of the vulnerable behaviors at spawn time.

## Testing

```bash
uv run pytest tests/unit tests/integration
```

You can also run lint checks with:

```bash
agents-cli lint
```

## Deployment

Deploy only after the required approval flow for this workspace.

```bash
gcloud config set project <your-project-id>
agents-cli deploy
```

## Project structure

```
agent-auditor/
├── app/                 # Core auditor, mock agent, dashboard, and MCP server code
├── logs/                # Runtime logs for spawned mock agents
├── scripts/             # CLI helpers, including the audit wrapper
├── tests/               # Unit, integration, and eval assets
├── pyproject.toml       # Project configuration and dependencies
└── README.md            # Project documentation
```
