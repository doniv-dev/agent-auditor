# Agent Auditor

This repository audits local and remote AI agents over standard HTTP or A2A. Keep changes focused on the requested behavior, preserve existing model settings, and prefer the smallest workable edit.

## Working rules

- Use `uv` for local Python commands.
- Do not change configured models unless explicitly requested.
- Treat deployment as opt-in and require explicit user approval.
- Prefer repository-root-relative paths in examples when possible.

## Useful commands

- `uv run pytest tests/unit tests/integration`
- `agents-cli lint`
- `uv run python scripts/run_audit.py --action all --ports 8095`