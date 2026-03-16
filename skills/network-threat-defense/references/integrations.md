# Integrations

## Claude Code

- Plugin manifest: `.claude-plugin/plugin.json`
- MCP config: `.mcp.json`
- Local staging helper:

```bash
python scripts/install_claude_plugin.py --force
```

- Local testing:

```bash
cc --plugin-dir /path/to/network-threat-defense-suite
```

## Codex

- Skill path: `skills/network-threat-defense/`
- Installation helper:

```bash
python scripts/install_codex_skill.py --force
```

## MCP tools

- `analyze_pcap`
- `capture_live`
- `latest_summary`
- `defense_posture`
- `coverage_summary`
- `hardening_plan`
- `defense_snapshot`
