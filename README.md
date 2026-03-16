# Network Threat Defense Suite

Defense-focused plugin package for Claude Code and Codex.

This repository is a minimal GitHub-ready export. It only keeps the files required to run the plugin runtime, MCP server, and Codex skill.

## Features

- Offline PCAP analysis
- Live capture analysis
- Port-scan, brute-force, DNS anomaly, and ARP interception detection
- Heuristic or OpenAI-compatible semantic triage
- Incident correlation and response playbooks
- Defense posture summary
- Coverage gap summary
- Prioritized hardening plan

## Repository Layout

```text
.
├── .claude-plugin/
├── .mcp.json
├── network_threat_defense/
├── scripts/
├── skills/
├── .gitignore
├── LICENSE
├── README.md
└── requirements.txt
```

## Requirements

- Python 3.10+
- `pip`
- Windows / Linux / macOS

Install dependencies:

```bash
pip install -r requirements.txt
```

## Quick Start

Analyze a PCAP:

```bash
python scripts/run_defense_task.py analyze-pcap --pcap path/to/file.pcap --ai-mode heuristic
```

Start the MCP server:

```bash
python scripts/launch_mcp_server.py
```

Read the latest defense snapshot:

```bash
python scripts/run_defense_task.py latest-posture --section snapshot
```

## MCP Tools

- `analyze_pcap`
- `capture_live`
- `latest_summary`
- `defense_posture`
- `coverage_summary`
- `hardening_plan`
- `defense_snapshot`

## Claude Code

Stage this plugin into the local Claude plugin directory:

```bash
python scripts/install_claude_plugin.py --force
```

Then run Claude Code with:

```bash
cc --plugin-dir %USERPROFILE%\\.claude\\plugins\\local\\network-threat-defense-suite
```

Or install from the staged local path inside Claude Code:

```text
/plugin install network-threat-defense-suite@C:\Users\<you>\.claude\plugins\local\network-threat-defense-suite
```

## Codex

Install the bundled skill:

```bash
python scripts/install_codex_skill.py --force
```

Then trigger:

```text
$network-threat-defense
```

## Optional LLM Triage

If you want OpenAI-compatible semantic triage:

```bash
set THREAT_AI_MODE=auto
set THREAT_AI_API_KEY=your_key_here
set THREAT_AI_BASE_URL=https://api.openai.com/v1
set THREAT_AI_MODEL=gpt-4.1-mini
```

## Upload To GitHub

This folder is already prepared as a minimal public repository.

Recommended repository name:

```text
network-threat-defense-suite
```

Suggested steps:

1. Create a new GitHub repository.
2. Upload the contents of this folder.
3. Push with Git or drag-and-drop upload through the GitHub web UI.

If you use Git locally:

```bash
git init
git branch -M main
git add .
git commit -m "Initial commit"
git remote add origin https://github.com/<your-username>/network-threat-defense-suite.git
git push -u origin main
```

## Notes

- This export intentionally excludes `data/`, `tests/`, cache files, and local run artifacts.
- Runtime data directories are created automatically when the tool runs.
- Live capture may require elevated permissions depending on your OS.
