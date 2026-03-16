# Workflow

## Primary commands

- Analyze PCAP:

```bash
python scripts/run_defense_task.py analyze-pcap --pcap /path/to/file.pcap --ai-mode heuristic
```

- Capture live traffic:

```bash
python scripts/run_defense_task.py capture-live --interface eth0 --packet-count 200 --timeout 20 --ai-mode heuristic
```

- Read latest posture snapshot:

```bash
python scripts/run_defense_task.py latest-posture --section snapshot
```

## Outputs

- JSON and Markdown artifacts: `data/exports/`
- Uploaded or captured pcaps: `data/uploads/`
- Runtime AI settings: `data/runtime/`

## Defense views

- `posture`: overall posture and priority entities
- `coverage`: observed protocols, monitored surfaces, and blind spots
- `hardening`: prioritized control actions
- `snapshot`: all three together
