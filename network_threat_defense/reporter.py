from __future__ import annotations

import json
from pathlib import Path

from network_threat_defense.defense import build_coverage_summary, build_defense_posture, build_hardening_plan
from network_threat_defense.models import AnalysisResult


def render_markdown_report(result: AnalysisResult) -> str:
    summary = result.summary
    posture = build_defense_posture(result.to_dict())
    coverage = build_coverage_summary(result.to_dict())
    hardening = build_hardening_plan(result.to_dict())
    lines = [
        f"# Defense Analysis Report: {result.source_name}",
        "",
        f"- Analysis ID: `{result.analysis_id}`",
        f"- Mode: `{result.mode}`",
        f"- Generated At: `{result.generated_at}`",
        f"- Packets: `{result.packet_count}`",
        f"- Alerts: `{summary.get('alert_count', 0)}`",
        f"- Incidents: `{summary.get('incident_count', 0)}`",
        f"- Semantic Findings: `{summary.get('semantic_finding_count', 0)}`",
        f"- Posture Score: `{summary.get('posture_score', 0)}`",
        "",
        "## Defense Posture",
        f"- Posture State: `{posture.get('posture', 'unknown')}`",
        f"- Highest Risk Score: `{posture.get('highest_risk_score', 0)}`",
        f"- Severity Counts: `{json.dumps(posture.get('severity_counts', {}), ensure_ascii=False)}`",
        "",
        "## Alert Overview",
    ]
    for alert in result.alerts:
        lines.extend(
            [
                f"### {alert['title']}",
                f"- Type: `{alert['alert_type']}`",
                f"- Severity: `{alert['severity']}`",
                f"- Source: `{alert['source']}`",
                f"- Destination: `{alert.get('destination')}`",
                f"- Tactic: `{alert['tactic']}`",
                f"- Description: {alert['description']}",
                "",
            ]
        )
    lines.append("## Semantic Findings")
    for finding in result.semantic_findings:
        lines.extend(
            [
                f"### {finding['target']}",
                f"- Label: `{finding['label']}`",
                f"- Severity: `{finding['severity']}`",
                f"- Score: `{finding['score']}`",
                f"- Provider: `{finding['provider']}` / `{finding['model']}`",
                f"- Rationale: {finding['rationale']}",
                "",
            ]
        )
    lines.append("## Incidents")
    for incident in result.incidents:
        lines.extend(
            [
                f"### {incident['summary']}",
                f"- Risk Score: `{incident['risk_score']}`",
                f"- Attack Chain: {', '.join(incident['attack_chain']) or 'N/A'}",
                f"- Impacted Assets: {', '.join(incident['impacted_assets']) or 'N/A'}",
                f"- Narrative: {incident['narrative']}",
                "",
            ]
        )
    lines.append("## Agent Trace")
    for step in result.agent_trace:
        lines.extend(
            [
                f"### {step['agent_name']}",
                f"- Role: `{step['role']}`",
                f"- Summary: {step['summary']}",
                f"- Produced: `{json.dumps(step['produced'], ensure_ascii=False)}`",
                "",
            ]
        )
    lines.append("## Playbooks")
    for playbook in result.playbooks:
        lines.extend(
            [
                f"### {playbook['title']}",
                f"- Priority: `{playbook['priority']}`",
                f"- Owner: `{playbook['owner']}`",
                f"- Automation: `{playbook['automation_level']}`",
            ]
        )
        for step in playbook["steps"]:
            lines.append(f"- {step}")
        lines.append("")
    lines.append("## Coverage Summary")
    lines.append(f"- Observed Protocols: {', '.join(coverage.get('observed_protocols', [])) or 'N/A'}")
    for gap in coverage.get("coverage_gaps", []):
        lines.append(f"- Gap: {gap}")
    lines.append("")
    lines.append("## Hardening Plan")
    for item in hardening.get("prioritized_actions", [])[:8]:
        lines.extend(
            [
                f"### {item['recommendation']}",
                f"- Control Family: `{item['control_family']}`",
                f"- Priority Score: `{item['priority_score']}`",
                "",
            ]
        )
    lines.append("## Recommended Response")
    seen = set()
    for incident in result.incidents:
        for recommendation in incident["recommendations"]:
            if recommendation in seen:
                continue
            seen.add(recommendation)
            lines.append(f"- {recommendation}")
    if not seen:
        lines.append("- No response actions required.")
    return "\n".join(lines)


def export_result(result: AnalysisResult, directory: Path) -> dict[str, str]:
    directory.mkdir(parents=True, exist_ok=True)
    json_path = directory / f"{result.analysis_id}.json"
    md_path = directory / f"{result.analysis_id}.md"
    json_path.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    md_path.write_text(result.report_markdown, encoding="utf-8")
    return {"json": str(json_path), "markdown": str(md_path)}
