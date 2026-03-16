from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from network_threat_defense.detectors import severity_to_score
from network_threat_defense.models import Alert, Incident, SemanticFinding


TACTIC_STAGE = {
    "Reconnaissance": "Reconnaissance",
    "Discovery": "Discovery",
    "Credential Access": "Credential Access",
    "Command and Control": "Command and Control",
    "Adversary-in-the-Middle": "Lateral/Interception",
    "Defense Evasion": "Defense Evasion",
    "Impact": "Impact",
}


def correlate_alerts(alerts: list[Alert]) -> list[Incident]:
    grouped: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        entity = alert.source or "unknown"
        grouped[entity].append(alert)

    incidents: list[Incident] = []
    for entity, items in grouped.items():
        items.sort(key=lambda alert: alert.start_time)
        risk_score = min(
            100,
            sum(severity_to_score(alert.severity) for alert in items) // max(len(items), 1) + 10 * len(items),
        )
        if risk_score >= 85:
            severity = "critical"
        elif risk_score >= 70:
            severity = "high"
        elif risk_score >= 45:
            severity = "medium"
        else:
            severity = "low"

        stages = []
        for alert in items:
            stage = TACTIC_STAGE.get(alert.tactic, alert.tactic)
            if stage not in stages:
                stages.append(stage)

        impacted_assets = sorted({alert.destination for alert in items if alert.destination})
        recommendations = []
        for alert in items:
            for recommendation in alert.recommendations:
                if recommendation not in recommendations:
                    recommendations.append(recommendation)

        timeline = [
            {
                "timestamp": datetime.utcfromtimestamp(alert.start_time).isoformat(),
                "alert_type": alert.alert_type,
                "title": alert.title,
                "severity": alert.severity,
            }
            for alert in items
        ]
        narrative = (
            f"Entity {entity} triggered {len(items)} correlated alerts spanning "
            f"{', '.join(stages)}. The combined evidence suggests an attack path "
            f"from initial discovery toward higher-impact actions."
        )
        incidents.append(
            Incident(
                incident_id=f"incident-{abs(hash(entity))}",
                summary=f"{entity} generated {len(items)} correlated threat signals",
                primary_entity=entity,
                severity=severity,
                risk_score=risk_score,
                attack_chain=stages,
                alerts=[alert.alert_id for alert in items],
                impacted_assets=impacted_assets,
                recommendations=recommendations,
                timeline=timeline,
                narrative=narrative,
            )
        )
    incidents.sort(key=lambda item: item.risk_score, reverse=True)
    return incidents


def build_attack_graph(
    alerts: list[Alert],
    incidents: list[Incident],
    semantic_findings: list[SemanticFinding],
) -> dict:
    nodes = []
    edges = []
    seen_nodes = set()

    def add_node(node_id: str, label: str, node_type: str, risk: int = 0) -> None:
        if node_id in seen_nodes:
            return
        seen_nodes.add(node_id)
        nodes.append(
            {
                "id": node_id,
                "label": label,
                "type": node_type,
                "risk": risk,
            }
        )

    for incident in incidents:
        add_node(incident.incident_id, incident.summary, "incident", incident.risk_score)
        add_node(f"entity:{incident.primary_entity}", incident.primary_entity, "entity", incident.risk_score)
        edges.append(
            {
                "source": f"entity:{incident.primary_entity}",
                "target": incident.incident_id,
                "relation": "triggers",
            }
        )
        for stage in incident.attack_chain:
            stage_id = f"stage:{stage}"
            add_node(stage_id, stage, "stage", incident.risk_score)
            edges.append(
                {
                    "source": incident.incident_id,
                    "target": stage_id,
                    "relation": "progresses_to",
                }
            )
        for asset in incident.impacted_assets:
            asset_id = f"asset:{asset}"
            add_node(asset_id, asset, "asset", incident.risk_score)
            edges.append(
                {
                    "source": incident.incident_id,
                    "target": asset_id,
                    "relation": "impacts",
                }
            )

    for alert in alerts:
        alert_id = f"alert:{alert.alert_id}"
        add_node(alert_id, alert.title, "alert", severity_to_score(alert.severity))
        source_id = f"entity:{alert.source}"
        add_node(source_id, alert.source, "entity", severity_to_score(alert.severity))
        edges.append({"source": source_id, "target": alert_id, "relation": "emits"})
        if alert.destination:
            target_id = f"asset:{alert.destination}"
            add_node(target_id, alert.destination, "asset", severity_to_score(alert.severity))
            edges.append({"source": alert_id, "target": target_id, "relation": "targets"})

    for finding in semantic_findings:
        finding_id = f"semantic:{finding.finding_id}"
        add_node(finding_id, finding.label, "semantic", int(finding.score * 100))
        target_id = f"candidate:{finding.candidate_id}"
        add_node(target_id, finding.target, "candidate", int(finding.score * 100))
        edges.append({"source": target_id, "target": finding_id, "relation": "interpreted_as"})

    return {"nodes": nodes, "edges": edges}


def build_summary(
    packet_count: int,
    flows: list[dict],
    alerts: list[Alert],
    incidents: list[Incident],
    semantic_findings: list[SemanticFinding],
    agent_trace: list[dict],
    candidates: list[dict],
) -> dict:
    protocol_breakdown: dict[str, int] = defaultdict(int)
    for flow in flows:
        for protocol in flow.get("application_protocols", []):
            protocol_breakdown[protocol] += flow.get("packet_count", 0)
    if incidents:
        posture_score = max(0, 100 - round(sum(item.risk_score for item in incidents) / len(incidents)))
    elif alerts:
        posture_score = max(0, 100 - round(sum(severity_to_score(alert.severity) for alert in alerts) / len(alerts)))
    else:
        posture_score = 92
    return {
        "packet_count": packet_count,
        "flow_count": len(flows),
        "alert_count": len(alerts),
        "incident_count": len(incidents),
        "semantic_finding_count": len(semantic_findings),
        "candidate_count": len(candidates),
        "agent_count": len(agent_trace),
        "posture_score": posture_score,
        "protocol_breakdown": dict(sorted(protocol_breakdown.items())),
        "top_alerts": [alert.title for alert in alerts[:5]],
    }
