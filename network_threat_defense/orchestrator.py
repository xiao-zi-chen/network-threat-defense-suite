from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address
from typing import Any

from network_threat_defense.analyzer import build_attack_graph, build_summary, correlate_alerts
from network_threat_defense.config import COMMON_APPLICATION_PROTOCOLS
from network_threat_defense.detectors import detect_rule_based, detect_statistical_anomalies
from network_threat_defense.llm import SemanticTriageEngine, semantic_findings_to_alerts
from network_threat_defense.models import AgentTraceEntry, Alert, Incident, PacketRecord, PlaybookAction, SemanticFinding


def _utc_now() -> str:
    return datetime.utcnow().isoformat()


def _looks_external(value: str | None) -> bool:
    if not value:
        return False
    try:
        return not ip_address(value).is_private
    except ValueError:
        return False


@dataclass
class AgentContext:
    records: list[PacketRecord]
    flows: list[dict[str, Any]]
    analysis_id: str
    mode: str
    source_name: str
    ai_mode: str = "auto"
    entities: list[dict[str, Any]] = field(default_factory=list)
    candidates: list[dict[str, Any]] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    semantic_findings: list[SemanticFinding] = field(default_factory=list)
    incidents: list[Incident] = field(default_factory=list)
    playbooks: list[PlaybookAction] = field(default_factory=list)
    attack_graph: dict[str, Any] = field(default_factory=lambda: {"nodes": [], "edges": []})
    summary: dict[str, Any] = field(default_factory=dict)


class EventBus:
    def __init__(self) -> None:
        self.entries: list[AgentTraceEntry] = []

    def record(
        self,
        agent_name: str,
        role: str,
        summary: str,
        produced: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        status: str = "completed",
    ) -> None:
        started_at = _utc_now()
        completed_at = _utc_now()
        self.entries.append(
            AgentTraceEntry(
                step_id=f"{agent_name.lower().replace(' ', '-')}-{len(self.entries) + 1}",
                agent_name=agent_name,
                role=role,
                status=status,
                started_at=started_at,
                completed_at=completed_at,
                summary=summary,
                produced=produced or {},
                metadata=metadata or {},
            )
        )


class SensorAgent:
    name = "Sensor Agent"
    role = "Entity graphing and unknown traffic discovery"

    def run(self, context: AgentContext, bus: EventBus) -> None:
        entity_stats: dict[str, dict[str, Any]] = {}
        for record in context.records:
            entity = record.src_ip or record.src_mac or "unknown"
            stats = entity_stats.setdefault(
                entity,
                {
                    "entity": entity,
                    "packet_count": 0,
                    "protocols": set(),
                    "targets": set(),
                    "avg_entropy_total": 0.0,
                },
            )
            stats["packet_count"] += 1
            if record.application_protocol:
                stats["protocols"].add(record.application_protocol)
            if record.dst_ip or record.dst_mac:
                stats["targets"].add(record.dst_ip or record.dst_mac)
            stats["avg_entropy_total"] += record.payload_entropy

        entities = []
        for stats in entity_stats.values():
            packet_count = max(1, stats["packet_count"])
            entities.append(
                {
                    "entity": stats["entity"],
                    "packet_count": stats["packet_count"],
                    "protocols": sorted(stats["protocols"]),
                    "target_count": len(stats["targets"]),
                    "avg_payload_entropy": round(stats["avg_entropy_total"] / packet_count, 3),
                }
            )
        entities.sort(key=lambda item: item["packet_count"], reverse=True)
        context.entities = entities

        candidates = []
        for index, flow in enumerate(context.flows):
            reasons = []
            features = flow.get("payload_features", {})
            protocols = set(flow.get("application_protocols", []))
            if features.get("avg_entropy", 0) >= 4.2:
                reasons.append("High entropy payload suggests packed, encrypted, or tunneled content")
            if flow.get("packet_count", 0) >= 5 and flow.get("inter_arrival", {}).get("avg", 0) and flow.get("inter_arrival", {}).get("avg", 0) <= 5 and features.get("avg_payload_size", 999) <= 220:
                reasons.append("Periodic low-volume heartbeat pattern was observed")
            if protocols and not protocols.issubset(COMMON_APPLICATION_PROTOCOLS):
                reasons.append("Unknown protocol mix diverges from the common application baseline")
            if _looks_external(flow.get("dst_ip")):
                reasons.append("External-looking destination was contacted")

            suspicion_score = 0.25
            suspicion_score += 0.12 * len(reasons)
            suspicion_score += min(0.25, features.get("avg_entropy", 0) / 20)
            is_plain_arp = protocols == {"ARP"} and features.get("avg_payload_size", 0) == 0
            strong_signal = any(
                phrase in " ".join(reasons).lower()
                for phrase in ("high entropy", "external-looking", "unknown protocol mix")
            )
            if reasons and not (is_plain_arp and not strong_signal) and suspicion_score >= 0.4:
                candidates.append(
                    {
                        "candidate_id": f"candidate-{index + 1}",
                        "target": flow.get("flow_key"),
                        "target_entity": flow.get("src_ip") or "unknown",
                        "suspicion_score": round(min(0.95, suspicion_score), 2),
                        "start_time": flow.get("start_time", 0.0),
                        "end_time": flow.get("end_time", 0.0),
                        "reasons": reasons,
                        "features": {
                            "packet_count": flow.get("packet_count"),
                            "byte_count": flow.get("byte_count"),
                            "avg_entropy": features.get("avg_entropy"),
                            "avg_ascii_ratio": features.get("avg_ascii_ratio"),
                            "avg_payload_size": features.get("avg_payload_size"),
                            "inter_arrival_avg": flow.get("inter_arrival", {}).get("avg"),
                            "protocols": sorted(protocols),
                        },
                    }
                )
        candidates.sort(key=lambda item: item["suspicion_score"], reverse=True)
        context.candidates = candidates

        bus.record(
            self.name,
            self.role,
            "Mapped active entities and discovered suspicious unknown traffic candidates.",
            produced={"entities": len(entities), "candidates": len(candidates)},
        )


class RuleHunterAgent:
    name = "Rule Hunter"
    role = "Signature and protocol rule detection"

    def run(self, context: AgentContext, bus: EventBus) -> None:
        alerts = detect_rule_based(context.records)
        context.alerts.extend(alerts)
        bus.record(
            self.name,
            self.role,
            "Executed rule-based threat hunting across known attack patterns.",
            produced={"alerts": len(alerts)},
        )


class BaselineAgent:
    name = "Baseline Agent"
    role = "Statistical anomaly detection"

    def run(self, context: AgentContext, bus: EventBus) -> None:
        alerts = detect_statistical_anomalies(context.records)
        context.alerts.extend(alerts)
        bus.record(
            self.name,
            self.role,
            "Scored burst and heartbeat anomalies against capture-local baselines.",
            produced={"alerts": len(alerts)},
        )


class SemanticAgent:
    name = "Semantic Agent"
    role = "AI semantic triage of unknown traffic"

    def run(self, context: AgentContext, bus: EventBus) -> None:
        triage = SemanticTriageEngine(ai_mode=context.ai_mode)
        findings = triage.triage_candidates(context.candidates, context.alerts, context.source_name)
        context.semantic_findings = findings
        context.alerts.extend(semantic_findings_to_alerts(findings))
        bus.record(
            self.name,
            self.role,
            "Applied semantic judgement to suspicious unknown flows.",
            produced={"findings": len(findings)},
            metadata={"ai_mode": context.ai_mode},
        )


class CorrelationAgent:
    name = "Correlation Agent"
    role = "Incident graphing and attack-chain reconstruction"

    def run(self, context: AgentContext, bus: EventBus) -> None:
        context.alerts.sort(key=lambda alert: (alert.start_time, alert.severity))
        context.incidents = correlate_alerts(context.alerts)
        context.attack_graph = build_attack_graph(context.alerts, context.incidents, context.semantic_findings)
        bus.record(
            self.name,
            self.role,
            "Correlated low-level signals into attack paths and incident graph nodes.",
            produced={"incidents": len(context.incidents), "graph_nodes": len(context.attack_graph.get('nodes', []))},
        )


class ResponseAgent:
    name = "Response Agent"
    role = "Playbook synthesis and prioritization"

    def run(self, context: AgentContext, bus: EventBus) -> None:
        playbooks = []
        for index, incident in enumerate(context.incidents, start=1):
            priority = "P1" if incident.severity in {"critical", "high"} else "P2"
            playbooks.append(
                PlaybookAction(
                    action_id=f"playbook-{index}",
                    title=f"Contain {incident.primary_entity}",
                    objective=f"Contain and validate the activity linked to {incident.primary_entity}",
                    priority=priority,
                    automation_level="assisted" if incident.severity in {"critical", "high"} else "manual",
                    owner="SOC / Incident Response",
                    steps=[
                        "Preserve packet evidence and endpoint telemetry for the affected entity.",
                        "Validate the incident attack chain against host and DNS logs.",
                        "Apply the highest-priority containment action from the correlated recommendations.",
                        "Re-run capture after containment to confirm signal reduction.",
                    ],
                    linked_incident_ids=[incident.incident_id],
                )
            )
        context.playbooks = playbooks
        bus.record(
            self.name,
            self.role,
            "Synthesized prioritized playbooks for analyst response.",
            produced={"playbooks": len(playbooks)},
        )


class OrchestratorAgent:
    def __init__(self) -> None:
        self.pipeline = [
            SensorAgent(),
            RuleHunterAgent(),
            BaselineAgent(),
            SemanticAgent(),
            CorrelationAgent(),
            ResponseAgent(),
        ]

    def run(self, context: AgentContext) -> tuple[AgentContext, list[AgentTraceEntry]]:
        bus = EventBus()
        for agent in self.pipeline:
            agent.run(context, bus)
        context.summary = build_summary(
            packet_count=len(context.records),
            flows=context.flows,
            alerts=context.alerts,
            incidents=context.incidents,
            semantic_findings=context.semantic_findings,
            agent_trace=[entry.to_dict() for entry in bus.entries],
            candidates=context.candidates,
        )
        return context, bus.entries
