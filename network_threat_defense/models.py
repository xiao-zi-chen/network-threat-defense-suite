from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class PacketRecord:
    packet_id: int
    timestamp: float
    length: int
    src_mac: str | None = None
    dst_mac: str | None = None
    ether_type: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    network_protocol: str | None = None
    transport_protocol: str | None = None
    application_protocol: str | None = None
    tcp_flags: str | None = None
    ttl: int | None = None
    payload_size: int = 0
    payload_preview: str | None = None
    payload_entropy: float = 0.0
    payload_ascii_ratio: float = 0.0
    flow_key: str | None = None
    arp: dict[str, Any] | None = None
    dns: dict[str, Any] | None = None
    http: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Alert:
    alert_id: str
    alert_type: str
    title: str
    severity: str
    tactic: str
    source: str
    destination: str | None
    start_time: float
    end_time: float
    confidence: float
    description: str
    evidence: dict[str, Any]
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Incident:
    incident_id: str
    summary: str
    primary_entity: str
    severity: str
    risk_score: int
    attack_chain: list[str]
    alerts: list[str]
    impacted_assets: list[str]
    recommendations: list[str]
    timeline: list[dict[str, Any]]
    narrative: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SemanticFinding:
    finding_id: str
    candidate_id: str
    target: str
    label: str
    severity: str
    score: float
    confidence: float
    rationale: str
    provider: str
    model: str
    evidence: dict[str, Any]
    recommended_actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AgentTraceEntry:
    step_id: str
    agent_name: str
    role: str
    status: str
    started_at: str
    completed_at: str
    summary: str
    produced: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PlaybookAction:
    action_id: str
    title: str
    objective: str
    priority: str
    automation_level: str
    owner: str
    steps: list[str]
    linked_incident_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AnalysisResult:
    analysis_id: str
    mode: str
    source_name: str
    generated_at: str
    packet_count: int
    packets: list[dict[str, Any]]
    flows: list[dict[str, Any]]
    alerts: list[dict[str, Any]]
    incidents: list[dict[str, Any]]
    semantic_findings: list[dict[str, Any]]
    agent_trace: list[dict[str, Any]]
    candidates: list[dict[str, Any]]
    entities: list[dict[str, Any]]
    playbooks: list[dict[str, Any]]
    attack_graph: dict[str, Any]
    summary: dict[str, Any]
    report_markdown: str

    @classmethod
    def empty(cls, mode: str, source_name: str) -> "AnalysisResult":
        return cls(
            analysis_id=f"analysis-{int(datetime.utcnow().timestamp() * 1000)}",
            mode=mode,
            source_name=source_name,
            generated_at=datetime.utcnow().isoformat(),
            packet_count=0,
            packets=[],
            flows=[],
            alerts=[],
            incidents=[],
            semantic_findings=[],
            agent_trace=[],
            candidates=[],
            entities=[],
            playbooks=[],
            attack_graph={"nodes": [], "edges": []},
            summary={},
            report_markdown="",
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
