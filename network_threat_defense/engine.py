from __future__ import annotations

import json
from datetime import datetime
from scapy.all import get_if_list  # type: ignore
from pathlib import Path
from typing import Any

from scapy.all import Scapy_Exception, rdpcap, sniff, wrpcap  # type: ignore

from network_threat_defense.config import EXPORT_DIR, UPLOAD_DIR
from network_threat_defense.defense import build_coverage_summary, build_defense_posture, build_defense_snapshot, build_hardening_plan
from network_threat_defense.models import AnalysisResult
from network_threat_defense.orchestrator import AgentContext, OrchestratorAgent
from network_threat_defense.parser import build_flow_summaries, packet_to_record
from network_threat_defense.reporter import export_result, render_markdown_report


class ThreatDefenseEngine:
    def __init__(self) -> None:
        self.latest_result: AnalysisResult | None = None
        self.orchestrator = OrchestratorAgent()

    def list_interfaces(self) -> list[str]:
        try:
            return sorted(get_if_list())
        except Exception:
            return []

    def _analyze_packets(self, packets: list[Any], mode: str, source_name: str, ai_mode: str = "auto") -> AnalysisResult:
        records = [packet_to_record(packet, index + 1) for index, packet in enumerate(packets)]
        flows = build_flow_summaries(records)
        analysis_id = f"analysis-{int(datetime.utcnow().timestamp() * 1000)}"
        context, trace = self.orchestrator.run(
            AgentContext(
                records=records,
                flows=flows,
                analysis_id=analysis_id,
                mode=mode,
                source_name=source_name,
                ai_mode=ai_mode,
            )
        )
        result = AnalysisResult(
            analysis_id=analysis_id,
            mode=mode,
            source_name=source_name,
            generated_at=datetime.utcnow().isoformat(),
            packet_count=len(records),
            packets=[record.to_dict() for record in records],
            flows=flows,
            alerts=[alert.to_dict() for alert in context.alerts],
            incidents=[incident.to_dict() for incident in context.incidents],
            semantic_findings=[finding.to_dict() for finding in context.semantic_findings],
            agent_trace=[entry.to_dict() for entry in trace],
            candidates=context.candidates,
            entities=context.entities,
            playbooks=[playbook.to_dict() for playbook in context.playbooks],
            attack_graph=context.attack_graph,
            summary=context.summary,
            report_markdown="",
        )
        result.report_markdown = render_markdown_report(result)
        export_result(result, EXPORT_DIR)
        self.latest_result = result
        return result

    def analyze_pcap(self, pcap_path: str | Path, ai_mode: str = "auto") -> AnalysisResult:
        path = Path(pcap_path)
        packets = list(rdpcap(str(path)))
        return self._analyze_packets(packets, mode="pcap", source_name=path.name, ai_mode=ai_mode)

    def capture_live(
        self,
        interface: str,
        packet_count: int = 100,
        timeout: int = 15,
        bpf_filter: str | None = None,
        ai_mode: str = "auto",
    ) -> AnalysisResult:
        try:
            capture = sniff(iface=interface, count=packet_count, timeout=timeout, filter=bpf_filter, store=True)
        except PermissionError as exc:
            raise PermissionError(
                "Live capture requires elevated packet privileges. Run the API with sudo or grant cap_net_raw/cap_net_admin to the Python interpreter."
            ) from exc
        except OSError as exc:
            message = str(exc).lower()
            if "permission" in message or "operation not permitted" in message:
                raise PermissionError(
                    "Live capture requires elevated packet privileges. Run the API with sudo or grant cap_net_raw/cap_net_admin to the Python interpreter."
                ) from exc
            raise
        except Scapy_Exception as exc:
            raise RuntimeError(f"Live capture failed on interface '{interface}': {exc}") from exc
        capture_path = UPLOAD_DIR / f"live-{int(datetime.utcnow().timestamp() * 1000)}.pcap"
        wrpcap(str(capture_path), capture)
        return self._analyze_packets(
            list(capture),
            mode="live",
            source_name=f"{interface}:{capture_path.name}",
            ai_mode=ai_mode,
        )

    def export_latest(self) -> dict[str, str] | None:
        if not self.latest_result:
            return None
        return export_result(self.latest_result, EXPORT_DIR)

    def latest_payload(self) -> dict[str, Any] | None:
        if self.latest_result:
            return self.latest_result.to_dict()
        candidates = sorted(EXPORT_DIR.glob("analysis-*.json"), key=lambda path: path.stat().st_mtime, reverse=True)
        if not candidates:
            return None
        return json.loads(candidates[0].read_text(encoding="utf-8"))

    def latest_snapshot(self) -> dict[str, Any] | None:
        payload = self.latest_payload()
        if not payload:
            return None
        return build_defense_snapshot(payload)

    def latest_posture(self) -> dict[str, Any] | None:
        payload = self.latest_payload()
        if not payload:
            return None
        return build_defense_posture(payload)

    def latest_coverage(self) -> dict[str, Any] | None:
        payload = self.latest_payload()
        if not payload:
            return None
        return build_coverage_summary(payload)

    def latest_hardening_plan(self) -> dict[str, Any] | None:
        payload = self.latest_payload()
        if not payload:
            return None
        return build_hardening_plan(payload)


ThreatEngine = ThreatDefenseEngine
