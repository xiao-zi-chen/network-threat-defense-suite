from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from network_threat_defense.defense import build_coverage_summary, build_defense_posture, build_defense_snapshot, build_hardening_plan
from network_threat_defense.engine import ThreatDefenseEngine


engine = ThreatDefenseEngine()
mcp = FastMCP("network-threat-defense")


@mcp.tool()
def analyze_pcap(pcap_path: str, ai_mode: str = "auto") -> dict:
    """Analyze a PCAP file and return defense findings, incidents, and response guidance."""
    result = engine.analyze_pcap(pcap_path, ai_mode=ai_mode)
    payload = {
        "analysis_id": result.analysis_id,
        "summary": result.summary,
        "alerts": result.alerts,
        "incidents": result.incidents,
        "semantic_findings": result.semantic_findings,
        "agent_trace": result.agent_trace,
        "playbooks": result.playbooks,
        "attack_graph": result.attack_graph,
    }
    payload["defense_posture"] = build_defense_posture(result.to_dict())
    payload["coverage_summary"] = build_coverage_summary(result.to_dict())
    payload["hardening_plan"] = build_hardening_plan(result.to_dict())
    return payload


@mcp.tool()
def capture_live(
    interface: str,
    packet_count: int = 100,
    timeout: int = 15,
    bpf_filter: str = "",
    ai_mode: str = "auto",
) -> dict:
    """Capture live traffic on an interface and return defense findings, incidents, and response guidance."""
    result = engine.capture_live(
        interface=interface,
        packet_count=packet_count,
        timeout=timeout,
        bpf_filter=bpf_filter or None,
        ai_mode=ai_mode,
    )
    payload = {
        "analysis_id": result.analysis_id,
        "summary": result.summary,
        "alerts": result.alerts,
        "incidents": result.incidents,
        "semantic_findings": result.semantic_findings,
        "agent_trace": result.agent_trace,
        "playbooks": result.playbooks,
        "attack_graph": result.attack_graph,
    }
    payload["defense_posture"] = build_defense_posture(result.to_dict())
    payload["coverage_summary"] = build_coverage_summary(result.to_dict())
    payload["hardening_plan"] = build_hardening_plan(result.to_dict())
    return payload


@mcp.tool()
def latest_summary() -> dict:
    """Return the latest analysis summary."""
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return {
        "analysis_id": payload["analysis_id"],
        "summary": payload.get("summary", {}),
        "alerts": payload.get("alerts", []),
        "incidents": payload.get("incidents", []),
        "semantic_findings": payload.get("semantic_findings", []),
        "agent_trace": payload.get("agent_trace", []),
        "playbooks": payload.get("playbooks", []),
        "attack_graph": payload.get("attack_graph", {}),
    }


@mcp.tool()
def defense_posture() -> dict:
    """Return a defense-oriented posture snapshot for the latest analysis."""
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_defense_posture(payload)


@mcp.tool()
def coverage_summary() -> dict:
    """Return protocol and detector coverage insight for the latest analysis."""
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_coverage_summary(payload)


@mcp.tool()
def hardening_plan() -> dict:
    """Return prioritized hardening actions aggregated from latest findings."""
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_hardening_plan(payload)


@mcp.tool()
def defense_snapshot() -> dict:
    """Return posture, coverage, and hardening plan together for the latest analysis."""
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_defense_snapshot(payload)


if __name__ == "__main__":
    mcp.run()
