from __future__ import annotations

from collections import Counter
from typing import Any


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _severity_counts(alerts: list[dict[str, Any]]) -> dict[str, int]:
    counts = Counter(str(alert.get("severity", "low")) for alert in alerts)
    return {
        "critical": counts.get("critical", 0),
        "high": counts.get("high", 0),
        "medium": counts.get("medium", 0),
        "low": counts.get("low", 0),
    }


def _sort_recommendations(recommendations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        recommendations,
        key=lambda item: (
            -item["priority_score"],
            item["control_family"],
            item["recommendation"],
        ),
    )


def _control_family(text: str) -> str:
    lowered = text.lower()
    if any(token in lowered for token in ["block", "rate-limit", "restrict", "isolate", "quarantine", "sinkhol", "drop "]):
        return "containment"
    if any(token in lowered for token in ["mfa", "credential", "rotate", "auth", "session"]):
        return "identity"
    if any(token in lowered for token in ["arp", "dhcp", "dns", "gateway", "switch", "segment"]):
        return "network-hardening"
    if any(token in lowered for token in ["inspect", "review", "validate", "confirm", "pivot", "correlate"]):
        return "investigation"
    if any(token in lowered for token in ["monitor", "baseline", "telemetry", "logging", "capture"]):
        return "visibility"
    return "general-hardening"


def build_defense_posture(result: dict[str, Any]) -> dict[str, Any]:
    alerts = result.get("alerts", []) or []
    incidents = result.get("incidents", []) or []
    summary = result.get("summary", {}) or {}
    severity_counts = _severity_counts(alerts)
    risk_scores = [int(incident.get("risk_score", 0)) for incident in incidents]
    highest_risk = max(risk_scores, default=0)
    defended_assets = sorted(
        {
            str(incident.get("primary_entity"))
            for incident in incidents
            if incident.get("primary_entity")
        }
        | {
            str(asset)
            for incident in incidents
            for asset in (incident.get("impacted_assets") or [])
            if asset
        }
    )
    posture = "healthy"
    if severity_counts["critical"] or highest_risk >= 85:
        posture = "degraded"
    elif severity_counts["high"] or highest_risk >= 70:
        posture = "elevated"
    elif alerts:
        posture = "watch"

    priorities = []
    for incident in incidents[:5]:
        priorities.append(
            {
                "entity": incident.get("primary_entity"),
                "severity": incident.get("severity"),
                "risk_score": incident.get("risk_score", 0),
                "summary": incident.get("summary"),
            }
        )

    return {
        "analysis_id": result.get("analysis_id"),
        "posture": posture,
        "posture_score": summary.get("posture_score", 0),
        "highest_risk_score": highest_risk,
        "severity_counts": severity_counts,
        "defended_assets": defended_assets,
        "top_priorities": priorities,
    }


def build_coverage_summary(result: dict[str, Any]) -> dict[str, Any]:
    alerts = result.get("alerts", []) or []
    flows = result.get("flows", []) or []
    incidents = result.get("incidents", []) or []
    seen_protocols = sorted(
        {
            protocol
            for flow in flows
            for protocol in (flow.get("application_protocols") or [])
            if protocol
        }
    )
    alert_types = Counter(str(alert.get("alert_type")) for alert in alerts)
    tactics = Counter(str(alert.get("tactic")) for alert in alerts)
    monitored_surfaces = []
    if any(flow.get("application_protocols") for flow in flows):
        monitored_surfaces.append("protocol-analysis")
    if alert_types:
        monitored_surfaces.append("rule-detection")
    if incidents:
        monitored_surfaces.append("incident-correlation")
    if result.get("semantic_findings"):
        monitored_surfaces.append("semantic-triage")
    monitored_surfaces.append("response-playbooks")

    gaps = []
    if "HTTP" not in seen_protocols:
        gaps.append("No HTTP traffic observed; web attack coverage could not be exercised.")
    if "DNS" not in seen_protocols:
        gaps.append("No DNS traffic observed; DNS anomaly controls were not exercised.")
    if "ARP" not in seen_protocols:
        gaps.append("No ARP traffic observed; LAN interception detection was not exercised.")
    if not result.get("semantic_findings"):
        gaps.append("No semantic findings were produced; heuristic/LLM enrichment had nothing to triage.")
    if not alerts:
        gaps.append("No alerts fired in this capture; validate with broader traffic or longer dwell time.")

    return {
        "analysis_id": result.get("analysis_id"),
        "observed_protocols": seen_protocols,
        "alert_type_counts": dict(sorted(alert_types.items())),
        "tactic_counts": dict(sorted(tactics.items())),
        "monitored_surfaces": monitored_surfaces,
        "coverage_gaps": gaps,
    }


def build_hardening_plan(result: dict[str, Any]) -> dict[str, Any]:
    alerts = result.get("alerts", []) or []
    incidents = result.get("incidents", []) or []
    recommendations: dict[str, dict[str, Any]] = {}

    for alert in alerts:
        severity = str(alert.get("severity", "low"))
        weight = SEVERITY_ORDER.get(severity, 1)
        for recommendation in alert.get("recommendations", []) or []:
            key = str(recommendation).strip()
            if not key:
                continue
            item = recommendations.setdefault(
                key,
                {
                    "recommendation": key,
                    "control_family": _control_family(key),
                    "priority_score": 0,
                    "linked_alerts": set(),
                    "linked_incidents": set(),
                },
            )
            item["priority_score"] += weight
            if alert.get("alert_id"):
                item["linked_alerts"].add(str(alert["alert_id"]))

    for incident in incidents:
        incident_id = str(incident.get("incident_id", ""))
        for recommendation in incident.get("recommendations", []) or []:
            key = str(recommendation).strip()
            if not key:
                continue
            item = recommendations.setdefault(
                key,
                {
                    "recommendation": key,
                    "control_family": _control_family(key),
                    "priority_score": 0,
                    "linked_alerts": set(),
                    "linked_incidents": set(),
                },
            )
            item["priority_score"] += max(1, int(incident.get("risk_score", 0)) // 25)
            if incident_id:
                item["linked_incidents"].add(incident_id)

    prioritized = []
    for item in recommendations.values():
        prioritized.append(
            {
                "recommendation": item["recommendation"],
                "control_family": item["control_family"],
                "priority_score": item["priority_score"],
                "linked_alerts": sorted(item["linked_alerts"]),
                "linked_incidents": sorted(item["linked_incidents"]),
            }
        )

    prioritized = _sort_recommendations(prioritized)
    quick_wins = [item for item in prioritized if item["control_family"] in {"containment", "visibility"}][:5]
    architecture = [
        item for item in prioritized if item["control_family"] in {"network-hardening", "identity", "general-hardening"}
    ][:5]
    return {
        "analysis_id": result.get("analysis_id"),
        "prioritized_actions": prioritized[:12],
        "quick_wins": quick_wins,
        "architecture_actions": architecture,
    }


def build_defense_snapshot(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "analysis_id": result.get("analysis_id"),
        "posture": build_defense_posture(result),
        "coverage": build_coverage_summary(result),
        "hardening_plan": build_hardening_plan(result),
    }
