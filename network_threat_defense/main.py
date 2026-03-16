from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException

from network_threat_defense.defense import build_coverage_summary, build_defense_posture, build_defense_snapshot, build_hardening_plan
from network_threat_defense.engine import ThreatDefenseEngine


app = FastAPI(title="Network Threat Defense Suite", version="0.1.0")
engine = ThreatDefenseEngine()


def _artifact_paths(analysis_id: str) -> dict[str, Path]:
    from network_threat_defense.config import EXPORT_DIR

    return {
        "json": EXPORT_DIR / f"{analysis_id}.json",
        "markdown": EXPORT_DIR / f"{analysis_id}.md",
    }


def _load_result(analysis_id: str) -> dict[str, Any]:
    paths = _artifact_paths(analysis_id)
    if not paths["json"].exists():
        raise HTTPException(status_code=404, detail="Analysis result not found.")
    return json.loads(paths["json"].read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/plugin/analyze-pcap")
def analyze_pcap(payload: dict[str, Any]) -> dict[str, Any]:
    pcap_path = payload.get("pcap_path")
    if not pcap_path:
        raise HTTPException(status_code=400, detail="pcap_path is required.")
    if not Path(str(pcap_path)).exists():
        raise HTTPException(status_code=404, detail="pcap_path does not exist.")
    result = engine.analyze_pcap(str(pcap_path), ai_mode=str(payload.get("ai_mode", "auto")))
    return build_defense_snapshot(result.to_dict()) | {"summary": result.summary, "alerts": result.alerts, "incidents": result.incidents}


@app.post("/api/plugin/live-capture")
def live_capture(payload: dict[str, Any]) -> dict[str, Any]:
    interface = payload.get("interface")
    if not interface:
        raise HTTPException(status_code=400, detail="interface is required.")
    result = engine.capture_live(
        interface=str(interface),
        packet_count=int(payload.get("packet_count", 100)),
        timeout=int(payload.get("timeout", 15)),
        bpf_filter=payload.get("bpf_filter"),
        ai_mode=str(payload.get("ai_mode", "auto")),
    )
    return build_defense_snapshot(result.to_dict()) | {"summary": result.summary, "alerts": result.alerts, "incidents": result.incidents}


@app.get("/api/plugin/latest-summary")
def latest_summary() -> dict[str, Any]:
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return payload


@app.get("/api/plugin/defense-posture")
def defense_posture() -> dict[str, Any]:
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_defense_posture(payload)


@app.get("/api/plugin/coverage-summary")
def coverage_summary() -> dict[str, Any]:
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_coverage_summary(payload)


@app.get("/api/plugin/hardening-plan")
def hardening_plan() -> dict[str, Any]:
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_hardening_plan(payload)


@app.get("/api/plugin/defense-snapshot")
def defense_snapshot() -> dict[str, Any]:
    payload = engine.latest_payload()
    if not payload:
        return {"status": "empty"}
    return build_defense_snapshot(payload)


@app.get("/api/results/{analysis_id}")
def result_by_id(analysis_id: str) -> dict[str, Any]:
    return _load_result(analysis_id)
