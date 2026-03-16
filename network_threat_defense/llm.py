from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import asdict
from typing import Any

from network_threat_defense.config import AI_SETTINGS
from network_threat_defense.models import Alert, SemanticFinding


class SemanticTriageEngine:
    def __init__(self, ai_mode: str = "auto") -> None:
        self.ai_mode = ai_mode or AI_SETTINGS["mode"]
        self.model = AI_SETTINGS["model"]
        self.base_url = AI_SETTINGS["base_url"].rstrip("/")
        self.api_key = AI_SETTINGS["api_key"]
        self.timeout_seconds = AI_SETTINGS["timeout_seconds"]

    def triage_candidates(
        self,
        candidates: list[dict[str, Any]],
        alerts: list[Alert],
        source_name: str,
    ) -> list[SemanticFinding]:
        findings = []
        for candidate in candidates[: AI_SETTINGS["max_candidates"]]:
            if self.ai_mode == "off":
                break
            finding = self._triage_one(candidate, alerts, source_name)
            if finding:
                findings.append(finding)
        return findings

    def _triage_one(
        self,
        candidate: dict[str, Any],
        alerts: list[Alert],
        source_name: str,
    ) -> SemanticFinding | None:
        heuristic = self._heuristic_judgement(candidate)
        if self.ai_mode in {"llm", "auto"} and self.api_key:
            llm_result = self._llm_judgement(candidate, alerts, source_name, heuristic)
            if llm_result:
                return llm_result
            if self.ai_mode == "llm":
                return heuristic
        return heuristic

    def _heuristic_judgement(self, candidate: dict[str, Any]) -> SemanticFinding:
        reasons = candidate.get("reasons", [])
        score = float(candidate.get("suspicion_score", 0.45))
        severity = "low"
        label = "watch"
        rationale_bits = []

        if any("high entropy" in reason.lower() for reason in reasons):
            score += 0.18
            rationale_bits.append("payload entropy is elevated")
        if any("periodic" in reason.lower() for reason in reasons):
            score += 0.12
            rationale_bits.append("timing suggests beacon-style cadence")
        if any("unknown protocol mix" in reason.lower() for reason in reasons):
            score += 0.1
            rationale_bits.append("protocol usage is uncommon for baseline traffic")
        if any("external" in reason.lower() for reason in reasons):
            score += 0.08
            rationale_bits.append("candidate communicates with an external-looking target")

        score = max(0.05, min(0.99, score))
        if score >= 0.78:
            label = "likely-malicious"
            severity = "high"
        elif score >= 0.58:
            label = "suspicious"
            severity = "medium"

        actions = [
            "Pivot on the source entity across DNS, proxy, and endpoint telemetry.",
            "Inspect the owning process and destination reputation before blocking.",
        ]
        if label == "likely-malicious":
            actions.insert(0, "Temporarily isolate or rate-limit the source while validating intent.")

        rationale = "; ".join(rationale_bits) if rationale_bits else "candidate deviates from baseline traffic shape"
        return SemanticFinding(
            finding_id=f"semantic-{candidate['candidate_id']}",
            candidate_id=candidate["candidate_id"],
            target=candidate["target"],
            label=label,
            severity=severity,
            score=round(score, 2),
            confidence=round(min(0.95, 0.62 + score / 3), 2),
            rationale=rationale,
            provider="heuristic-ai",
            model="heuristic-triage-v1",
            evidence={
                "reasons": reasons,
                "features": candidate.get("features", {}),
                "start_time": candidate.get("start_time", 0.0),
                "end_time": candidate.get("end_time", 0.0),
                "target_entity": candidate.get("target_entity"),
            },
            recommended_actions=actions,
        )

    def _llm_judgement(
        self,
        candidate: dict[str, Any],
        alerts: list[Alert],
        source_name: str,
        heuristic: SemanticFinding,
    ) -> SemanticFinding | None:
        system_prompt = (
            "You are a senior threat hunter. Return strict JSON with keys: "
            "label, severity, score, confidence, rationale, recommended_actions. "
            "Use label in [benign, watch, suspicious, likely-malicious]. "
            "Use severity in [low, medium, high, critical]."
        )
        user_prompt = {
            "source_name": source_name,
            "candidate": candidate,
            "existing_alert_titles": [alert.title for alert in alerts[:10]],
            "heuristic": asdict(heuristic),
        }
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(user_prompt, ensure_ascii=True)},
            ],
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }
        request = urllib.request.Request(
            url=f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_seconds) as response:
                data = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError):
            return None

        try:
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
        except (KeyError, IndexError, TypeError, json.JSONDecodeError):
            return None

        actions = parsed.get("recommended_actions") or heuristic.recommended_actions
        if isinstance(actions, str):
            actions = [actions]
        return SemanticFinding(
            finding_id=f"semantic-{candidate['candidate_id']}",
            candidate_id=candidate["candidate_id"],
            target=candidate["target"],
            label=str(parsed.get("label", heuristic.label)),
            severity=str(parsed.get("severity", heuristic.severity)),
            score=round(float(parsed.get("score", heuristic.score)), 2),
            confidence=round(float(parsed.get("confidence", heuristic.confidence)), 2),
            rationale=str(parsed.get("rationale", heuristic.rationale)),
            provider="openai-compatible",
            model=self.model,
            evidence={
                "reasons": candidate.get("reasons", []),
                "features": candidate.get("features", {}),
                "start_time": candidate.get("start_time", 0.0),
                "end_time": candidate.get("end_time", 0.0),
                "target_entity": candidate.get("target_entity"),
            },
            recommended_actions=actions,
        )


def semantic_findings_to_alerts(findings: list[SemanticFinding]) -> list[Alert]:
    alerts = []
    for finding in findings:
        if finding.label not in {"suspicious", "likely-malicious"}:
            continue
        alerts.append(
            Alert(
                alert_id=f"ai-{finding.finding_id}",
                alert_type="ai_semantic",
                title="AI semantic threat judgement",
                severity=finding.severity,
                tactic="Command and Control" if "beacon" in finding.rationale else "Execution",
                source=str(finding.evidence.get("target_entity") or finding.target),
                destination=None,
                start_time=float(finding.evidence.get("start_time", 0.0)),
                end_time=float(finding.evidence.get("end_time", 0.0)),
                confidence=finding.confidence,
                description=f"{finding.target} was classified as {finding.label}: {finding.rationale}.",
                evidence=finding.evidence,
                recommendations=finding.recommended_actions,
            )
        )
    return alerts
