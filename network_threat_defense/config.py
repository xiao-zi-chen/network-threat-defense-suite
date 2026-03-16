import json
import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
EXPORT_DIR = DATA_DIR / "exports"
RUNTIME_DIR = DATA_DIR / "runtime"


for directory in (DATA_DIR, UPLOAD_DIR, EXPORT_DIR, RUNTIME_DIR):
    directory.mkdir(parents=True, exist_ok=True)


RULE_THRESHOLDS = {
    "port_scan_unique_ports": 10,
    "bruteforce_attempts": 8,
    "dns_query_burst": 12,
    "dns_nxdomain": 4,
    "arp_scan_targets": 10,
    "arp_flood_packets": 25,
    "traffic_burst_min_packets": 40,
    "heartbeat_min_packets": 5,
}


AI_SETTINGS = {
    "mode": os.getenv("THREAT_AI_MODE", "auto"),
    "model": os.getenv("THREAT_AI_MODEL", "gpt-4.1-mini"),
    "base_url": os.getenv("THREAT_AI_BASE_URL", "https://api.openai.com/v1"),
    "api_key": os.getenv("THREAT_AI_API_KEY", ""),
    "timeout_seconds": int(os.getenv("THREAT_AI_TIMEOUT", "25")),
    "max_candidates": int(os.getenv("THREAT_AI_MAX_CANDIDATES", "6")),
}

AI_SETTINGS_PATH = RUNTIME_DIR / "ai-settings.json"


def _coerce_ai_settings(payload: dict) -> dict:
    return {
        "mode": str(payload.get("mode", AI_SETTINGS["mode"] or "auto")),
        "model": str(payload.get("model", AI_SETTINGS["model"] or "gpt-4.1-mini")),
        "base_url": str(payload.get("base_url", AI_SETTINGS["base_url"] or "https://api.openai.com/v1")).rstrip("/"),
        "api_key": str(payload.get("api_key", AI_SETTINGS["api_key"] or "")).strip(),
        "timeout_seconds": max(5, int(payload.get("timeout_seconds", AI_SETTINGS["timeout_seconds"] or 25))),
        "max_candidates": max(1, min(20, int(payload.get("max_candidates", AI_SETTINGS["max_candidates"] or 6)))),
    }


def load_runtime_ai_settings() -> dict:
    if not AI_SETTINGS_PATH.exists():
        return dict(AI_SETTINGS)
    try:
        payload = json.loads(AI_SETTINGS_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return dict(AI_SETTINGS)
    merged = dict(AI_SETTINGS)
    merged.update(_coerce_ai_settings(payload))
    AI_SETTINGS.update(merged)
    return dict(AI_SETTINGS)


def save_runtime_ai_settings(payload: dict) -> dict:
    normalized = _coerce_ai_settings(payload)
    AI_SETTINGS.update(normalized)
    AI_SETTINGS_PATH.write_text(json.dumps(normalized, indent=2), encoding="utf-8")
    return dict(AI_SETTINGS)


def masked_ai_settings() -> dict:
    current = load_runtime_ai_settings()
    api_key = current.get("api_key", "")
    masked = ""
    if api_key:
        masked = f"{api_key[:6]}...{api_key[-4:]}" if len(api_key) > 10 else "***configured***"
    return {
        **current,
        "api_key": "",
        "api_key_masked": masked,
        "llm_configured": bool(api_key),
        "provider": "openai-compatible" if api_key else "heuristic-fallback",
    }


load_runtime_ai_settings()


COMMON_APPLICATION_PROTOCOLS = {"HTTP", "DNS", "ARP", "TCP", "UDP"}
