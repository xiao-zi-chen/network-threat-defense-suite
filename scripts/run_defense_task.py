from __future__ import annotations

import argparse
import json
import runpy
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> None:
    parser = argparse.ArgumentParser(description="Wrapper for the defense plugin runtime")
    subparsers = parser.add_subparsers(dest="command", required=True)

    pcap = subparsers.add_parser("analyze-pcap", help="Analyze a PCAP file")
    pcap.add_argument("--pcap", required=True)
    pcap.add_argument("--ai-mode", default="auto", choices=["off", "auto", "heuristic", "llm"])

    live = subparsers.add_parser("capture-live", help="Capture live traffic")
    live.add_argument("--interface", required=True)
    live.add_argument("--packet-count", type=int, default=100)
    live.add_argument("--timeout", type=int, default=15)
    live.add_argument("--bpf-filter", default=None)
    live.add_argument("--ai-mode", default="auto", choices=["off", "auto", "heuristic", "llm"])

    posture = subparsers.add_parser("latest-posture", help="Read the latest defense posture section")
    posture.add_argument("--section", choices=["snapshot", "posture", "coverage", "hardening"], default="snapshot")

    api = subparsers.add_parser("start-api", help="Launch the FastAPI defense API")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)

    subparsers.add_parser("start-mcp", help="Launch the MCP server")
    args = parser.parse_args()

    if args.command == "analyze-pcap":
        from network_threat_defense.engine import ThreatDefenseEngine

        result = ThreatDefenseEngine().analyze_pcap(args.pcap, ai_mode=args.ai_mode)
        print(json.dumps(result.to_dict(), indent=2))
        return

    if args.command == "capture-live":
        from network_threat_defense.engine import ThreatDefenseEngine

        result = ThreatDefenseEngine().capture_live(
            interface=args.interface,
            packet_count=args.packet_count,
            timeout=args.timeout,
            bpf_filter=args.bpf_filter,
            ai_mode=args.ai_mode,
        )
        print(json.dumps(result.to_dict(), indent=2))
        return

    if args.command == "latest-posture":
        from network_threat_defense.engine import ThreatDefenseEngine

        engine = ThreatDefenseEngine()
        if args.section == "posture":
            payload = engine.latest_posture()
        elif args.section == "coverage":
            payload = engine.latest_coverage()
        elif args.section == "hardening":
            payload = engine.latest_hardening_plan()
        else:
            payload = engine.latest_snapshot()
        print(json.dumps(payload or {"status": "empty"}, indent=2))
        return

    if args.command == "start-api":
        import uvicorn

        uvicorn.run("network_threat_defense.main:app", host=args.host, port=args.port, reload=False)
        return

    runpy.run_module("network_threat_defense.mcp_server", run_name="__main__")


if __name__ == "__main__":
    main()
