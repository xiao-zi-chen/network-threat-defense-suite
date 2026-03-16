from __future__ import annotations

import argparse
import json

from network_threat_defense.engine import ThreatDefenseEngine


def main() -> None:
    parser = argparse.ArgumentParser(description="Defense-focused network threat analysis CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    pcap_parser = subparsers.add_parser("analyze-pcap", help="Analyze a PCAP file")
    pcap_parser.add_argument("pcap_path")
    pcap_parser.add_argument("--ai-mode", default="auto", choices=["off", "auto", "heuristic", "llm"])

    live_parser = subparsers.add_parser("capture-live", help="Capture live traffic and analyze it")
    live_parser.add_argument("--interface", required=True)
    live_parser.add_argument("--packet-count", type=int, default=100)
    live_parser.add_argument("--timeout", type=int, default=15)
    live_parser.add_argument("--bpf-filter", default=None)
    live_parser.add_argument("--ai-mode", default="auto", choices=["off", "auto", "heuristic", "llm"])

    posture_parser = subparsers.add_parser("latest-posture", help="Read the latest defensive posture snapshot")
    posture_parser.add_argument("--section", choices=["snapshot", "posture", "coverage", "hardening"], default="snapshot")

    args = parser.parse_args()
    engine = ThreatDefenseEngine()
    if args.command == "analyze-pcap":
        result = engine.analyze_pcap(args.pcap_path, ai_mode=args.ai_mode)
        print(json.dumps(result.to_dict(), indent=2))
        return
    if args.command == "capture-live":
        result = engine.capture_live(
            interface=args.interface,
            packet_count=args.packet_count,
            timeout=args.timeout,
            bpf_filter=args.bpf_filter,
            ai_mode=args.ai_mode,
        )
        print(json.dumps(result.to_dict(), indent=2))
        return
    if args.section == "posture":
        payload = engine.latest_posture()
    elif args.section == "coverage":
        payload = engine.latest_coverage()
    elif args.section == "hardening":
        payload = engine.latest_hardening_plan()
    else:
        payload = engine.latest_snapshot()
    print(json.dumps(payload or {"status": "empty"}, indent=2))


if __name__ == "__main__":
    main()
