from __future__ import annotations

import math
from collections import defaultdict
from typing import Any

from scapy.all import ARP, DNS, DNSQR, Ether, IP, IPv6, Raw, TCP, UDP  # type: ignore

from network_threat_defense.models import PacketRecord


HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = defaultdict(int)
    for byte in data:
        counts[byte] += 1
    total = len(data)
    return round(
        -sum((count / total) * math.log2(count / total) for count in counts.values()),
        4,
    )


def _payload_features(raw_bytes: bytes) -> tuple[int, str | None, float, float]:
    if not raw_bytes:
        return 0, None, 0.0, 0.0
    printable = sum(32 <= byte <= 126 or byte in (9, 10, 13) for byte in raw_bytes)
    ascii_ratio = round(printable / len(raw_bytes), 4)
    preview = raw_bytes[:80].decode("utf-8", errors="replace").strip() or raw_bytes[:32].hex()
    return len(raw_bytes), preview, _entropy(raw_bytes), ascii_ratio


def _safe_decode(payload: bytes) -> str:
    return payload.decode("utf-8", errors="replace")


def parse_http(payload: bytes) -> dict[str, Any] | None:
    if not payload:
        return None
    text = _safe_decode(payload)
    lines = text.splitlines()
    if not lines:
        return None
    first_line = lines[0].strip()
    parts = first_line.split()
    if not parts:
        return None

    if parts[0] in HTTP_METHODS and len(parts) >= 2:
        headers = {}
        for line in lines[1:20]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
        return {
            "direction": "request",
            "method": parts[0],
            "path": parts[1],
            "host": headers.get("host"),
            "user_agent": headers.get("user-agent"),
        }

    if first_line.startswith("HTTP/") and len(parts) >= 2:
        return {
            "direction": "response",
            "status_code": parts[1],
            "reason": " ".join(parts[2:]) if len(parts) > 2 else "",
        }
    return None


def parse_dns(packet: Any) -> dict[str, Any] | None:
    if DNS not in packet:
        return None
    dns_layer = packet[DNS]
    query_name = None
    if DNSQR in packet and getattr(packet[DNSQR], "qname", None):
        query_name = packet[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
    answer_count = int(getattr(dns_layer, "ancount", 0) or 0)
    return {
        "query": query_name,
        "opcode": int(getattr(dns_layer, "opcode", 0) or 0),
        "rcode": int(getattr(dns_layer, "rcode", 0) or 0),
        "qr": int(getattr(dns_layer, "qr", 0) or 0),
        "answer_count": answer_count,
    }


def parse_arp(packet: Any) -> dict[str, Any] | None:
    if ARP not in packet:
        return None
    arp = packet[ARP]
    return {
        "operation": int(getattr(arp, "op", 0) or 0),
        "psrc": getattr(arp, "psrc", None),
        "pdst": getattr(arp, "pdst", None),
        "hwsrc": getattr(arp, "hwsrc", None),
        "hwdst": getattr(arp, "hwdst", None),
    }


def packet_to_record(packet: Any, packet_id: int) -> PacketRecord:
    raw_bytes = bytes(packet[Raw].load) if Raw in packet else b""
    payload_size, payload_preview, payload_entropy, payload_ascii_ratio = _payload_features(raw_bytes)

    src_mac = packet[Ether].src if Ether in packet else None
    dst_mac = packet[Ether].dst if Ether in packet else None
    ether_type = hex(packet[Ether].type) if Ether in packet else None

    src_ip = None
    dst_ip = None
    network_protocol = None
    ttl = None
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        network_protocol = "IPv4"
        ttl = int(packet[IP].ttl)
    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
        network_protocol = "IPv6"
        ttl = int(packet[IPv6].hlim)

    src_port = None
    dst_port = None
    transport_protocol = None
    tcp_flags = None
    if TCP in packet:
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        transport_protocol = "TCP"
        tcp_flags = str(packet[TCP].flags)
    elif UDP in packet:
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
        transport_protocol = "UDP"

    dns = parse_dns(packet)
    http = parse_http(raw_bytes)
    arp = parse_arp(packet)

    application_protocol = None
    if arp:
        application_protocol = "ARP"
    elif dns:
        application_protocol = "DNS"
    elif http:
        application_protocol = "HTTP"
    elif transport_protocol:
        application_protocol = transport_protocol

    if src_ip and dst_ip and transport_protocol:
        flow_key = f"{src_ip}:{src_port}->{dst_ip}:{dst_port}/{transport_protocol}"
    elif arp:
        flow_key = f"ARP:{arp['hwsrc']}->{arp['pdst']}"
    else:
        flow_key = f"L2:{src_mac}->{dst_mac}"

    return PacketRecord(
        packet_id=packet_id,
        timestamp=float(packet.time),
        length=len(packet),
        src_mac=src_mac,
        dst_mac=dst_mac,
        ether_type=ether_type,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        network_protocol=network_protocol,
        transport_protocol=transport_protocol,
        application_protocol=application_protocol,
        tcp_flags=tcp_flags,
        ttl=ttl,
        payload_size=payload_size,
        payload_preview=payload_preview,
        payload_entropy=payload_entropy,
        payload_ascii_ratio=payload_ascii_ratio,
        flow_key=flow_key,
        arp=arp,
        dns=dns,
        http=http,
    )


def build_flow_summaries(records: list[PacketRecord]) -> list[dict[str, Any]]:
    grouped: dict[str, list[PacketRecord]] = defaultdict(list)
    for record in records:
        grouped[record.flow_key or "unknown"].append(record)

    flows: list[dict[str, Any]] = []
    for flow_key, items in grouped.items():
        items.sort(key=lambda item: item.timestamp)
        lengths = [item.length for item in items]
        timestamps = [item.timestamp for item in items]
        gaps = [
            round(timestamps[index] - timestamps[index - 1], 6)
            for index in range(1, len(timestamps))
        ]
        flows.append(
            {
                "flow_key": flow_key,
                "src_ip": items[0].src_ip,
                "dst_ip": items[0].dst_ip,
                "src_port": items[0].src_port,
                "dst_port": items[0].dst_port,
                "transport_protocol": items[0].transport_protocol,
                "application_protocols": sorted(
                    {
                        item.application_protocol
                        for item in items
                        if item.application_protocol
                    }
                ),
                "packet_count": len(items),
                "byte_count": sum(lengths),
                "packet_length_distribution": {
                    "min": min(lengths),
                    "max": max(lengths),
                    "avg": round(sum(lengths) / len(lengths), 2),
                },
                "inter_arrival": {
                    "count": len(gaps),
                    "avg": round(sum(gaps) / len(gaps), 6) if gaps else 0.0,
                    "max": max(gaps) if gaps else 0.0,
                },
                "payload_features": {
                    "avg_payload_size": round(
                        sum(item.payload_size for item in items) / len(items),
                        2,
                    ),
                    "avg_entropy": round(
                        sum(item.payload_entropy for item in items) / len(items),
                        4,
                    ),
                    "avg_ascii_ratio": round(
                        sum(item.payload_ascii_ratio for item in items) / len(items),
                        4,
                    ),
                },
                "start_time": items[0].timestamp,
                "end_time": items[-1].timestamp,
            }
        )
    flows.sort(key=lambda item: item["packet_count"], reverse=True)
    return flows
