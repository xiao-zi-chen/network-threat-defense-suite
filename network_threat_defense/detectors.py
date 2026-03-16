from __future__ import annotations

import statistics
from collections import Counter, defaultdict

from network_threat_defense.config import RULE_THRESHOLDS
from network_threat_defense.models import Alert, PacketRecord


SEVERITY_SCORE = {"low": 25, "medium": 50, "high": 75, "critical": 90}


def _build_alert(
    alert_id: str,
    alert_type: str,
    title: str,
    severity: str,
    tactic: str,
    source: str,
    destination: str | None,
    records: list[PacketRecord],
    confidence: float,
    description: str,
    evidence: dict,
    recommendations: list[str],
) -> Alert:
    return Alert(
        alert_id=alert_id,
        alert_type=alert_type,
        title=title,
        severity=severity,
        tactic=tactic,
        source=source,
        destination=destination,
        start_time=min(record.timestamp for record in records),
        end_time=max(record.timestamp for record in records),
        confidence=confidence,
        description=description,
        evidence=evidence,
        recommendations=recommendations,
    )


def _coeff_variation(values: list[float]) -> float:
    if len(values) < 2:
        return 1.0
    mean = statistics.mean(values)
    if not mean:
        return 1.0
    return statistics.pstdev(values) / mean


def detect_port_scan(records: list[PacketRecord]) -> list[Alert]:
    candidates: dict[str, list[PacketRecord]] = defaultdict(list)
    for record in records:
        if record.transport_protocol != "TCP" or not record.src_ip or not record.dst_port:
            continue
        if not record.tcp_flags or "S" not in record.tcp_flags:
            continue
        candidates[record.src_ip].append(record)

    alerts = []
    for src_ip, items in candidates.items():
        unique_ports = sorted({item.dst_port for item in items if item.dst_port})
        if len(unique_ports) < RULE_THRESHOLDS["port_scan_unique_ports"]:
            continue
        destinations = sorted({item.dst_ip for item in items if item.dst_ip})
        alerts.append(
            _build_alert(
                alert_id=f"port-scan-{src_ip}",
                alert_type="port_scan",
                title="Potential port scan",
                severity="high",
                tactic="Reconnaissance",
                source=src_ip,
                destination=", ".join(destinations[:5]) if destinations else None,
                records=items,
                confidence=0.93,
                description=f"{src_ip} probed {len(unique_ports)} destination ports in a short capture window.",
                evidence={"unique_ports": unique_ports, "destination_count": len(destinations)},
                recommendations=[
                    "Block or rate-limit the scanning source.",
                    "Inspect the probed asset exposure and service banners.",
                    "Enable connection rate limits on sensitive services.",
                ],
            )
        )
    return alerts


def detect_brute_force(records: list[PacketRecord]) -> list[Alert]:
    auth_ports = {21, 22, 23, 25, 80, 110, 143, 389, 443, 445, 3389}
    grouped: dict[tuple[str, str, int], list[PacketRecord]] = defaultdict(list)
    for record in records:
        if not record.src_ip or not record.dst_ip or not record.dst_port:
            continue
        suspicious_http = bool(
            record.http
            and (
                "login" in (record.http.get("path") or "").lower()
                or "auth" in (record.http.get("path") or "").lower()
            )
        )
        if record.dst_port in auth_ports or suspicious_http:
            grouped[(record.src_ip, record.dst_ip, record.dst_port)].append(record)

    alerts = []
    for key, items in grouped.items():
        src_ip, dst_ip, dst_port = key
        attempts = len(items)
        if attempts < RULE_THRESHOLDS["bruteforce_attempts"]:
            continue
        alerts.append(
            _build_alert(
                alert_id=f"bruteforce-{src_ip}-{dst_ip}-{dst_port}",
                alert_type="brute_force",
                title="Potential brute-force activity",
                severity="high",
                tactic="Credential Access",
                source=src_ip,
                destination=f"{dst_ip}:{dst_port}",
                records=items,
                confidence=0.84,
                description=f"{src_ip} repeatedly targeted {dst_ip}:{dst_port} with {attempts} auth-related attempts.",
                evidence={"attempts": attempts, "port": dst_port},
                recommendations=[
                    "Temporarily block the source IP and rotate exposed credentials.",
                    "Review authentication logs for successful compromise.",
                    "Enable MFA and connection throttling on the target service.",
                ],
            )
        )
    return alerts


def detect_dns_anomaly(records: list[PacketRecord]) -> list[Alert]:
    grouped: dict[str, list[PacketRecord]] = defaultdict(list)
    for record in records:
        if record.application_protocol == "DNS" and record.src_ip and record.dns:
            if record.dns.get("qr", 0) == 0:
                grouped[record.src_ip].append(record)

    alerts = []
    for src_ip, items in grouped.items():
        query_names = [item.dns.get("query") for item in items if item.dns and item.dns.get("query")]
        nxdomain = [item for item in items if item.dns and int(item.dns.get("rcode", 0) or 0) == 3]
        suspicious_names = [
            name for name in query_names if len(name) > 24 and len(set(name.replace(".", ""))) > 10
        ]
        if (
            len(items) < RULE_THRESHOLDS["dns_query_burst"]
            and len(nxdomain) < RULE_THRESHOLDS["dns_nxdomain"]
            and len(suspicious_names) < 3
        ):
            continue
        alerts.append(
            _build_alert(
                alert_id=f"dns-anomaly-{src_ip}",
                alert_type="dns_anomaly",
                title="Potential DNS anomaly",
                severity="medium",
                tactic="Command and Control",
                source=src_ip,
                destination="DNS infrastructure",
                records=items,
                confidence=0.81,
                description=f"{src_ip} generated bursty or suspicious DNS lookups that deviate from common resolver behavior.",
                evidence={
                    "query_count": len(items),
                    "nxdomain_count": len(nxdomain),
                    "sample_queries": query_names[:10],
                },
                recommendations=[
                    "Inspect the queried domains for DGA or tunneling behavior.",
                    "Apply DNS sinkholing or policy-based blocking if domains are malicious.",
                    "Review the endpoint for malware beaconing.",
                ],
            )
        )
    return alerts


def detect_arp_attacks(records: list[PacketRecord]) -> list[Alert]:
    arp_records = [record for record in records if record.application_protocol == "ARP" and record.arp]
    alerts: list[Alert] = []
    if not arp_records:
        return alerts

    replies = [record for record in arp_records if int(record.arp.get("operation", 0)) == 2]
    requests = [record for record in arp_records if int(record.arp.get("operation", 0)) == 1]

    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    mac_to_ips: dict[str, set[str]] = defaultdict(set)
    request_targets: dict[str, set[str]] = defaultdict(set)
    counter_by_mac = Counter()
    invalid_records: list[PacketRecord] = []
    unsolicited_replies: dict[tuple[str, str], list[PacketRecord]] = defaultdict(list)

    for record in arp_records:
        hwsrc = (record.arp or {}).get("hwsrc")
        psrc = (record.arp or {}).get("psrc")
        pdst = (record.arp or {}).get("pdst")
        if hwsrc:
            counter_by_mac[hwsrc] += 1
            if psrc:
                mac_to_ips[hwsrc].add(psrc)
        if psrc and hwsrc:
            ip_to_macs[psrc].add(hwsrc)
        if int(record.arp.get("operation", 0)) == 1 and hwsrc and pdst:
            request_targets[hwsrc].add(pdst)
        if int(record.arp.get("operation", 0)) == 2 and hwsrc and psrc and record.dst_mac == "ff:ff:ff:ff:ff:ff":
            unsolicited_replies[(hwsrc, psrc)].append(record)
        if (
            record.dst_mac == "ff:ff:ff:ff:ff:ff" and int(record.arp.get("operation", 0)) == 2
        ) or psrc in (None, "0.0.0.0") or hwsrc in (None, "00:00:00:00:00:00"):
            invalid_records.append(record)

    for claimed_ip, macs in ip_to_macs.items():
        if len(macs) < 2:
            continue
        relevant = [record for record in replies if (record.arp or {}).get("psrc") == claimed_ip]
        alerts.append(
            _build_alert(
                alert_id=f"arp-spoof-{claimed_ip}",
                alert_type="arp_spoof",
                title="Potential ARP spoofing",
                severity="critical",
                tactic="Adversary-in-the-Middle",
                source=claimed_ip,
                destination=None,
                records=relevant,
                confidence=0.96,
                description=f"Multiple MAC addresses claimed the same IP address {claimed_ip}.",
                evidence={"claimed_ip": claimed_ip, "macs": sorted(macs)},
                recommendations=[
                    "Enable DHCP snooping and dynamic ARP inspection.",
                    "Validate gateway MAC addresses on the affected segment.",
                    "Quarantine the suspicious host and capture a responder trace.",
                ],
            )
        )

    for key, relevant in unsolicited_replies.items():
        src_mac, claimed_ip = key
        if len(relevant) < 5:
            continue
        alerts.append(
            _build_alert(
                alert_id=f"arp-spoof-unsolicited-{src_mac}-{claimed_ip}",
                alert_type="arp_spoof",
                title="Potential ARP spoofing",
                severity="high",
                tactic="Adversary-in-the-Middle",
                source=src_mac,
                destination=claimed_ip,
                records=relevant,
                confidence=0.88,
                description=f"{src_mac} sent repeated unsolicited ARP replies claiming {claimed_ip}.",
                evidence={"claimed_ip": claimed_ip, "unsolicited_reply_count": len(relevant)},
                recommendations=[
                    "Validate whether the claiming MAC is the legitimate owner of the advertised IP.",
                    "Inspect endpoints for ARP cache poisoning symptoms.",
                    "Enable ARP inspection or pin trusted gateway mappings.",
                ],
            )
        )

    for src_mac, targets in request_targets.items():
        if len(targets) < RULE_THRESHOLDS["arp_scan_targets"]:
            continue
        relevant = [record for record in requests if (record.arp or {}).get("hwsrc") == src_mac]
        alerts.append(
            _build_alert(
                alert_id=f"arp-scan-{src_mac}",
                alert_type="arp_scan",
                title="Potential ARP scan",
                severity="medium",
                tactic="Discovery",
                source=src_mac,
                destination="local broadcast domain",
                records=relevant,
                confidence=0.87,
                description=f"{src_mac} queried {len(targets)} ARP targets, consistent with local network discovery.",
                evidence={"target_count": len(targets), "targets": sorted(list(targets))[:20]},
                recommendations=[
                    "Identify the endpoint performing the ARP sweep.",
                    "Restrict L2 scanning from untrusted hosts.",
                    "Review whether the scan is part of authorized asset discovery.",
                ],
            )
        )

    for src_mac, total in counter_by_mac.items():
        if total < RULE_THRESHOLDS["arp_flood_packets"]:
            continue
        relevant = [record for record in arp_records if (record.arp or {}).get("hwsrc") == src_mac]
        alerts.append(
            _build_alert(
                alert_id=f"arp-flood-{src_mac}",
                alert_type="arp_flood",
                title="Potential ARP flood",
                severity="high",
                tactic="Impact",
                source=src_mac,
                destination="local segment",
                records=relevant,
                confidence=0.9,
                description=f"{src_mac} emitted {total} ARP frames during the capture window.",
                evidence={"packet_count": total},
                recommendations=[
                    "Rate-limit ARP traffic on access switches.",
                    "Inspect the host for flood or poisoning tools.",
                    "Check for service degradation or packet loss on the segment.",
                ],
            )
        )

    if invalid_records:
        alerts.append(
            _build_alert(
                alert_id="arp-invalid-abuse",
                alert_type="arp_invalid_abuse",
                title="Invalid or abusive ARP usage",
                severity="medium",
                tactic="Defense Evasion",
                source=invalid_records[0].src_mac or "unknown",
                destination="broadcast domain",
                records=invalid_records,
                confidence=0.74,
                description="Malformed ARP replies or zero-address claims were observed.",
                evidence={"count": len(invalid_records)},
                recommendations=[
                    "Inspect ARP frames for malformed poisoning attempts.",
                    "Drop invalid ARP at the switch or host firewall.",
                    "Correlate with spoofing indicators on the same segment.",
                ],
            )
        )

    for src_mac, claimed_ips in mac_to_ips.items():
        if len(claimed_ips) < 2:
            continue
        gateway_like = [ip for ip in claimed_ips if ip.endswith(".1")]
        if not gateway_like:
            continue
        relevant = [record for record in replies if (record.arp or {}).get("hwsrc") == src_mac]
        alerts.append(
            _build_alert(
                alert_id=f"arp-mitm-{src_mac}",
                alert_type="arp_mitm",
                title="Potential ARP man-in-the-middle",
                severity="critical",
                tactic="Adversary-in-the-Middle",
                source=src_mac,
                destination="local peers",
                records=relevant,
                confidence=0.91,
                description=f"{src_mac} advertised multiple IP identities including a likely gateway address.",
                evidence={"claimed_ips": sorted(claimed_ips)},
                recommendations=[
                    "Verify the default gateway MAC on endpoints and switches.",
                    "Isolate the host and rotate sensitive sessions that traversed the segment.",
                    "Enable static ARP or inspection controls for privileged assets.",
                ],
            )
        )
    return alerts


def detect_statistical_anomalies(records: list[PacketRecord]) -> list[Alert]:
    alerts: list[Alert] = []
    if not records:
        return alerts

    bucket_packets: dict[int, list[PacketRecord]] = defaultdict(list)
    for record in records:
        bucket_packets[int(record.timestamp)].append(record)

    counts = [len(bucket) for bucket in bucket_packets.values()]
    if counts:
        mean = statistics.mean(counts)
        stdev = statistics.pstdev(counts) if len(counts) > 1 else 0
        burst_threshold = max(RULE_THRESHOLDS["traffic_burst_min_packets"], int(mean + 3 * stdev))
        burst_buckets = [
            (second, bucket) for second, bucket in bucket_packets.items() if len(bucket) >= burst_threshold
        ]
        if burst_buckets:
            burst_records = [record for _, bucket in burst_buckets for record in bucket]
            top_sources = Counter(record.src_ip or record.src_mac for record in burst_records).most_common(5)
            alerts.append(
                _build_alert(
                    alert_id="traffic-burst",
                    alert_type="traffic_burst",
                    title="Traffic burst anomaly",
                    severity="medium",
                    tactic="Impact",
                    source=top_sources[0][0] or "unknown",
                    destination="multiple assets",
                    records=burst_records,
                    confidence=0.79,
                    description="Traffic volume exceeded the dynamic baseline for at least one time bucket.",
                    evidence={
                        "burst_threshold_packets_per_second": burst_threshold,
                        "burst_seconds": [second for second, _ in burst_buckets],
                        "top_sources": top_sources,
                    },
                    recommendations=[
                        "Confirm whether the burst is expected backup, sync, or scan activity.",
                        "Apply rate limiting or segmentation if the burst is disruptive.",
                        "Inspect high-volume endpoints for DDoS or worm behavior.",
                    ],
                )
            )

    grouped: dict[str, list[PacketRecord]] = defaultdict(list)
    for record in records:
        if record.flow_key:
            grouped[record.flow_key].append(record)

    for flow_key, items in grouped.items():
        if len(items) < RULE_THRESHOLDS["heartbeat_min_packets"]:
            continue
        items.sort(key=lambda item: item.timestamp)
        intervals = [
            round(items[index].timestamp - items[index - 1].timestamp, 4)
            for index in range(1, len(items))
        ]
        if not intervals:
            continue
        coeff = _coeff_variation(intervals)
        avg_payload = sum(item.payload_size for item in items) / len(items)
        if coeff < 0.15 and 1 <= statistics.mean(intervals) <= 120 and avg_payload <= 300:
            alerts.append(
                _build_alert(
                    alert_id=f"periodic-heartbeat-{abs(hash(flow_key))}",
                    alert_type="periodic_heartbeat",
                    title="Periodic heartbeat anomaly",
                    severity="low",
                    tactic="Command and Control",
                    source=items[0].src_ip or items[0].src_mac or "unknown",
                    destination=items[0].dst_ip or items[0].dst_mac,
                    records=items,
                    confidence=0.7,
                    description="A low-variance periodic flow was observed, consistent with beaconing or heartbeat traffic.",
                    evidence={
                        "flow_key": flow_key,
                        "mean_interval": round(statistics.mean(intervals), 4),
                        "coefficient_of_variation": round(coeff, 4),
                    },
                    recommendations=[
                        "Review whether the flow belongs to approved monitoring agents.",
                        "Inspect endpoint processes that own the connection.",
                        "Correlate the beacon with DNS or proxy activity.",
                    ],
                )
            )
    return alerts


def detect_rule_based(records: list[PacketRecord]) -> list[Alert]:
    alerts = []
    alerts.extend(detect_port_scan(records))
    alerts.extend(detect_brute_force(records))
    alerts.extend(detect_dns_anomaly(records))
    alerts.extend(detect_arp_attacks(records))
    alerts.sort(key=lambda alert: (SEVERITY_SCORE.get(alert.severity, 0), alert.confidence), reverse=True)
    return alerts


def detect_all(records: list[PacketRecord]) -> list[Alert]:
    alerts = detect_rule_based(records)
    alerts.extend(detect_statistical_anomalies(records))
    alerts.sort(key=lambda alert: (SEVERITY_SCORE.get(alert.severity, 0), alert.confidence), reverse=True)
    return alerts


def severity_to_score(severity: str) -> int:
    return SEVERITY_SCORE.get(severity, 20)
