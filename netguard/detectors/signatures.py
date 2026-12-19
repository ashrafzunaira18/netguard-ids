"""Rule-based signature detector (blacklisted IPs/CIDRs, risky ports, payload regex)."""

from __future__ import annotations

import ipaddress
import re
from typing import Callable

from netguard.models import (
    AlertEvent,
    DetectorType,
    FlowEvent,
    SignatureRule,
)


def _ip_matches(ip_str: str, pattern: str) -> bool:
    if ip_str == pattern:
        return True
    if "/" in pattern:
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            addr = ipaddress.ip_address(ip_str)
            return addr in net
        except ValueError:
            return False
    return False


class SignatureDetector:
    """Evaluates FlowEvents against active SignatureRules."""

    def __init__(self, rules_provider: Callable[[], list[SignatureRule]]) -> None:
        self._rules_provider = rules_provider

    def inspect(self, flow: FlowEvent) -> list[AlertEvent]:
        alerts: list[AlertEvent] = []
        rules = self._rules_provider()

        for rule in rules:
            if not rule.enabled:
                continue

            matched_reasons: list[str] = []

            # 1. Blacklisted IP / CIDR check (source or destination)
            for ip_pat in rule.blocked_ips:
                if _ip_matches(flow.src_ip, ip_pat):
                    matched_reasons.append(f"Blacklisted source IP ({flow.src_ip} matches {ip_pat})")
                    break
                if _ip_matches(flow.dst_ip, ip_pat):
                    matched_reasons.append(f"Blacklisted destination IP ({flow.dst_ip} matches {ip_pat})")
                    break

            # 2. Risky destination port check
            if flow.dst_port in rule.risky_ports:
                matched_reasons.append(f"Risky destination port ({flow.dst_port})")

            # 3. Payload regex pattern check
            if flow.payload_preview and rule.payload_patterns:
                for pat in rule.payload_patterns:
                    try:
                        if re.search(pat, flow.payload_preview):
                            matched_reasons.append(f"Payload matched pattern '{pat}'")
                            break
                    except re.error:
                        if pat.lower() in flow.payload_preview.lower():
                            matched_reasons.append(f"Payload matched substring '{pat}'")
                            break

            if matched_reasons:
                alerts.append(
                    AlertEvent(
                        timestamp=flow.timestamp,
                        rule_id=rule.id,
                        detector=DetectorType.SIGNATURE,
                        severity=rule.severity,
                        src_ip=flow.src_ip,
                        dst_ip=flow.dst_ip,
                        dst_port=flow.dst_port,
                        protocol=flow.protocol,
                        summary=(
                            f"Signature '{rule.name}' triggered on "
                            f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}: "
                            f"{'; '.join(matched_reasons)}"
                        ),
                        details={
                            "rule_name": rule.name,
                            "reasons": matched_reasons,
                            "payload_preview": flow.payload_preview,
                        },
                    )
                )

        return alerts
