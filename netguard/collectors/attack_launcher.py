"""Authorized Live Attack Launcher: sends real network packets to lab targets and correlates captured packets + IDS alerts."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from netguard.collectors.pcap_collector import LivePacketSniffer, has_libpcap
from netguard.engine import DetectionEngine

ATTACK_TYPES = (
    "vertical_port_scan",
    "traffic_flood",
    "ssh_brute_force",
    "sqli_payload",
    "risky_port_probe",
)

AUTHORIZED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("172.28.0.0/24"),
)


def validate_lab_target(target_ip: str) -> str:
    """Restricts attack launches strictly to authorized local/lab networks."""
    cleaned = target_ip.strip()
    if cleaned.lower() == "localhost":
        cleaned = "127.0.0.1"
    else:
        try:
            ipaddress.ip_address(cleaned)
        except ValueError:
            try:
                cleaned = socket.gethostbyname(cleaned)
            except OSError as exc:
                raise ValueError(f"Invalid or unresolvable target: '{target_ip}'") from exc

    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid target IP address: '{target_ip}'") from exc

    if not any(addr in net for net in AUTHORIZED_NETWORKS):
        raise PermissionError(
            f"Target '{cleaned}' is not an authorized lab target. "
            "Allowed: 127.0.0.0/8 (localhost), ::1, or 172.28.0.0/24 (Docker lab)."
        )
    return str(addr)


def _tcp_probe(ip: str, port: int, timeout: float = 0.05, payload: bytes | None = None) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect_ex((ip, port))
        if payload:
            try:
                sock.sendall(payload)
            except OSError:
                pass
    except OSError:
        pass
    finally:
        sock.close()


class LiveAttackLauncher:
    """Launches real network packets against authorized lab targets and correlates captured packets & alerts."""

    def __init__(self, engine: DetectionEngine, sniffer: LivePacketSniffer) -> None:
        self.engine = engine
        self.sniffer = sniffer
        self._lock = threading.Lock()
        self._history: list[dict[str, Any]] = []

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._history[:limit])

    def launch(
        self,
        attack_type: str,
        target_ip: str = "127.0.0.1",
        target_port: int = 80,
    ) -> dict[str, Any]:
        if attack_type not in ATTACK_TYPES:
            raise ValueError(f"Unknown attack_type '{attack_type}'. Valid: {', '.join(ATTACK_TYPES)}")

        resolved_ip = validate_lab_target(target_ip)
        if not (1 <= target_port <= 65535):
            raise ValueError("target_port must be between 1 and 65535")

        if not self.sniffer.is_running and has_libpcap():
            self.sniffer.start()
            time.sleep(0.4)

        launch_id = f"atk_{uuid.uuid4().hex[:8]}"
        started_at = datetime.now(timezone.utc)
        packets_sent = 0

        if attack_type == "vertical_port_scan":
            ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 8080]
            for p in ports:
                _tcp_probe(resolved_ip, p, timeout=0.04)
                packets_sent += 1

        elif attack_type == "traffic_flood":
            for _ in range(80):
                _tcp_probe(resolved_ip, target_port, timeout=0.01)
                packets_sent += 1

        elif attack_type == "ssh_brute_force":
            for _ in range(10):
                _tcp_probe(resolved_ip, 22, timeout=0.04)
                packets_sent += 1

        elif attack_type == "sqli_payload":
            http_req = (
                f"GET /login?user=admin%27%20UNION%20SELECT%201,2-- HTTP/1.1\r\n"
                f"Host: {resolved_ip}\r\n"
                f"User-Agent: sqlmap/1.8\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            # Send via TCP socket (if port is open, e.g. 8001/80, full HTTP payload is sent)
            _tcp_probe(resolved_ip, target_port, timeout=0.2, payload=http_req)
            packets_sent += 1

        elif attack_type == "risky_port_probe":
            for p in (23, 4444):
                _tcp_probe(resolved_ip, p, timeout=0.05)
                packets_sent += 1

        # Wait for live sniffer + SQLite persistence to finish ingesting the captured packets
        deadline = time.monotonic() + 4.0
        recent_flows = []
        recent_alerts = []
        while time.monotonic() < deadline:
            time.sleep(0.2)
            recent_flows = [
                f
                for f in self.engine.storage.list_flows(limit=250, dst_ip=resolved_ip)
                if f.timestamp >= started_at
            ]
            recent_alerts = [
                a
                for a in self.engine.storage.list_alerts(limit=100)
                if a.timestamp >= started_at and (a.dst_ip == resolved_ip or a.src_ip == resolved_ip)
            ]
            if len(recent_flows) >= packets_sent and recent_alerts:
                break

        record = {
            "launch_id": launch_id,
            "attack_type": attack_type,
            "target_ip": resolved_ip,
            "target_port": target_port,
            "started_at": started_at.isoformat(),
            "sniffer_active": self.sniffer.is_running,
            "packets_sent": packets_sent,
            "captured_flows_count": len(recent_flows),
            "captured_flows_sample": [
                {
                    "src_ip": f.src_ip,
                    "src_port": f.src_port,
                    "dst_ip": f.dst_ip,
                    "dst_port": f.dst_port,
                    "protocol": f.protocol.value,
                    "state": f.state,
                }
                for f in recent_flows[:8]
            ],
            "alerts_triggered_count": len(recent_alerts),
            "triggered_alerts": [
                {
                    "id": a.id,
                    "rule_id": a.rule_id,
                    "detector": a.detector.value,
                    "severity": a.severity.value,
                    "src_ip": a.src_ip,
                    "dst_ip": a.dst_ip,
                    "dst_port": a.dst_port,
                    "timestamp": a.timestamp.isoformat(),
                    "summary": a.summary,
                }
                for a in recent_alerts
            ],
        }

        with self._lock:
            self._history.insert(0, record)
            self._history = self._history[:30]

        return record
