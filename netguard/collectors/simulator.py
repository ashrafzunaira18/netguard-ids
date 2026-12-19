"""Traffic simulator for realistic baseline flows and on-demand attack scenarios."""

from __future__ import annotations

import random
import threading
import time
from typing import Optional

from netguard.engine import DetectionEngine
from netguard.models import FlowEvent, Protocol, SourceType

SCENARIOS = (
    "vertical_port_scan",
    "horizontal_port_scan",
    "traffic_flood",
    "brute_force",
    "signature_hit",
)


class TrafficSimulator:
    """Generates normal source -> destination flows and simulated intrusion scenarios."""

    def __init__(self, engine: DetectionEngine, interval: float = 1.5) -> None:
        self.engine = engine
        self.interval = interval
        self._running = False
        self._thread: Optional[threading.Thread] = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start_background(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(
            target=self._background_loop, daemon=True, name="traffic-simulator"
        )
        self._thread.start()

    def stop_background(self) -> None:
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self._thread = None

    def _background_loop(self) -> None:
        internal_hosts = ["10.0.1.15", "10.0.1.22", "10.0.1.38", "192.168.1.50"]
        destinations = [
            ("93.184.216.34", 443, Protocol.TCP, "chrome.exe"),
            ("1.1.1.1", 53, Protocol.UDP, "svchost.exe"),
            ("10.0.2.10", 5432, Protocol.TCP, "python.exe"),
            ("172.217.14.206", 443, Protocol.TCP, "msedge.exe"),
            ("10.0.2.25", 8080, Protocol.TCP, "node.exe"),
        ]
        while self._running:
            src_ip = random.choice(internal_hosts)
            dst_ip, dst_port, proto, proc = random.choice(destinations)
            flow = FlowEvent(
                src_ip=src_ip,
                src_port=random.randint(49152, 65535),
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=proto,
                state="ESTABLISHED" if proto == Protocol.TCP else "NONE",
                bytes_sent=random.randint(120, 4096),
                bytes_recv=random.randint(256, 16384),
                packet_count=random.randint(1, 6),
                process_name=proc,
                source_type=SourceType.SIMULATOR,
            )
            self.engine.process_flow(flow)
            time.sleep(self.interval)

    def run_scenario(self, scenario: str) -> dict[str, int]:
        """Executes a named attack scenario synchronously and returns counts of flows & alerts."""
        if scenario not in SCENARIOS:
            raise ValueError(f"Unknown scenario '{scenario}'. Valid: {', '.join(SCENARIOS)}")

        flows_sent = 0
        alerts_triggered = 0

        if scenario == "vertical_port_scan":
            attacker = "203.0.113.45"
            target = "10.0.1.15"
            ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 8080]
            for port in ports:
                flow = FlowEvent(
                    src_ip=attacker,
                    src_port=random.randint(40000, 60000),
                    dst_ip=target,
                    dst_port=port,
                    protocol=Protocol.TCP,
                    state="SYN_SENT",
                    packet_count=1,
                    source_type=SourceType.SIMULATOR,
                )
                alerts_triggered += len(self.engine.process_flow(flow))
                flows_sent += 1

        elif scenario == "horizontal_port_scan":
            attacker = "198.51.100.77"
            for host_last_octet in range(10, 20):
                flow = FlowEvent(
                    src_ip=attacker,
                    src_port=random.randint(40000, 60000),
                    dst_ip=f"10.0.1.{host_last_octet}",
                    dst_port=22,
                    protocol=Protocol.TCP,
                    state="SYN_SENT",
                    packet_count=1,
                    source_type=SourceType.SIMULATOR,
                )
                alerts_triggered += len(self.engine.process_flow(flow))
                flows_sent += 1

        elif scenario == "traffic_flood":
            attacker = "192.0.2.99"
            target = "10.0.1.10"
            for _ in range(42):
                flow = FlowEvent(
                    src_ip=attacker,
                    src_port=random.randint(1024, 65535),
                    dst_ip=target,
                    dst_port=80,
                    protocol=Protocol.TCP,
                    state="SYN_SENT",
                    bytes_sent=64,
                    packet_count=12,
                    source_type=SourceType.SIMULATOR,
                )
                alerts_triggered += len(self.engine.process_flow(flow))
                flows_sent += 1

        elif scenario == "brute_force":
            attacker = "91.132.147.20"
            target = "10.0.1.15"
            for _ in range(10):
                flow = FlowEvent(
                    src_ip=attacker,
                    src_port=random.randint(35000, 65000),
                    dst_ip=target,
                    dst_port=22,
                    protocol=Protocol.TCP,
                    state="SYN_SENT",
                    bytes_sent=180,
                    packet_count=3,
                    source_type=SourceType.SIMULATOR,
                )
                alerts_triggered += len(self.engine.process_flow(flow))
                flows_sent += 1

        elif scenario == "signature_hit":
            samples = [
                FlowEvent(
                    src_ip="10.0.1.22",
                    src_port=51234,
                    dst_ip="185.220.101.42",
                    dst_port=443,
                    protocol=Protocol.TCP,
                    state="ESTABLISHED",
                    process_name="suspicious.exe",
                    source_type=SourceType.SIMULATOR,
                ),
                FlowEvent(
                    src_ip="10.0.1.38",
                    src_port=52010,
                    dst_ip="172.16.0.9",
                    dst_port=4444,
                    protocol=Protocol.TCP,
                    state="ESTABLISHED",
                    process_name="nc.exe",
                    source_type=SourceType.SIMULATOR,
                ),
                FlowEvent(
                    src_ip="203.0.113.88",
                    src_port=48100,
                    dst_ip="10.0.2.25",
                    dst_port=8080,
                    protocol=Protocol.TCP,
                    state="ESTABLISHED",
                    payload_preview="GET /login?user=admin' UNION SELECT * FROM users--",
                    source_type=SourceType.SIMULATOR,
                ),
            ]
            for flow in samples:
                alerts_triggered += len(self.engine.process_flow(flow))
                flows_sent += 1

        return {"flows_sent": flows_sent, "alerts_triggered": alerts_triggered}
