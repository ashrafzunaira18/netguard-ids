"""Traffic flood (DoS) and brute-force rate-limiting detector."""

from __future__ import annotations

import threading
from collections import defaultdict, deque

from netguard.models import (
    AlertEvent,
    DetectorConfig,
    DetectorType,
    FlowEvent,
    Severity,
)


class RateFloodDetector:
    """Detects high-rate source-to-destination floods and authentication brute-force bursts."""

    def __init__(self, config: DetectorConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        # (src_ip, dst_ip) -> deque[(ts_epoch, packet_count)]
        self._flood: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        # (src_ip, dst_ip, dst_port) -> deque[ts_epoch]
        self._brute: dict[tuple[str, str, int], deque[float]] = defaultdict(deque)
        self._cooldowns: dict[str, float] = {}

    def _in_cooldown(self, key: str, now: float) -> bool:
        last = self._cooldowns.get(key)
        return last is not None and (now - last) < self.config.alert_cooldown_sec

    def inspect(self, flow: FlowEvent) -> list[AlertEvent]:
        now = flow.timestamp.timestamp()
        alerts: list[AlertEvent] = []

        with self._lock:
            # 1. Traffic flood / DoS check per src -> dst pair (ignore TCP reply/teardown packets)
            if flow.state not in ("SYN_ACK", "RST_ACK", "RST", "FIN"):
                f_key = (flow.src_ip, flow.dst_ip)
                f_buf = self._flood[f_key]
                f_buf.append((now, flow.packet_count))
                f_cutoff = now - self.config.flood_window_sec
                while f_buf and f_buf[0][0] < f_cutoff:
                    f_buf.popleft()

                total_events = len(f_buf)
                total_packets = sum(p for _, p in f_buf)
                if total_events >= self.config.flood_event_threshold:
                    cd_key = f"flood:{flow.src_ip}->{flow.dst_ip}"
                    if not self._in_cooldown(cd_key, now):
                        self._cooldowns[cd_key] = now
                        rate = total_events / max(self.config.flood_window_sec, 0.1)
                        alerts.append(
                            AlertEvent(
                                timestamp=flow.timestamp,
                                rule_id="det_traffic_flood",
                                detector=DetectorType.FLOOD,
                                severity=Severity.CRITICAL,
                                src_ip=flow.src_ip,
                                dst_ip=flow.dst_ip,
                                dst_port=flow.dst_port,
                                protocol=flow.protocol,
                                summary=(
                                    f"Traffic flood detected: {flow.src_ip} -> {flow.dst_ip} "
                                    f"({total_events} flows / {total_packets} pkts in "
                                    f"{self.config.flood_window_sec:.0f}s, {rate:.1f} flows/s)"
                                ),
                                details={
                                    "flow_count": total_events,
                                    "packet_count": total_packets,
                                    "window_sec": self.config.flood_window_sec,
                                    "rate_per_sec": round(rate, 2),
                                },
                            )
                        )

            # 2. Brute-force rate-limit check on sensitive auth/admin ports
            if (
                flow.dst_port in self.config.brute_force_ports
                and flow.state not in ("SYN_ACK", "RST_ACK", "RST", "FIN")
            ):
                b_key = (flow.src_ip, flow.dst_ip, flow.dst_port)
                b_buf = self._brute[b_key]
                b_buf.append(now)
                b_cutoff = now - self.config.brute_force_window_sec
                while b_buf and b_buf[0] < b_cutoff:
                    b_buf.popleft()

                if len(b_buf) >= self.config.brute_force_attempt_threshold:
                    cd_key = f"brute:{flow.src_ip}->{flow.dst_ip}:{flow.dst_port}"
                    if not self._in_cooldown(cd_key, now):
                        self._cooldowns[cd_key] = now
                        alerts.append(
                            AlertEvent(
                                timestamp=flow.timestamp,
                                rule_id="det_brute_force",
                                detector=DetectorType.BRUTE_FORCE,
                                severity=Severity.HIGH,
                                src_ip=flow.src_ip,
                                dst_ip=flow.dst_ip,
                                dst_port=flow.dst_port,
                                protocol=flow.protocol,
                                summary=(
                                    f"Brute-force burst detected: {flow.src_ip} made "
                                    f"{len(b_buf)} attempts to {flow.dst_ip}:{flow.dst_port} "
                                    f"in {self.config.brute_force_window_sec:.0f}s"
                                ),
                                details={
                                    "attempts": len(b_buf),
                                    "target_port": flow.dst_port,
                                    "window_sec": self.config.brute_force_window_sec,
                                },
                            )
                        )

        return alerts
