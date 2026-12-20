"""Port scan detector (vertical and horizontal sweeps)."""

from __future__ import annotations

import threading
from collections import defaultdict, deque
from datetime import datetime

from netguard.models import (
    AlertEvent,
    DetectorConfig,
    DetectorType,
    FlowEvent,
    Severity,
)


class PortScanDetector:
    """Detects vertical (1 src -> many ports on 1 dst) and horizontal (1 src -> many dsts on 1 port) scans."""

    def __init__(self, config: DetectorConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        # (src_ip, dst_ip) -> deque[(ts_epoch, dst_port)]
        self._vertical: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(deque)
        # (src_ip, dst_port) -> deque[(ts_epoch, dst_ip)]
        self._horizontal: dict[tuple[str, int], deque[tuple[float, str]]] = defaultdict(deque)
        # cooldown tracking: key -> last_alert_epoch
        self._cooldowns: dict[str, float] = {}

    def _in_cooldown(self, key: str, now: float) -> bool:
        last = self._cooldowns.get(key)
        if last is not None and (now - last) < self.config.alert_cooldown_sec:
            return True
        return False

    def inspect(self, flow: FlowEvent) -> list[AlertEvent]:
        if flow.dst_port == 0:
            return []
        # Ignore TCP reply/teardown packets so server responses to ephemeral ports don't look like scans
        if flow.state in ("SYN_ACK", "RST_ACK", "FIN_WAIT", "FIN", "RST"):
            return []

        now = flow.timestamp.timestamp()
        alerts: list[AlertEvent] = []

        with self._lock:
            # 1. Vertical port scan: same src_ip -> same dst_ip, many distinct dst_ports
            v_key = (flow.src_ip, flow.dst_ip)
            v_buf = self._vertical[v_key]
            v_buf.append((now, flow.dst_port))
            v_cutoff = now - self.config.vertical_scan_window_sec
            while v_buf and v_buf[0][0] < v_cutoff:
                v_buf.popleft()

            distinct_ports = {p for _, p in v_buf}
            if len(distinct_ports) >= self.config.vertical_scan_port_threshold:
                cd_key = f"vscan:{flow.src_ip}->{flow.dst_ip}"
                if not self._in_cooldown(cd_key, now):
                    self._cooldowns[cd_key] = now
                    sample_ports = sorted(distinct_ports)[:15]
                    alerts.append(
                        AlertEvent(
                            timestamp=flow.timestamp,
                            rule_id="det_vertical_port_scan",
                            detector=DetectorType.PORT_SCAN,
                            severity=Severity.HIGH,
                            src_ip=flow.src_ip,
                            dst_ip=flow.dst_ip,
                            dst_port=flow.dst_port,
                            protocol=flow.protocol,
                            summary=(
                                f"Vertical port scan detected: {flow.src_ip} probed "
                                f"{len(distinct_ports)} ports on {flow.dst_ip} "
                                f"within {self.config.vertical_scan_window_sec:.0f}s"
                            ),
                            details={
                                "scan_type": "vertical",
                                "unique_ports": len(distinct_ports),
                                "sample_ports": sample_ports,
                                "window_sec": self.config.vertical_scan_window_sec,
                            },
                        )
                    )

            # 2. Horizontal port scan: same src_ip -> same dst_port across many dst_ips
            h_key = (flow.src_ip, flow.dst_port)
            h_buf = self._horizontal[h_key]
            h_buf.append((now, flow.dst_ip))
            h_cutoff = now - self.config.horizontal_scan_window_sec
            while h_buf and h_buf[0][0] < h_cutoff:
                h_buf.popleft()

            distinct_hosts = {h for _, h in h_buf}
            if len(distinct_hosts) >= self.config.horizontal_scan_host_threshold:
                cd_key = f"hscan:{flow.src_ip}:{flow.dst_port}"
                if not self._in_cooldown(cd_key, now):
                    self._cooldowns[cd_key] = now
                    alerts.append(
                        AlertEvent(
                            timestamp=flow.timestamp,
                            rule_id="det_horizontal_port_scan",
                            detector=DetectorType.PORT_SCAN,
                            severity=Severity.HIGH,
                            src_ip=flow.src_ip,
                            dst_ip=flow.dst_ip,
                            dst_port=flow.dst_port,
                            protocol=flow.protocol,
                            summary=(
                                f"Horizontal port scan detected: {flow.src_ip} swept port "
                                f"{flow.dst_port} across {len(distinct_hosts)} hosts "
                                f"within {self.config.horizontal_scan_window_sec:.0f}s"
                            ),
                            details={
                                "scan_type": "horizontal",
                                "unique_hosts": len(distinct_hosts),
                                "sample_hosts": sorted(distinct_hosts)[:10],
                                "target_port": flow.dst_port,
                                "window_sec": self.config.horizontal_scan_window_sec,
                            },
                        )
                    )

        return alerts
