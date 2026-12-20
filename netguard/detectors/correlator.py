"""Multi-stage alert correlation across detectors for the same source IP."""

from __future__ import annotations

import threading
from collections import defaultdict, deque

from netguard.models import (
    AlertEvent,
    DetectorConfig,
    DetectorType,
    Severity,
)


class AlertCorrelator:
    """Correlates distinct attack stages from the same src_ip into a high-priority incident."""

    def __init__(self, config: DetectorConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        # src_ip -> deque[(ts_epoch, detector_value, alert_id, dst_ip)]
        self._history: dict[str, deque[tuple[float, str, str, str]]] = defaultdict(deque)
        self._cooldowns: dict[str, float] = {}

    def correlate(self, new_alerts: list[AlertEvent]) -> list[AlertEvent]:
        """Inspects newly generated alerts and emits a CRITICAL correlated alert if >=2 stages occur."""
        if not new_alerts:
            return []

        correlated: list[AlertEvent] = []

        with self._lock:
            for alert in new_alerts:
                if alert.detector == DetectorType.CORRELATED:
                    continue

                now = alert.timestamp.timestamp()
                buf = self._history[alert.src_ip]
                buf.append((now, alert.detector.value, alert.id, alert.dst_ip))

                cutoff = now - self.config.correlation_window_sec
                while buf and buf[0][0] < cutoff:
                    buf.popleft()

                distinct_stages = sorted({item[1] for item in buf})
                if len(distinct_stages) < 2:
                    continue

                last_cd = self._cooldowns.get(alert.src_ip)
                if last_cd is not None and (now - last_cd) < self.config.alert_cooldown_sec:
                    continue

                self._cooldowns[alert.src_ip] = now
                dst_ips = sorted({item[3] for item in buf})
                related_ids = [item[2] for item in buf][-10:]

                correlated.append(
                    AlertEvent(
                        timestamp=alert.timestamp,
                        rule_id="det_multi_stage_correlation",
                        detector=DetectorType.CORRELATED,
                        severity=Severity.CRITICAL,
                        src_ip=alert.src_ip,
                        dst_ip=alert.dst_ip,
                        dst_port=alert.dst_port,
                        protocol=alert.protocol,
                        summary=(
                            f"Multi-stage intrusion correlated from {alert.src_ip}: "
                            f"{' -> '.join(distinct_stages)} targeting {', '.join(dst_ips[:3])}"
                        ),
                        details={
                            "stages": distinct_stages,
                            "target_ips": dst_ips,
                            "related_alert_ids": related_ids,
                            "window_sec": self.config.correlation_window_sec,
                        },
                    )
                )

        return correlated
