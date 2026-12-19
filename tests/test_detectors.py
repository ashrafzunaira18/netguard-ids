"""Unit tests for NetGuard IDS detectors."""

from datetime import datetime, timedelta, timezone

from netguard.detectors import PortScanDetector, RateFloodDetector, SignatureDetector
from netguard.models import (
    DetectorConfig,
    DetectorType,
    FlowEvent,
    Protocol,
    Severity,
    SignatureRule,
)


def _make_flow(
    src_ip: str = "10.0.0.5",
    dst_ip: str = "10.0.0.10",
    dst_port: int = 80,
    ts_offset_sec: float = 0.0,
    payload: str | None = None,
) -> FlowEvent:
    ts = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=ts_offset_sec)
    return FlowEvent(
        timestamp=ts,
        src_ip=src_ip,
        src_port=50000,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=Protocol.TCP,
        payload_preview=payload,
    )


def test_vertical_port_scan_detection_and_cooldown():
    cfg = DetectorConfig(vertical_scan_port_threshold=5, vertical_scan_window_sec=10, alert_cooldown_sec=20)
    det = PortScanDetector(cfg)

    alerts = []
    for i, port in enumerate([22, 80, 443, 3306, 8080, 8443]):
        alerts.extend(det.inspect(_make_flow(dst_port=port, ts_offset_sec=i * 0.5)))

    assert len(alerts) == 1
    assert alerts[0].detector == DetectorType.PORT_SCAN
    assert alerts[0].details["scan_type"] == "vertical"
    assert alerts[0].details["unique_ports"] == 5


def test_horizontal_port_scan_detection():
    cfg = DetectorConfig(horizontal_scan_host_threshold=4, horizontal_scan_window_sec=10)
    det = PortScanDetector(cfg)

    alerts = []
    for i in range(5):
        alerts.extend(det.inspect(_make_flow(dst_ip=f"10.0.1.{10 + i}", dst_port=22, ts_offset_sec=i * 0.2)))

    assert len(alerts) == 1
    assert alerts[0].detector == DetectorType.PORT_SCAN
    assert alerts[0].details["scan_type"] == "horizontal"
    assert alerts[0].details["target_port"] == 22


def test_traffic_flood_detection():
    cfg = DetectorConfig(flood_event_threshold=10, flood_window_sec=5, alert_cooldown_sec=15)
    det = RateFloodDetector(cfg)

    alerts = []
    for i in range(12):
        alerts.extend(det.inspect(_make_flow(dst_port=80, ts_offset_sec=i * 0.1)))

    assert len(alerts) == 1
    assert alerts[0].detector == DetectorType.FLOOD
    assert alerts[0].severity == Severity.CRITICAL


def test_brute_force_detection():
    cfg = DetectorConfig(brute_force_attempt_threshold=5, brute_force_window_sec=15, brute_force_ports=[22])
    det = RateFloodDetector(cfg)

    alerts = []
    for i in range(6):
        alerts.extend(det.inspect(_make_flow(dst_port=22, ts_offset_sec=i * 0.5)))

    assert len(alerts) == 1
    assert alerts[0].detector == DetectorType.BRUTE_FORCE
    assert alerts[0].dst_port == 22


def test_signature_detector_ip_cidr_port_and_payload():
    rules = [
        SignatureRule(
            id="r1",
            name="Blocked Subnet",
            severity=Severity.CRITICAL,
            blocked_ips=["198.51.100.0/24"],
        ),
        SignatureRule(
            id="r2",
            name="Risky Port",
            severity=Severity.HIGH,
            risky_ports=[4444],
        ),
        SignatureRule(
            id="r3",
            name="SQLi Payload",
            severity=Severity.CRITICAL,
            payload_patterns=[r"(?i)union\s+select"],
        ),
    ]
    det = SignatureDetector(rules_provider=lambda: rules)

    a1 = det.inspect(_make_flow(src_ip="198.51.100.42", dst_port=443))
    assert len(a1) == 1 and a1[0].rule_id == "r1"

    a2 = det.inspect(_make_flow(dst_port=4444))
    assert len(a2) == 1 and a2[0].rule_id == "r2"

    a3 = det.inspect(_make_flow(dst_port=80, payload="GET /?q=1 UNION SELECT password FROM users"))
    assert len(a3) == 1 and a3[0].rule_id == "r3"
