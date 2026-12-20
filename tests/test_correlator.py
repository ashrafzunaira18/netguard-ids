"""Tests for multi-stage alert correlation."""

from datetime import datetime, timedelta, timezone

from netguard.detectors.correlator import AlertCorrelator
from netguard.engine import DetectionEngine
from netguard.models import (
    AlertEvent,
    DetectorConfig,
    DetectorType,
    FlowEvent,
    Protocol,
    Severity,
)
from netguard.storage import Storage


def test_correlator_emits_critical_alert_on_two_distinct_stages():
    cfg = DetectorConfig(correlation_window_sec=120, alert_cooldown_sec=30)
    correlator = AlertCorrelator(cfg)
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    a1 = AlertEvent(
        timestamp=t0,
        rule_id="det_vertical_port_scan",
        detector=DetectorType.PORT_SCAN,
        severity=Severity.HIGH,
        src_ip="203.0.113.50",
        dst_ip="10.0.1.15",
        dst_port=22,
        summary="Port scan",
    )
    # Single stage should not correlate
    assert correlator.correlate([a1]) == []

    # Same stage again should not correlate
    a1_dup = a1.model_copy(update={"id": "alt_dup", "timestamp": t0 + timedelta(seconds=5)})
    assert correlator.correlate([a1_dup]) == []

    # Second distinct stage (brute force) from same src_ip should correlate
    a2 = AlertEvent(
        timestamp=t0 + timedelta(seconds=10),
        rule_id="det_brute_force",
        detector=DetectorType.BRUTE_FORCE,
        severity=Severity.HIGH,
        src_ip="203.0.113.50",
        dst_ip="10.0.1.15",
        dst_port=22,
        summary="SSH brute force",
    )
    correlated = correlator.correlate([a2])
    assert len(correlated) == 1
    assert correlated[0].detector == DetectorType.CORRELATED
    assert correlated[0].severity == Severity.CRITICAL
    assert set(correlated[0].details["stages"]) == {"port_scan", "brute_force"}


def test_engine_correlates_port_scan_then_brute_force(tmp_path):
    storage = Storage(tmp_path / "corr.db")
    cfg = DetectorConfig(
        vertical_scan_port_threshold=4,
        brute_force_attempt_threshold=4,
        correlation_window_sec=120,
    )
    engine = DetectionEngine(storage, config=cfg)

    attacker = "198.51.100.99"
    target = "10.0.1.20"
    t0 = datetime.now(timezone.utc)

    all_alerts: list[AlertEvent] = []
    # Stage 1: vertical port scan
    for idx, port in enumerate([80, 443, 3306, 8080]):
        all_alerts.extend(
            engine.process_flow(
                FlowEvent(
                    timestamp=t0 + timedelta(seconds=idx * 0.2),
                    src_ip=attacker,
                    src_port=50000 + idx,
                    dst_ip=target,
                    dst_port=port,
                    protocol=Protocol.TCP,
                )
            )
        )

    # Stage 2: SSH brute force from the same attacker
    for idx in range(4):
        all_alerts.extend(
            engine.process_flow(
                FlowEvent(
                    timestamp=t0 + timedelta(seconds=2 + idx * 0.2),
                    src_ip=attacker,
                    src_port=51000 + idx,
                    dst_ip=target,
                    dst_port=22,
                    protocol=Protocol.TCP,
                )
            )
        )

    correlated = [a for a in all_alerts if a.detector == DetectorType.CORRELATED]
    assert len(correlated) >= 1
    assert correlated[0].severity == Severity.CRITICAL
    storage.close()
