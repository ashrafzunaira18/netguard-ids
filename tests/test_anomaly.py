"""Tests for ML Isolation Forest anomaly detection."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from netguard.api import create_app
from netguard.detectors.anomaly import AnomalyDetector
from netguard.models import DetectorConfig, DetectorType, FlowEvent, Protocol


def _normal_flow(idx: int) -> FlowEvent:
    return FlowEvent(
        timestamp=datetime.now(timezone.utc),
        src_ip="10.0.1.15",
        src_port=50000 + (idx % 100),
        dst_ip="93.184.216.34",
        dst_port=443,
        protocol=Protocol.TCP,
        bytes_sent=420 + (idx % 50),
        bytes_recv=1200 + (idx % 100),
        packet_count=3,
    )


def test_isolation_forest_detects_extreme_anomaly():
    cfg = DetectorConfig(ml_min_training_samples=20, ml_anomaly_contamination=0.05)
    det = AnomalyDetector(cfg)

    for i in range(25):
        det.observe_baseline(_normal_flow(i))

    assert det.is_trained is True

    # Normal flow should not trigger
    normal_alerts = det.inspect(_normal_flow(99))
    assert normal_alerts == []

    # Extreme anomalous flow (huge bytes/packets + unusual port + payload)
    weird_flow = FlowEvent(
        timestamp=datetime.now(timezone.utc),
        src_ip="10.0.1.15",
        src_port=1234,
        dst_ip="198.51.100.200",
        dst_port=65123,
        protocol=Protocol.UDP,
        bytes_sent=9_500_000,
        bytes_recv=0,
        packet_count=15_000,
        payload_preview="exfiltrate",
    )
    alerts = det.inspect(weird_flow)
    assert len(alerts) == 1
    assert alerts[0].detector == DetectorType.ANOMALY
    assert alerts[0].details["model"] == "IsolationForest+ZScore"


def test_ml_train_and_status_endpoints(tmp_path):
    app = create_app(db_path=tmp_path / "ml_api.db", enable_os_monitor=False)
    with TestClient(app) as client:
        st = client.get("/api/ml/status").json()
        assert st["trained"] is False

        # Feed 15 normal flows into the engine
        engine = app.state.ids.engine
        for i in range(15):
            engine.process_flow(_normal_flow(i))

        res = client.post("/api/ml/train")
        assert res.status_code == 200
        assert res.json()["trained"] is True
        assert res.json()["training_samples"] == 15
