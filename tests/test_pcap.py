"""Tests for PCAP file replay and packet parsing."""

from fastapi.testclient import TestClient

from netguard.api import create_app
from netguard.collectors.pcap_collector import PcapCollector, generate_sample_pcap
from netguard.engine import DetectionEngine
from netguard.models import SourceType
from netguard.storage import Storage


def test_pcap_collector_replay(tmp_path):
    pcap_path = generate_sample_pcap(tmp_path / "attack.pcap")
    storage = Storage(tmp_path / "pcap_test.db")
    engine = DetectionEngine(storage)
    collector = PcapCollector(engine)

    result = collector.replay_file(pcap_path)
    assert result["packets_read"] == 13
    assert result["flows_processed"] == 13
    # Should trigger vertical port scan + risky port (23) + SQLi payload
    assert result["alerts_triggered"] >= 3

    flows = storage.list_flows(limit=20)
    assert all(f.source_type == SourceType.PCAP for f in flows)
    storage.close()


def test_pcap_upload_endpoint(tmp_path):
    pcap_path = generate_sample_pcap(tmp_path / "upload.pcap")
    app = create_app(db_path=tmp_path / "api_pcap.db", enable_os_monitor=False)

    with TestClient(app) as client:
        with open(pcap_path, "rb") as fh:
            res = client.post(
                "/api/pcap/replay",
                files={"file": ("upload.pcap", fh, "application/vnd.tcpdump.pcap")},
            )
        assert res.status_code == 200
        body = res.json()
        assert body["packets_read"] == 13
        assert body["alerts_triggered"] >= 3


def test_sniffer_interfaces_endpoint(tmp_path):
    app = create_app(db_path=tmp_path / "sniff.db", enable_os_monitor=False)
    with TestClient(app) as client:
        res = client.get("/api/sniffer/interfaces")
        assert res.status_code == 200
        body = res.json()
        assert "interfaces" in body
        assert "libpcap_available" in body
