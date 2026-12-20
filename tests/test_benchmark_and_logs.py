"""Tests for Suricata/Zeek log ingestion and IDS benchmark evaluation."""

import json
from fastapi.testclient import TestClient

from netguard.api import create_app
from netguard.benchmark import run_benchmark
from netguard.models import DetectorType


def test_benchmark_metrics():
    report = run_benchmark(normal_flows_count=20)
    assert report["true_positives"] == 5
    assert report["false_positives"] == 0
    assert report["false_negatives"] == 0
    assert report["precision"] == 1.0
    assert report["recall"] == 1.0
    assert report["f1_score"] == 1.0
    assert report["avg_flow_latency_ms"] >= 0.0


def test_suricata_and_zeek_log_ingestion_and_benchmark_api(tmp_path):
    app = create_app(db_path=tmp_path / "logs_bench.db", enable_os_monitor=False)

    eve_lines = "\n".join(
        [
            json.dumps(
                {
                    "timestamp": "2026-12-19T12:00:00.000000+0000",
                    "event_type": "alert",
                    "src_ip": "203.0.113.10",
                    "src_port": 54321,
                    "dest_ip": "10.0.1.15",
                    "dest_port": 22,
                    "proto": "TCP",
                    "alert": {
                        "signature": "Possible SSH brute force",
                        "signature_id": 1000001,
                        "severity": 2,
                        "category": "Attempted Administrator Privilege Gain",
                    },
                }
            ),
            json.dumps({"event_type": "stats", "uptime": 100}),
        ]
    )

    zeek_lines = (
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tnote\tmsg\n"
        "1766145600.0\tC123\t198.51.100.77\t49999\t10.0.1.22\t80\ttcp\tHTTP::SQL_Injection_Attacker\tSQLi detected\n"
    )

    with TestClient(app) as client:
        r_suri = client.post(
            "/api/logs/ingest",
            data={"source": "suricata"},
            files={"file": ("eve.json", eve_lines.encode("utf-8"), "application/json")},
        )
        assert r_suri.status_code == 200
        assert r_suri.json()["alerts_ingested"] == 1

        r_zeek = client.post(
            "/api/logs/ingest",
            data={"source": "zeek"},
            files={"file": ("notice.log", zeek_lines.encode("utf-8"), "text/plain")},
        )
        assert r_zeek.status_code == 200
        assert r_zeek.json()["alerts_ingested"] == 1

        alerts = client.get("/api/alerts").json()
        detectors = {a["detector"] for a in alerts}
        assert DetectorType.SURICATA.value in detectors
        assert DetectorType.ZEEK.value in detectors

        bench_res = client.post("/api/benchmark")
        assert bench_res.status_code == 200
        assert bench_res.json()["f1_score"] == 1.0
