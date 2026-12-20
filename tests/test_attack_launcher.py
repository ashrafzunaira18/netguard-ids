"""End-to-end tests for Live Attack Launcher: target restriction + real packet sniffing + IDS detection."""

import socketserver
import threading

import pytest
from fastapi.testclient import TestClient

from netguard.api import create_app
from netguard.collectors.pcap_collector import has_libpcap
from netguard.models import DetectorConfig


class _QuietHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            self.request.recv(2048)
            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
        except OSError:
            pass


def test_attack_launcher_blocks_unauthorized_targets(tmp_path):
    app = create_app(db_path=tmp_path / "authz.db", enable_os_monitor=False)
    with TestClient(app) as client:
        r_ext = client.post(
            "/api/attacks/launch",
            json={"attack_type": "vertical_port_scan", "target_ip": "8.8.8.8", "target_port": 80},
        )
        assert r_ext.status_code == 403

        r_bad = client.post(
            "/api/attacks/launch",
            json={"attack_type": "unknown_attack", "target_ip": "127.0.0.1", "target_port": 80},
        )
        assert r_bad.status_code == 400


@pytest.mark.skipif(not has_libpcap(), reason="Npcap/libpcap required for live packet sniffing test")
def test_live_attack_launcher_captures_real_packets_and_detects_all_scenarios(tmp_path):
    # Spin up an isolated loopback TCP server so sqli_payload sends a real HTTP packet over loopback
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _QuietHandler)
    srv_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    app = create_app(
        db_path=tmp_path / "live_atk.db",
        enable_os_monitor=False,
        config=DetectorConfig(alert_cooldown_sec=0.0),
    )
    try:
        with TestClient(app) as client:
            for attack_type, port in [
                ("vertical_port_scan", 80),
                ("traffic_flood", 8089),
                ("ssh_brute_force", 22),
                ("sqli_payload", srv_port),
                ("risky_port_probe", 4444),
            ]:
                res = client.post(
                    "/api/attacks/launch",
                    json={
                        "attack_type": attack_type,
                        "target_ip": "127.0.0.1",
                        "target_port": port,
                    },
                )
                assert res.status_code == 200, f"{attack_type} failed: {res.text}"
                data = res.json()
                assert data["sniffer_active"] is True
                assert data["captured_flows_count"] > 0, f"{attack_type}: no packets captured"
                assert data["alerts_triggered_count"] > 0, f"{attack_type}: no real IDS alerts triggered"

            hist = client.get("/api/attacks/history").json()
            assert len(hist) == 5
    finally:
        srv.shutdown()
        srv.server_close()
