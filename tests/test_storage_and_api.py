"""Integration tests for SQLite Storage, FastAPI REST API, Simulator, and WebSocket."""

from fastapi.testclient import TestClient

from netguard.api import create_app


def test_api_end_to_end_flows_alerts_rules_and_simulator(tmp_path):
    db_file = tmp_path / "test_ids.db"
    app = create_app(db_path=db_file, enable_os_monitor=False, enable_background_sim=False)

    with TestClient(app) as client:
        # 1. Health check
        res = client.get("/api/health")
        assert res.status_code == 200
        assert res.json()["status"] == "ok"
        assert res.json()["rules_count"] >= 3

        # 2. Dashboard HTML served
        html = client.get("/")
        assert html.status_code == 200
        assert "NetGuard IDS" in html.text

        # 3. Trigger vertical port scan simulation
        sim_res = client.post("/api/simulator/trigger", json={"scenario": "vertical_port_scan"})
        assert sim_res.status_code == 200
        assert sim_res.json()["flows_sent"] == 15
        assert sim_res.json()["alerts_triggered"] >= 1

        # 4. Trigger brute force and signature hit
        assert client.post("/api/simulator/trigger", json={"scenario": "brute_force"}).status_code == 200
        assert client.post("/api/simulator/trigger", json={"scenario": "signature_hit"}).status_code == 200

        # 5. Query flows & stats
        flows = client.get("/api/flows?limit=50").json()
        assert len(flows) >= 28

        stats = client.get("/api/stats").json()
        assert stats["total_flows"] >= 28
        assert stats["total_open_alerts"] >= 4
        assert len(stats["top_pairs"]) >= 1

        # 6. Query and acknowledge an alert
        alerts = client.get("/api/alerts").json()
        assert len(alerts) >= 4
        first_id = alerts[0]["id"]
        patch_res = client.patch(f"/api/alerts/{first_id}", json={"status": "acknowledged"})
        assert patch_res.status_code == 200
        assert patch_res.json()["status"] == "acknowledged"

        # 7. Create, toggle, and delete custom rule
        new_rule = client.post(
            "/api/rules",
            json={
                "name": "Custom Block 8888",
                "severity": "medium",
                "risky_ports": [8888],
                "blocked_ips": [],
                "payload_patterns": [],
            },
        )
        assert new_rule.status_code == 201
        rule_id = new_rule.json()["id"]

        toggle_res = client.patch(f"/api/rules/{rule_id}", json={"enabled": False})
        assert toggle_res.status_code == 200
        assert toggle_res.json()["enabled"] is False

        del_res = client.delete(f"/api/rules/{rule_id}")
        assert del_res.status_code == 200


def test_websocket_live_stream(tmp_path):
    db_file = tmp_path / "test_ws.db"
    app = create_app(db_path=db_file, enable_os_monitor=False, enable_background_sim=False)

    with TestClient(app) as client:
        with client.websocket_connect("/ws/live") as ws:
            res = client.post("/api/simulator/trigger", json={"scenario": "signature_hit"})
            assert res.status_code == 200
            msg = ws.receive_json()
            assert msg["type"] in ("flow", "alert")
            assert "src_ip" in msg["data"]
            assert "dst_ip" in msg["data"]
