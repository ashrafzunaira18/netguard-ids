"""Tests for Active Security Mitigation: Block IP, Unblock IP, and Auto-Block toggle."""

from fastapi.testclient import TestClient

from netguard.api import create_app


def test_block_and_unblock_alert_source_resolves_alert(tmp_path):
    app = create_app(db_path=tmp_path / "mitigation.db", enable_os_monitor=False)
    with TestClient(app) as client:
        # Trigger a simulated vertical port scan from 203.0.113.45
        sim = client.post("/api/simulator/trigger", json={"scenario": "vertical_port_scan"})
        assert sim.status_code == 200
        alerts = client.get("/api/alerts").json()
        assert len(alerts) > 0
        target_alert = alerts[0]

        # Block the attacker IP directly from the alert
        blk = client.post(f"/api/alerts/{target_alert['id']}/block")
        assert blk.status_code == 200
        data = blk.json()
        assert data["ip"] == target_alert["src_ip"]
        assert data["alert_resolved"] is True

        # Verify blocked list + signature rule + resolved alert status
        blocked = client.get("/api/mitigation/blocked").json()
        assert any(b["ip"] == target_alert["src_ip"] for b in blocked)

        rules = client.get("/api/rules").json()
        assert any(target_alert["src_ip"] in (r.get("blocked_ips") or []) for r in rules)

        updated = client.get("/api/alerts", params={"status": "resolved"}).json()
        assert any(a["id"] == target_alert["id"] for a in updated)

        # Unblock the IP
        unblk = client.delete(f"/api/mitigation/blocked/{target_alert['src_ip']}")
        assert unblk.status_code == 200
        assert unblk.json()["unblocked"] is True
        assert client.get("/api/mitigation/blocked").json() == []


def test_auto_block_toggle_blocks_and_resolves_automatically(tmp_path):
    app = create_app(db_path=tmp_path / "autoblock.db", enable_os_monitor=False)
    with TestClient(app) as client:
        tog = client.post("/api/mitigation/auto-block", json={"enabled": True})
        assert tog.status_code == 200
        assert tog.json()["auto_block"] is True

        # Trigger traffic flood from non-loopback simulated attacker
        sim = client.post("/api/simulator/trigger", json={"scenario": "traffic_flood"})
        assert sim.status_code == 200

        blocked = client.get("/api/mitigation/blocked").json()
        assert len(blocked) >= 1

        # Triggered high/critical alerts should be auto-resolved
        resolved = client.get("/api/alerts", params={"status": "resolved"}).json()
        assert len(resolved) >= 1
