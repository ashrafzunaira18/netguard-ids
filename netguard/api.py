"""FastAPI REST & WebSocket server for NetGuard IDS."""

from __future__ import annotations

import asyncio
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from netguard.benchmark import run_benchmark
from netguard.collectors import (
    LiveAttackLauncher,
    LivePacketSniffer,
    LogIngester,
    OSConnectionMonitor,
    PcapCollector,
    TrafficSimulator,
)
from netguard.collectors.pcap_collector import has_libpcap
from netguard.collectors.simulator import SCENARIOS
from netguard.engine import DetectionEngine
from netguard.mitigation import IPBlocker
from netguard.models import (
    AlertStatusUpdate,
    DetectorConfig,
    SignatureRule,
    SignatureRuleCreate,
    SignatureRuleUpdate,
)
from netguard.storage import Storage

STATIC_DIR = Path(__file__).parent / "static"


class SimulatorTriggerRequest(BaseModel):
    scenario: str


class ToggleRequest(BaseModel):
    enabled: bool
    iface: Optional[str] = None


class AttackLaunchRequest(BaseModel):
    attack_type: str
    target_ip: str = "127.0.0.1"
    target_port: int = 8001


class AppState:
    def __init__(
        self,
        db_path: str | Path = "netguard.db",
        enable_os_monitor: bool = True,
        enable_background_sim: bool = False,
        config: Optional[DetectorConfig] = None,
    ) -> None:
        self.storage = Storage(db_path=db_path)
        self.engine = DetectionEngine(storage=self.storage, config=config)
        self.os_monitor = OSConnectionMonitor(engine=self.engine, poll_interval=2.0)
        self.simulator = TrafficSimulator(engine=self.engine, interval=1.5)
        self.sniffer = LivePacketSniffer(engine=self.engine)
        self.launcher = LiveAttackLauncher(engine=self.engine, sniffer=self.sniffer)
        self.blocker = IPBlocker(storage=self.storage)
        self.engine.add_sync_listener(self.blocker.on_engine_events)
        self.enable_os_monitor = enable_os_monitor
        self.enable_background_sim = enable_background_sim


def create_app(
    db_path: str | Path = "netguard.db",
    enable_os_monitor: bool = True,
    enable_background_sim: bool = False,
    config: Optional[DetectorConfig] = None,
) -> FastAPI:
    state = AppState(
        db_path=db_path,
        enable_os_monitor=enable_os_monitor,
        enable_background_sim=enable_background_sim,
        config=config,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if state.enable_os_monitor:
            state.os_monitor.start()
        if state.enable_background_sim:
            state.simulator.start_background()
        try:
            yield
        finally:
            state.os_monitor.stop()
            state.simulator.stop_background()
            state.sniffer.stop()
            state.storage.close()

    app = FastAPI(title="NetGuard IDS", version="1.0.0", lifespan=lifespan)
    app.state.ids = state

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def serve_dashboard():
        index = STATIC_DIR / "index.html"
        if not index.exists():
            raise HTTPException(status_code=404, detail="Dashboard not found")
        return FileResponse(index)

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "os_monitor_running": state.os_monitor.is_running,
            "simulator_running": state.simulator.is_running,
            "rules_count": len(state.storage.list_rules(enabled_only=True)),
            "scenarios": list(SCENARIOS),
        }

    @app.get("/api/stats")
    async def stats(window_minutes: int = Query(60, ge=1, le=1440)) -> dict[str, Any]:
        data = state.storage.get_stats(window_minutes=window_minutes)
        data["os_monitor_running"] = state.os_monitor.is_running
        data["simulator_running"] = state.simulator.is_running
        data["sniffer_running"] = state.sniffer.is_running
        data["libpcap_available"] = has_libpcap()
        data["ml_status"] = state.engine.anomaly.status()
        data["auto_block"] = state.blocker.auto_block
        data["blocked_ips"] = state.blocker.list_blocked()
        return data

    @app.get("/api/flows")
    async def list_flows(
        limit: int = Query(100, ge=1, le=1000),
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        protocol: Optional[str] = None,
        port: Optional[int] = Query(None, ge=0, le=65535),
        flagged_only: bool = False,
    ):
        flows = state.storage.list_flows(
            limit=limit,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            port=port,
            flagged_only=flagged_only,
        )
        return [f.model_dump(mode="json") for f in flows]

    @app.get("/api/alerts")
    async def list_alerts(
        limit: int = Query(100, ge=1, le=1000),
        severity: Optional[str] = None,
        detector: Optional[str] = None,
        status: Optional[str] = None,
    ):
        alerts = state.storage.list_alerts(
            limit=limit,
            severity=severity,
            detector=detector,
            status=status,
        )
        return [a.model_dump(mode="json") for a in alerts]

    @app.patch("/api/alerts/{alert_id}")
    async def update_alert(alert_id: str, body: AlertStatusUpdate):
        updated = state.storage.update_alert_status(alert_id, body.status)
        if not updated:
            raise HTTPException(status_code=404, detail="Alert not found")
        return updated.model_dump(mode="json")

    @app.post("/api/alerts/{alert_id}/block")
    async def block_alert_source(alert_id: str):
        alerts = state.storage.list_alerts(limit=1000)
        target = next((a for a in alerts if a.id == alert_id), None)
        if not target:
            raise HTTPException(status_code=404, detail="Alert not found")
        try:
            result = state.blocker.block_ip(
                target.src_ip,
                reason=f"Blocked from alert {target.id} ({target.detector.value})",
                alert_id=target.id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return result

    @app.get("/api/mitigation/blocked")
    async def list_blocked_ips() -> list[dict[str, Any]]:
        return state.blocker.list_blocked()

    @app.delete("/api/mitigation/blocked/{ip}")
    async def unblock_ip(ip: str) -> dict[str, Any]:
        try:
            return state.blocker.unblock_ip(ip)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/mitigation/auto-block")
    async def toggle_auto_block(body: ToggleRequest) -> dict[str, Any]:
        enabled = state.blocker.set_auto_block(body.enabled)
        return {"auto_block": enabled}

    @app.get("/api/rules")
    async def list_rules():
        return [r.model_dump(mode="json") for r in state.storage.list_rules()]

    @app.post("/api/rules", status_code=201)
    async def create_rule(body: SignatureRuleCreate):
        rule = SignatureRule(**body.model_dump())
        state.storage.upsert_rule(rule)
        return rule.model_dump(mode="json")

    @app.patch("/api/rules/{rule_id}")
    async def update_rule(rule_id: str, body: SignatureRuleUpdate):
        existing = state.storage.get_rule(rule_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Rule not found")
        updates = body.model_dump(exclude_unset=True)
        updated = existing.model_copy(update=updates)
        state.storage.upsert_rule(updated)
        return updated.model_dump(mode="json")

    @app.delete("/api/rules/{rule_id}")
    async def delete_rule(rule_id: str):
        if not state.storage.delete_rule(rule_id):
            raise HTTPException(status_code=404, detail="Rule not found")
        return {"deleted": rule_id}

    @app.post("/api/simulator/trigger")
    async def trigger_simulation(body: SimulatorTriggerRequest):
        try:
            result = state.simulator.run_scenario(body.scenario)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"scenario": body.scenario, **result}

    @app.post("/api/simulator/toggle")
    async def toggle_simulator(body: ToggleRequest):
        if body.enabled:
            state.simulator.start_background()
        else:
            state.simulator.stop_background()
        return {"simulator_running": state.simulator.is_running}

    @app.post("/api/monitor/toggle")
    async def toggle_monitor(body: ToggleRequest):
        if body.enabled:
            state.os_monitor.start()
        else:
            state.os_monitor.stop()
        return {"os_monitor_running": state.os_monitor.is_running}

    @app.get("/api/sniffer/interfaces")
    async def sniffer_interfaces() -> dict[str, Any]:
        return {
            "libpcap_available": has_libpcap(),
            "sniffer_running": state.sniffer.is_running,
            "interfaces": LivePacketSniffer.list_interfaces(),
        }

    @app.post("/api/sniffer/toggle")
    async def toggle_sniffer(body: ToggleRequest):
        if body.enabled:
            try:
                state.sniffer.start(iface=body.iface)
            except RuntimeError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            state.sniffer.stop()
        return {"sniffer_running": state.sniffer.is_running}

    @app.post("/api/pcap/replay")
    async def replay_pcap(file: UploadFile = File(...)):
        if not file.filename or not file.filename.lower().endswith((".pcap", ".pcapng", ".cap")):
            raise HTTPException(status_code=400, detail="Please upload a .pcap, .pcapng, or .cap file")

        suffix = Path(file.filename).suffix
        tmp_path: Optional[Path] = None
        try:
            content = await file.read()
            if not content:
                raise HTTPException(status_code=400, detail="Uploaded PCAP file is empty")
            with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
                tmp.write(content)
                tmp_path = Path(tmp.name)
            collector = PcapCollector(state.engine)
            result = collector.replay_file(tmp_path)
            return {"filename": file.filename, **result}
        except HTTPException:
            raise
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Failed to parse PCAP: {exc}") from exc
        finally:
            if tmp_path and tmp_path.exists():
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    @app.get("/api/ml/status")
    async def ml_status() -> dict[str, Any]:
        return state.engine.anomaly.status()

    @app.post("/api/ml/train")
    async def ml_train() -> dict[str, Any]:
        flows = [
            f for f in state.storage.list_flows(limit=500) if not f.flagged
        ]
        if len(flows) < 10:
            raise HTTPException(
                status_code=400,
                detail=f"Need at least 10 normal flows to train (currently {len(flows)}). Enable OS Monitor or Sim Traffic first.",
            )
        return state.engine.anomaly.train(flows)

    @app.post("/api/logs/ingest")
    async def ingest_logs(
        source: str = Form(...),
        file: UploadFile = File(...),
    ) -> dict[str, Any]:
        src = source.strip().lower()
        if src not in ("suricata", "zeek"):
            raise HTTPException(status_code=400, detail="source must be 'suricata' or 'zeek'")
        raw = (await file.read()).decode("utf-8", errors="replace")
        ingester = LogIngester(state.engine)
        if src == "suricata":
            res = ingester.ingest_suricata_eve(raw)
        else:
            res = ingester.ingest_zeek_notice(raw)
        return {"source": src, "filename": file.filename, **res}

    @app.post("/api/benchmark")
    async def benchmark_endpoint() -> dict[str, Any]:
        return run_benchmark()

    @app.get("/api/attacks/history")
    async def attack_history() -> list[dict[str, Any]]:
        return state.launcher.history()

    @app.post("/api/attacks/launch")
    async def launch_attack(body: AttackLaunchRequest) -> dict[str, Any]:
        try:
            return state.launcher.launch(
                attack_type=body.attack_type,
                target_ip=body.target_ip,
                target_port=body.target_port,
            )
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.websocket("/ws/live")
    async def ws_live(websocket: WebSocket):
        await websocket.accept()
        loop = asyncio.get_running_loop()
        queue = state.engine.subscribe_async(loop)
        try:
            while True:
                msg = await queue.get()
                await websocket.send_json(msg)
        except WebSocketDisconnect:
            pass
        finally:
            state.engine.unsubscribe_async(queue)

    return app
