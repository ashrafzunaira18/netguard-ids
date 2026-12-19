"""CLI for NetGuard IDS: serve web dashboard, headless monitor, simulate attacks, query alerts."""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

import uvicorn

from netguard.api import create_app
from netguard.collectors import OSConnectionMonitor, TrafficSimulator
from netguard.collectors.simulator import SCENARIOS
from netguard.engine import DetectionEngine
from netguard.models import AlertEvent, FlowEvent
from netguard.storage import Storage


def _print_flow(flow: FlowEvent, alerts: list[AlertEvent]) -> None:
    flag = " [ALERT]" if alerts else ""
    proc = f" ({flow.process_name})" if flow.process_name else ""
    print(
        f"[{flow.timestamp.strftime('%H:%M:%S')}] {flow.protocol.value:3s} "
        f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} "
        f"[{flow.state}]{proc}{flag}"
    )
    for alt in alerts:
        print(f"   >>> [{alt.severity.value.upper()}] ({alt.detector.value}) {alt.summary}")


def cmd_serve(args: argparse.Namespace) -> int:
    app = create_app(
        db_path=args.db,
        enable_os_monitor=not args.no_os_monitor,
        enable_background_sim=args.simulate_bg,
    )
    print(f"Starting NetGuard IDS Dashboard at http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_monitor(args: argparse.Namespace) -> int:
    storage = Storage(args.db)
    engine = DetectionEngine(storage)
    engine.add_sync_listener(_print_flow)
    monitor = OSConnectionMonitor(
        engine, poll_interval=args.interval, include_loopback=args.loopback
    )
    print("Monitoring live OS source -> destination connections (Ctrl+C to stop)...")
    monitor.start()
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopping monitor...")
    finally:
        monitor.stop()
        storage.close()
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    storage = Storage(args.db)
    engine = DetectionEngine(storage)
    engine.add_sync_listener(_print_flow)
    sim = TrafficSimulator(engine)
    result = sim.run_scenario(args.scenario)
    print(
        f"\nScenario '{args.scenario}' completed: "
        f"{result['flows_sent']} flows sent, {result['alerts_triggered']} alerts triggered."
    )
    storage.close()
    return 0


def cmd_alerts(args: argparse.Namespace) -> int:
    storage = Storage(args.db)
    alerts = storage.list_alerts(
        limit=args.limit, severity=args.severity, status=args.status
    )
    if not alerts:
        print("No alerts found.")
    else:
        for a in alerts:
            port_s = f":{a.dst_port}" if a.dst_port else ""
            print(
                f"[{a.timestamp.strftime('%Y-%m-%d %H:%M:%S')}] "
                f"[{a.severity.value.upper():8s}] [{a.status.value:12s}] "
                f"{a.src_ip} -> {a.dst_ip}{port_s} | {a.summary}"
            )
    storage.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netguard",
        description="NetGuard IDS — Source-to-Destination Intrusion Detection System",
    )
    parser.add_argument(
        "--db",
        default=str(Path("netguard.db")),
        help="Path to SQLite database (default: netguard.db)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start the FastAPI server and Web Dashboard")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8000)
    p_serve.add_argument("--no-os-monitor", action="store_true")
    p_serve.add_argument("--simulate-bg", action="store_true")
    p_serve.set_defaults(func=cmd_serve)

    p_mon = sub.add_parser("monitor", help="Run headless live OS socket monitor")
    p_mon.add_argument("--interval", type=float, default=2.0)
    p_mon.add_argument("--loopback", action="store_true")
    p_mon.set_defaults(func=cmd_monitor)

    p_sim = sub.add_parser("simulate", help="Run a simulated attack scenario")
    p_sim.add_argument("--scenario", required=True, choices=SCENARIOS)
    p_sim.set_defaults(func=cmd_simulate)

    p_alt = sub.add_parser("alerts", help="List persisted intrusion alerts")
    p_alt.add_argument("--limit", type=int, default=50)
    p_alt.add_argument("--severity", choices=["low", "medium", "high", "critical"])
    p_alt.add_argument("--status", choices=["open", "acknowledged", "resolved"])
    p_alt.set_defaults(func=cmd_alerts)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
