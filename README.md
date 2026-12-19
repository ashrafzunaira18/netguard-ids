# NetGuard IDS

Real-time **Source → Destination** Intrusion Detection System for Windows with OS socket monitoring, a built-in attack traffic simulator, multi-detector engine, SQLite persistence, a live SOC Web Dashboard, and a CLI.

## Features
- **Source → Destination Monitoring**: Polls active Windows TCP/UDP sockets (`psutil`) with owning process/PID metadata, plus a configurable traffic simulator.
- **Detection Engine**:
  - **Port Scan Detector**: Vertical (1 source → many ports) and Horizontal (1 source → many hosts) sliding-window detection with cooldown deduplication.
  - **Flood & Brute-Force Detector**: Sliding-window traffic flood (DoS) and sensitive port (`21, 22, 23, 445, 3306, 3389, 5432, 5900`) brute-force rate limiting.
  - **Signature Rule Engine**: Configurable rules for blacklisted IPs/CIDRs, risky ports, and regex payload patterns.
- **Real-Time Web Dashboard**: Live SVG `Source → Destination` flow map, WebSocket flow & alert stream, attack simulator controls, and rule manager.

## Quick Start

```powershell
# Start the Web Dashboard + OS Monitor
.\.venv\Scripts\python.exe main.py serve --port 8000

# Run headless live OS connection monitor
.\.venv\Scripts\python.exe main.py monitor

# Trigger a simulated attack scenario via CLI
.\.venv\Scripts\python.exe main.py simulate --scenario vertical_port_scan

# View persisted alerts
.\.venv\Scripts\python.exe main.py alerts
```
