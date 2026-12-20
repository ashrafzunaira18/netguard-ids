# NetGuard IDS

Real-time **Source → Destination** Intrusion Detection System built with Python, FastAPI, Scapy, and scikit-learn. Supports live OS socket monitoring, live packet sniffing (`libpcap` / Npcap), PCAP replay, Suricata/Zeek log ingestion, multi-stage kill-chain correlation, ML anomaly detection, SQLite persistence, a live SOC Web Dashboard, and an isolated Docker Compose attack lab.

## Architecture & Key Features

- **Collectors (`netguard/collectors/`)**
  - **OS Socket Monitor (`os_monitor.py`)**: Polls active TCP/UDP sockets via `psutil` with owning process/PID metadata.
  - **Live Packet Sniffer & PCAP Replay (`pcap_collector.py`)**: Captures live L3/L4 packets via Scapy (`libpcap`/Npcap) and replays `.pcap` / `.pcapng` files.
  - **Traffic Simulator (`simulator.py`)**: Generates benign and malicious `Source → Destination` traffic scenarios for testing.
  - **Authorized Live Attack Launcher (`attack_launcher.py`)**: Sends real packets (`vertical_port_scan`, `traffic_flood`, `ssh_brute_force`, `sqli_payload`, `risky_port_probe`) restricted strictly to authorized local/lab ranges (`127.0.0.0/8`, `::1/128`, `172.28.0.0/24`).
  - **External Log Ingester (`log_ingester.py`)**: Parses and ingests Suricata `eve.json` and Zeek `notice.log` events.

- **Multi-Detector Engine (`netguard/detectors/` & `netguard/engine.py`)**
  - **Port Scan Detector (`port_scan.py`)**: Sliding-window Vertical (1 source → many ports) and Horizontal (1 source → many hosts) scan detection with cooldown deduplication.
  - **Flood & Brute-Force Detector (`rate_flood.py`)**: Sliding-window DoS traffic flood detection and rate-limiting on sensitive auth/admin ports (`21, 22, 23, 445, 3306, 3389, 5432, 5900`).
  - **Signature Rule Engine (`signatures.py`)**: Configurable rules for blacklisted IPs/CIDRs, risky ports, and regex payload inspection (e.g., SQLi/XSS/command-injection signatures).
  - **ML Anomaly Detector (`anomaly.py`)**: `scikit-learn` `IsolationForest` trained on flow features to flag statistical anomalies.
  - **Kill-Chain Correlator (`correlator.py`)**: Correlates multi-stage attacks from the same source across detectors (e.g., Port Scan + Brute Force) into `CRITICAL` correlated alerts.

- **Persistence, API & Dashboard**
  - **SQLite Storage (`storage.py`)**: Persists flows, alerts, and signature rules in WAL-mode SQLite.
  - **REST API & WebSocket (`api.py`)**: FastAPI backend with `/ws/live` real-time streaming.
  - **SOC Web Dashboard (`static/`)**: Live SVG `Source → Destination` flow map, alert triage, rule manager, ML training controls, PCAP upload, and attack launcher UI.
  - **Benchmark (`benchmark.py`)**: Measures Precision, Recall, F1-score, and per-flow latency.

## Project Structure

```text
netguard-ids/
├── main.py                  # CLI entrypoint
├── requirements.txt         # Python dependencies
├── Dockerfile               # NetGuard IDS container (libpcap + tcpdump)
├── Dockerfile.attacker      # Lab attacker container
├── docker-compose.yml       # Isolated 4-container test lab (172.28.0.0/24)
├── lab/                     # Lab rules & attack scripts
├── netguard/
│   ├── api.py               # FastAPI routes & WebSocket stream
│   ├── benchmark.py         # Precision / Recall / F1 / Latency benchmark
│   ├── cli.py               # CLI subcommands
│   ├── engine.py            # DetectionEngine orchestrator
│   ├── models.py            # Pydantic models & DetectorConfig
│   ├── storage.py           # SQLite WAL persistence
│   ├── collectors/          # OS monitor, PCAP sniffer, simulator, log ingester, attack launcher
│   ├── detectors/           # Port scan, rate flood, signatures, ML anomaly, correlator
│   └── static/              # Web dashboard (index.html, app.js, styles.css)
└── tests/                   # Pytest unit & integration tests
```

## Quick Start (Local)

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Start the Web Dashboard + OS Monitor
python main.py serve --port 8000
```

Open `http://127.0.0.1:8000` in your browser to view the SOC Dashboard.

## CLI Commands

```powershell
# Start Web Dashboard + API server
python main.py serve --port 8000

# Run headless live OS connection monitor
python main.py monitor

# Trigger a simulated attack scenario
python main.py simulate --scenario vertical_port_scan

# List persisted intrusion alerts
python main.py alerts

# Replay a .pcap / .pcapng file through the IDS
python main.py replay sample_attack.pcap

# Ingest Suricata eve.json or Zeek notice.log
python main.py ingest path/to/eve.json

# Run Precision / Recall / F1 / Latency benchmark
python main.py benchmark
```

## API Endpoints

- `GET /api/health` — Service health & sniffer/ML status
- `GET /api/stats` — Flow, alert, and detector summary counts
- `GET /api/flows` — Query recorded `Source → Destination` flows
- `GET /api/alerts` & `PATCH /api/alerts/{alert_id}` — List and triage alerts
- `GET /api/rules`, `POST /api/rules`, `PATCH /api/rules/{rule_id}`, `DELETE /api/rules/{rule_id}` — Signature rule CRUD
- `POST /api/simulator/trigger` & `POST /api/simulator/toggle` — Traffic simulator controls
- `POST /api/monitor/toggle` — Toggle OS socket monitor
- `GET /api/sniffer/interfaces`, `POST /api/sniffer/toggle` — Live packet sniffer controls
- `POST /api/pcap/replay` — Upload and replay `.pcap`/`.pcapng` files
- `GET /api/ml/status` & `POST /api/ml/train` — Isolation Forest status & training
- `POST /api/logs/ingest` — Ingest Suricata/Zeek logs
- `POST /api/benchmark` — Run benchmark via API
- `GET /api/attacks/history` & `POST /api/attacks/launch` — Authorized lab attack launcher
- `WS /ws/live` — Real-time flow & alert WebSocket stream

## Docker Compose Mini Test Lab

An isolated virtual network (`172.28.0.0/24`) with `ids`, `victim-web` (DVWA), `victim-ssh`, and `attacker` is defined in `docker-compose.yml`:

```powershell
docker compose up -d --build
docker exec -it netguard-attacker bash /lab/run_attacks.sh
```

Then open `http://127.0.0.1:8000` to observe live detections.

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest tests -v
```

> **Note on Live Packet Sniffing:** On Windows, live packet capture requires **Npcap** (free for personal/educational use). On Linux/Docker, `libpcap` is used automatically.
