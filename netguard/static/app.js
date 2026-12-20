const state = {
  flows: [],
  alerts: [],
  rules: [],
  osMonitorRunning: false,
  snifferRunning: false,
  simRunning: false,
  autoBlockEnabled: false,
  blockedIps: [],
};

const $ = (id) => document.getElementById(id);

function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || "API error");
  }
  return res.json();
}

async function refreshStats() {
  const data = await api("/api/stats");
  $("kpi-total-flows").textContent = data.total_flows;
  $("kpi-active-pairs").textContent = data.active_pairs;
  $("kpi-open-alerts").textContent = data.total_open_alerts;
  $("kpi-flagged-flows").textContent = data.flagged_flows;
  $("tab-alert-badge").textContent = data.total_open_alerts;

  const sev = data.open_alerts_by_severity || {};
  $("kpi-alert-breakdown").textContent = `${sev.critical || 0} critical / ${sev.high || 0} high`;

  state.osMonitorRunning = data.os_monitor_running;
  state.snifferRunning = Boolean(data.sniffer_running);
  state.simRunning = data.simulator_running;
  state.autoBlockEnabled = Boolean(data.auto_block);
  state.blockedIps = data.blocked_ips || [];
  $("os-monitor-state").textContent = state.osMonitorRunning ? "ON" : "OFF";
  $("sniffer-state").textContent = state.snifferRunning ? "ON" : "OFF";
  $("sim-bg-state").textContent = state.simRunning ? "ON" : "OFF";
  $("auto-block-state").textContent = state.autoBlockEnabled ? "ON" : "OFF";
  renderBlockedIps();

  if (data.ml_status) {
    const mlPill = $("ml-status");
    if (data.ml_status.trained) {
      mlPill.textContent = `ML: Ready (${data.ml_status.training_samples})`;
      mlPill.className = "pill pill-online";
    } else {
      mlPill.textContent = `ML: Learning (${data.ml_status.buffered_samples}/${data.ml_status.min_training_samples})`;
      mlPill.className = "pill pill-offline";
    }
  }

  renderFlowMap(data.top_pairs || []);
}

function renderFlowMap(pairs) {
  const svg = $("flow-map-svg");
  if (!pairs.length) {
    svg.innerHTML = `<text x="380" y="150" text-anchor="middle" fill="#8ea0be" font-size="13">No source &rarr; destination flows yet. Enable OS Monitor or run a simulation.</text>`;
    return;
  }

  const top = pairs.slice(0, 8);
  const srcs = [...new Set(top.map((p) => p.src_ip))];
  const dsts = [...new Set(top.map((p) => p.dst_ip))];

  const srcY = new Map();
  srcs.forEach((ip, i) => srcY.set(ip, 35 + ((230 / Math.max(srcs.length, 1)) * (i + 0.5))));
  const dstY = new Map();
  dsts.forEach((ip, i) => dstY.set(ip, 35 + ((230 / Math.max(dsts.length, 1)) * (i + 0.5))));

  let html = "";

  // Edges
  for (const p of top) {
    const y1 = srcY.get(p.src_ip);
    const y2 = dstY.get(p.dst_ip);
    const flagged = p.flagged_count > 0;
    const stroke = flagged ? "#ef4444" : "#38bdf8";
    const width = Math.min(5, 1.4 + Math.log2(p.flow_count + 1));
    html += `<path d="M 185 ${y1} C 340 ${y1}, 420 ${y2}, 575 ${y2}" fill="none" stroke="${stroke}" stroke-opacity="0.72" stroke-width="${width}">
      <title>${escapeHtml(p.src_ip)} -> ${escapeHtml(p.dst_ip)} (${p.flow_count} flows, ${p.flagged_count} flagged)</title>
    </path>`;
  }

  // Source nodes
  const trunc = (s) => (s.length > 22 ? s.slice(0, 19) + "..." : s);

  for (const [ip, y] of srcY.entries()) {
    html += `<rect x="20" y="${y - 13}" width="165" height="26" rx="6" fill="#131b2c" stroke="#38bdf8" stroke-width="1.2"><title>${escapeHtml(ip)}</title></rect>`;
    html += `<text x="102" y="${y + 4}" text-anchor="middle" fill="#e6edf7" font-size="11" font-family="Consolas, monospace">${escapeHtml(trunc(ip))}<title>${escapeHtml(ip)}</title></text>`;
  }

  // Destination nodes
  for (const [ip, y] of dstY.entries()) {
    const hasFlagged = top.some((p) => p.dst_ip === ip && p.flagged_count > 0);
    const stroke = hasFlagged ? "#ef4444" : "#22c55e";
    html += `<rect x="575" y="${y - 13}" width="165" height="26" rx="6" fill="#131b2c" stroke="${stroke}" stroke-width="1.2"><title>${escapeHtml(ip)}</title></rect>`;
    html += `<text x="657" y="${y + 4}" text-anchor="middle" fill="#e6edf7" font-size="11" font-family="Consolas, monospace">${escapeHtml(trunc(ip))}<title>${escapeHtml(ip)}</title></text>`;
  }

  svg.innerHTML = html;
}

async function refreshFlows() {
  const params = new URLSearchParams({ limit: "100" });
  const src = $("filter-src").value.trim();
  const dst = $("filter-dst").value.trim();
  const port = $("filter-port").value.trim();
  const proto = $("filter-proto").value;
  const flagged = $("filter-flagged").checked;
  if (src) params.set("src_ip", src);
  if (dst) params.set("dst_ip", dst);
  if (port) params.set("port", port);
  if (proto) params.set("protocol", proto);
  if (flagged) params.set("flagged_only", "true");

  state.flows = await api(`/api/flows?${params.toString()}`);
  renderFlows();
}

function renderFlows() {
  const tbody = $("flows-tbody");
  tbody.innerHTML = state.flows
    .map((f) => {
      const cls = f.flagged ? "row-flagged" : "";
      const badge = f.flagged
        ? `<span class="tag tag-critical">Flagged</span>`
        : `<span class="tag tag-ok">Normal</span>`;
      return `<tr class="${cls}">
        <td class="mono">${fmtTime(f.timestamp)}</td>
        <td class="mono">${escapeHtml(f.src_ip)}:${f.src_port}</td>
        <td class="arrow">&rarr;</td>
        <td class="mono">${escapeHtml(f.dst_ip)}:${f.dst_port}</td>
        <td>${escapeHtml(f.protocol)}</td>
        <td>${escapeHtml(f.state)}</td>
        <td>${escapeHtml(f.process_name || "-")}</td>
        <td class="mono">${f.packet_count}</td>
        <td>${escapeHtml(f.source_type)}</td>
        <td>${badge}</td>
      </tr>`;
    })
    .join("");
}

async function refreshAlerts() {
  const params = new URLSearchParams({ limit: "100" });
  const sev = $("filter-alert-sev").value;
  const status = $("filter-alert-status").value;
  if (sev) params.set("severity", sev);
  if (status) params.set("status", status);

  state.alerts = await api(`/api/alerts?${params.toString()}`);
  renderAlerts();
}

function renderAlerts() {
  const tbody = $("alerts-tbody");
  tbody.innerHTML = state.alerts
    .map((a) => {
      const dstPort = a.dst_port ? `:${a.dst_port}` : "";
      return `<tr>
        <td class="mono">${fmtTime(a.timestamp)}</td>
        <td><span class="tag tag-${a.severity}">${escapeHtml(a.severity)}</span></td>
        <td class="mono">${escapeHtml(a.detector)}</td>
        <td class="mono">${escapeHtml(a.src_ip)} &rarr; ${escapeHtml(a.dst_ip)}${dstPort}</td>
        <td>${escapeHtml(a.summary)}</td>
        <td><span class="tag tag-${a.status}">${escapeHtml(a.status)}</span></td>
        <td>
          ${a.status === "open" ? `<button class="btn btn-sm" onclick="setAlertStatus('${a.id}', 'acknowledged')">Ack</button>` : ""}
          ${a.status !== "resolved" ? `<button class="btn btn-sm btn-primary" onclick="setAlertStatus('${a.id}', 'resolved')">Resolve</button>` : ""}
          ${a.status !== "resolved" ? `<button class="btn btn-sm btn-danger" onclick="blockAlertSource('${a.id}')">Block IP</button>` : ""}
        </td>
      </tr>`;
    })
    .join("");
}

window.setAlertStatus = async (id, status) => {
  await api(`/api/alerts/${id}`, {
    method: "PATCH",
    body: JSON.stringify({ status }),
  });
  await Promise.all([refreshAlerts(), refreshStats()]);
};

function renderBlockedIps() {
  const bar = $("blocked-ips-bar");
  if (!bar) return;
  if (!state.blockedIps.length) {
    bar.style.display = "none";
    bar.innerHTML = "";
    return;
  }
  bar.style.display = "flex";
  bar.innerHTML =
    `<span class="panel-hint"><strong>Active Blocked IPs:</strong></span>` +
    state.blockedIps
      .map(
        (b) =>
          `<span class="tag tag-critical" title="${escapeHtml(b.firewall_note || "")}">${escapeHtml(b.ip)} ${b.firewall_applied ? "(iptables)" : "(rule)"} <button class="btn btn-sm" style="margin-left:6px;padding:1px 6px;" onclick="unblockIp('${escapeHtml(b.ip)}')">Unblock</button></span>`
      )
      .join("");
}

window.blockAlertSource = async (id) => {
  const res = await api(`/api/alerts/${id}/block`, { method: "POST" });
  $("sim-feedback").textContent = `Blocked ${res.ip} (${res.firewall_note}) and resolved alert.`;
  await Promise.all([refreshAlerts(), refreshRules(), refreshStats()]);
};

window.unblockIp = async (ip) => {
  await api(`/api/mitigation/blocked/${encodeURIComponent(ip)}`, { method: "DELETE" });
  $("sim-feedback").textContent = `Unblocked ${ip}.`;
  await Promise.all([refreshRules(), refreshStats()]);
};

async function refreshRules() {
  state.rules = await api("/api/rules");
  const tbody = $("rules-tbody");
  tbody.innerHTML = state.rules
    .map((r) => {
      return `<tr>
        <td><strong>${escapeHtml(r.name)}</strong><br><small style="color:var(--muted)">${escapeHtml(r.description)}</small></td>
        <td><span class="tag tag-${r.severity}">${escapeHtml(r.severity)}</span></td>
        <td class="mono">${escapeHtml((r.blocked_ips || []).join(", ") || "-")}</td>
        <td class="mono">${escapeHtml((r.risky_ports || []).join(", ") || "-")}</td>
        <td class="mono">${escapeHtml((r.payload_patterns || []).join(" | ") || "-")}</td>
        <td>
          <input type="checkbox" ${r.enabled ? "checked" : ""} onchange="toggleRule('${r.id}', this.checked)" />
        </td>
        <td><button class="btn btn-sm btn-danger" onclick="deleteRule('${r.id}')">Delete</button></td>
      </tr>`;
    })
    .join("");
}

window.toggleRule = async (id, enabled) => {
  await api(`/api/rules/${id}`, {
    method: "PATCH",
    body: JSON.stringify({ enabled }),
  });
  await refreshRules();
};

window.deleteRule = async (id) => {
  await api(`/api/rules/${id}`, { method: "DELETE" });
  await refreshRules();
};

function connectWebSocket() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/live`);
  const pill = $("ws-status");

  ws.onopen = () => {
    pill.textContent = "WS: Live";
    pill.className = "pill pill-online";
  };

  ws.onclose = () => {
    pill.textContent = "WS: Reconnecting";
    pill.className = "pill pill-offline";
    setTimeout(connectWebSocket, 2000);
  };

  ws.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.type === "flow") {
      state.flows.unshift(msg.data);
      if (state.flows.length > 100) state.flows.pop();
      renderFlows();
    } else if (msg.type === "alert") {
      state.alerts.unshift(msg.data);
      if (state.alerts.length > 100) state.alerts.pop();
      renderAlerts();
    }
    refreshStats();
  };
}

function setupEvents() {
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-content").forEach((c) => c.classList.remove("active"));
      btn.classList.add("active");
      $(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });

  $("btn-os-monitor").addEventListener("click", async () => {
    await api("/api/monitor/toggle", {
      method: "POST",
      body: JSON.stringify({ enabled: !state.osMonitorRunning }),
    });
    await refreshStats();
  });

  $("btn-sniffer").addEventListener("click", async () => {
    try {
      await api("/api/sniffer/toggle", {
        method: "POST",
        body: JSON.stringify({ enabled: !state.snifferRunning }),
      });
      await refreshStats();
    } catch (err) {
      $("sim-feedback").textContent = err.message;
    }
  });

  $("btn-sim-bg").addEventListener("click", async () => {
    await api("/api/simulator/toggle", {
      method: "POST",
      body: JSON.stringify({ enabled: !state.simRunning }),
    });
    await refreshStats();
  });

  $("btn-auto-block").addEventListener("click", async () => {
    await api("/api/mitigation/auto-block", {
      method: "POST",
      body: JSON.stringify({ enabled: !state.autoBlockEnabled }),
    });
    await refreshStats();
  });

  $("btn-ml-train").addEventListener("click", async () => {
    try {
      const res = await api("/api/ml/train", { method: "POST" });
      $("sim-feedback").textContent = `ML Isolation Forest trained on ${res.training_samples} normal flows.`;
      await refreshStats();
    } catch (err) {
      $("sim-feedback").textContent = err.message;
    }
  });

  document.querySelectorAll("[data-scenario]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const scenario = btn.dataset.scenario;
      $("sim-feedback").textContent = `Running ${scenario}...`;
      const res = await api("/api/simulator/trigger", {
        method: "POST",
        body: JSON.stringify({ scenario }),
      });
      $("sim-feedback").textContent = `${scenario}: sent ${res.flows_sent} flows, triggered ${res.alerts_triggered} alerts.`;
      await Promise.all([refreshStats(), refreshFlows(), refreshAlerts()]);
    });
  });

  $("pcap-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("pcap-file");
    if (!input.files.length) return;
    const formData = new FormData();
    formData.append("file", input.files[0]);
    $("sim-feedback").textContent = `Replaying ${input.files[0].name}...`;
    const res = await fetch("/api/pcap/replay", { method: "POST", body: formData });
    const data = await res.json();
    if (!res.ok) {
      $("sim-feedback").textContent = `PCAP error: ${data.detail || res.statusText}`;
      return;
    }
    $("sim-feedback").textContent = `${data.filename}: ${data.packets_read} pkts, ${data.flows_processed} flows, ${data.alerts_triggered} alerts.`;
    e.target.reset();
    await Promise.all([refreshStats(), refreshFlows(), refreshAlerts()]);
  });

  $("btn-apply-flow-filter").addEventListener("click", refreshFlows);
  $("btn-refresh-alerts").addEventListener("click", refreshAlerts);

  $("rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const parseList = (val) =>
      val.split(",").map((s) => s.trim()).filter(Boolean);

    const payload = {
      name: $("rule-name").value.trim(),
      severity: $("rule-severity").value,
      blocked_ips: parseList($("rule-ips").value),
      risky_ports: parseList($("rule-ports").value).map(Number).filter((n) => !Number.isNaN(n)),
      payload_patterns: parseList($("rule-patterns").value),
      description: "Custom SOC rule",
    };
    await api("/api/rules", { method: "POST", body: JSON.stringify(payload) });
    e.target.reset();
    await refreshRules();
  });

  $("btn-run-benchmark").addEventListener("click", async () => {
    $("bench-summary").textContent = "Running benchmark...";
    const res = await api("/api/benchmark", { method: "POST" });
    $("bench-kpis").style.display = "grid";
    $("b-prec").textContent = (res.precision * 100).toFixed(1) + "%";
    $("b-rec").textContent = (res.recall * 100).toFixed(1) + "%";
    $("b-f1").textContent = (res.f1_score * 100).toFixed(1) + "%";
    $("b-lat").textContent = res.avg_flow_latency_ms.toFixed(2) + " ms";
    $("bench-summary").textContent = `Evaluated ${res.total_flows} flows (TP=${res.true_positives}, FP=${res.false_positives}, TN=${res.true_negatives}, FN=${res.false_negatives}).`;

    $("bench-tbody").innerHTML = res.scenarios
      .map((s) => `<tr>
        <td class="mono">${escapeHtml(s.scenario)}</td>
        <td>${escapeHtml(s.expected)}</td>
        <td class="mono">${s.flows_sent}</td>
        <td class="mono">${s.alerts_triggered}</td>
        <td><span class="tag ${s.detected ? "tag-ok" : "tag-critical"}">${s.detected ? "PASS" : "FAIL"}</span></td>
        <td class="mono">${s.latency_ms} ms</td>
      </tr>`)
      .join("");
  });

  $("log-ingest-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fileInput = $("log-file");
    if (!fileInput.files.length) return;
    const formData = new FormData();
    formData.append("source", $("log-source").value);
    formData.append("file", fileInput.files[0]);
    const res = await fetch("/api/logs/ingest", { method: "POST", body: formData });
    const data = await res.json();
    if (!res.ok) {
      $("bench-summary").textContent = `Ingest error: ${data.detail || res.statusText}`;
      return;
    }
    $("bench-summary").textContent = `Ingested ${data.alerts_ingested} alerts from ${data.filename} (${data.source}).`;
    e.target.reset();
    await Promise.all([refreshStats(), refreshAlerts()]);
  });

  $("launcher-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = {
      attack_type: $("launch-attack-type").value,
      target_ip: $("launch-target-ip").value.trim(),
      target_port: Number($("launch-target-port").value) || 8001,
    };
    $("launch-feedback").textContent = `Launching ${body.attack_type} against ${body.target_ip}:${body.target_port}...`;
    try {
      const res = await api("/api/attacks/launch", {
        method: "POST",
        body: JSON.stringify(body),
      });
      $("launch-feedback").textContent = `${res.attack_type} -> ${res.target_ip}: sent ${res.packets_sent} pkts, captured ${res.captured_flows_count} flows, triggered ${res.alerts_triggered_count} real IDS alerts.`;
      await Promise.all([refreshAttackHistory(), refreshStats(), refreshFlows(), refreshAlerts()]);
    } catch (err) {
      $("launch-feedback").textContent = `Blocked/Error: ${err.message}`;
    }
  });
}

async function refreshAttackHistory() {
  const rows = await api("/api/attacks/history");
  $("launcher-tbody").innerHTML = rows
    .map((r) => {
      const alertTags = r.triggered_alerts.length
        ? r.triggered_alerts
            .map((a) => `<div style="margin-bottom:3px;"><span class="tag tag-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span> <span class="mono">${escapeHtml(a.rule_id)}</span> (${escapeHtml(a.detector)}): ${escapeHtml(a.src_ip)} &rarr; ${escapeHtml(a.dst_ip)}${a.dst_port ? ":" + a.dst_port : ""}</div>`)
            .join("")
        : `<span class="panel-hint">No alerts triggered (check sniffer status)</span>`;
      return `<tr>
        <td class="mono">${fmtTime(r.started_at)}</td>
        <td class="mono">${escapeHtml(r.attack_type)}</td>
        <td class="mono">${escapeHtml(r.target_ip)}:${r.target_port}</td>
        <td class="mono">${r.packets_sent} sent / ${r.captured_flows_count} captured</td>
        <td>${alertTags}</td>
      </tr>`;
    })
    .join("");
}

async function init() {
  setupEvents();
  await Promise.all([refreshStats(), refreshFlows(), refreshAlerts(), refreshRules(), refreshAttackHistory()]);
  connectWebSocket();
  setInterval(refreshStats, 5000);
}

init();
