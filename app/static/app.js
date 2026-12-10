let token = localStorage.getItem("nw_token") || "";
let currentUser = null;

async function apiFetch(url, options = {}) {
  const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
  if (token) headers["Authorization"] = "Bearer " + token;
  const resp = await fetch(url, Object.assign({}, options, { headers }));
  if (resp.status === 401) {
    logout();
    throw new Error("Unauthorized");
  }
  return resp;
}

async function handleLogin(e) {
  e.preventDefault();
  const username = document.getElementById("loginUser").value.trim();
  const password = document.getElementById("loginPass").value;
  const errBox = document.getElementById("loginError");
  errBox.classList.add("hidden");

  const resp = await fetch("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (!resp.ok) {
    errBox.textContent = "Invalid username or password";
    errBox.classList.remove("hidden");
    return;
  }
  const data = await resp.json();
  token = data.access_token;
  localStorage.setItem("nw_token", token);
  await initSessionUI();
}

function logout() {
  token = "";
  localStorage.removeItem("nw_token");
  document.getElementById("appView").classList.add("hidden");
  document.getElementById("loginView").classList.remove("hidden");
  document.getElementById("userBadge").classList.add("hidden");
  document.getElementById("logoutBtn").classList.add("hidden");
}

async function initSessionUI() {
  if (!token) return;
  try {
    const resp = await apiFetch("/api/v1/auth/me");
    if (!resp.ok) return logout();
    currentUser = await resp.json();
    document.getElementById("loginView").classList.add("hidden");
    document.getElementById("appView").classList.remove("hidden");
    document.getElementById("userBadge").textContent = `${currentUser.username} (${currentUser.role})`;
    document.getElementById("userBadge").classList.remove("hidden");
    document.getElementById("logoutBtn").classList.remove("hidden");
    loadDashboard();
  } catch {
    logout();
  }
}

function switchTab(tabName) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  document.getElementById("tab-" + tabName).classList.remove("hidden");

  if (tabName === "dashboard") loadDashboard();
  if (tabName === "investigations") loadInvestigations();
  if (tabName === "rules") loadRulesets();
  if (tabName === "graph") loadGraph();
  if (tabName === "analytics") loadAnalytics();
}

async function loadDashboard() {
  const sum = await (await apiFetch("/api/v1/dashboard/summary")).json();
  const kpis = [
    ["Total Transactions", sum.total_transactions],
    ["Approved", sum.approved_transactions],
    ["Pending HOLDs", sum.pending_holds],
    ["Declined", sum.declined_transactions],
    ["Frozen Accounts", sum.frozen_accounts],
    ["Total Volume (BDT)", sum.total_volume_taka.toLocaleString()],
  ];
  document.getElementById("kpiGrid").innerHTML = kpis
    .map(([l, v]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val">${v}</div></div>`)
    .join("");

  const vol = await (await apiFetch("/api/v1/dashboard/volume")).json();
  renderVolumeChart(vol);

  const accts = await (await apiFetch("/api/v1/dashboard/accounts")).json();
  document.getElementById("accountsTbody").innerHTML = accts
    .map((a) => `<tr>
      <td>${a.session_id}</td><td>${a.account_id}</td>
      <td>${a.available_balance.toLocaleString()}</td><td>${a.reserved_balance.toLocaleString()}</td>
      <td>${a.is_frozen ? '<span class="pill pill-FROZEN">FROZEN</span>' : '<span class="pill pill-APPROVE">ACTIVE</span>'}</td>
    </tr>`).join("");

  await loadTransactions();
}

function renderVolumeChart(vol) {
  const box = document.getElementById("volumeChart");
  if (!vol.length) { box.innerHTML = '<p class="muted">No transaction volume recorded yet.</p>'; return; }
  const maxCount = Math.max(...vol.map((v) => v.count), 1);
  box.innerHTML = vol.map((v) => {
    const pct = Math.round((v.count / maxCount) * 100);
    return `<div style="margin-bottom:10px;">
      <div style="display:flex;justify-content:space-between;font-size:12px;">
        <span>${v.event_type}</span><span>${v.count} txns (${v.flagged} flagged)</span>
      </div>
      <div style="background:#070b16;height:10px;border-radius:4px;overflow:hidden;margin-top:4px;">
        <div style="width:${pct}%;height:100%;background:var(--primary);"></div>
      </div>
    </div>`;
  }).join("");
}

async function loadTransactions() {
  const q = document.getElementById("txSearch").value.trim();
  const dec = document.getElementById("txDecisionFilter").value;
  const params = new URLSearchParams();
  if (q) params.set("search", q);
  if (dec) params.set("decision", dec);
  const data = await (await apiFetch("/api/v1/dashboard/transactions?" + params.toString())).json();
  document.getElementById("txTbody").innerHTML = data.items
    .map((t) => `<tr>
      <td>${t.session_id}</td><td>${t.seq}</td><td>${t.event_type}</td><td>${t.account_id || "-"}</td>
      <td>${(t.amount || 0).toLocaleString()}</td>
      <td><span class="pill pill-${t.decision}">${t.decision}</span></td>
      <td>${(t.reason_codes || []).join(", ")}</td><td>${t.risk_score}</td>
      <td>${t.balance_after !== null ? t.balance_after.toLocaleString() : "-"}</td>
    </tr>`).join("");
}

async function loadInvestigations() {
  const status = document.getElementById("queueStatusFilter").value;
  const items = await (await apiFetch("/api/v1/investigations/queue?status_filter=" + status)).json();
  const qBox = document.getElementById("queueList");
  if (!items.length) {
    qBox.innerHTML = '<p class="muted">No items in queue.</p>';
  } else {
    qBox.innerHTML = items.map((i) => `<div class="queue-item" onclick="inspectCase('${i.session_id}', ${i.seq})">
      <div style="display:flex;justify-content:space-between;">
        <strong>${i.session_id} #${i.seq} · ${i.account_id}</strong>
        <span class="pill pill-HOLD">${i.status}</span>
      </div>
      <div class="muted">${i.event_type} · ${i.amount.toLocaleString()} BDT · Risk ${i.risk_score}</div>
    </div>`).join("");
  }

  const acts = await (await apiFetch("/api/v1/investigations/activity")).json();
  document.getElementById("activityTbody").innerHTML = acts
    .map((a) => `<tr><td>${a.session_id}</td><td>${a.ref_seq}</td><td><span class="pill pill-${a.verdict}">${a.verdict}</span></td><td>${a.analyst_id}</td><td>${a.comment}</td><td>${a.created_at}</td></tr>`)
    .join("");
}

async function inspectCase(sessionId, seq) {
  const data = await (await apiFetch(`/api/v1/investigations/${sessionId}/${seq}`)).json();
  const card = document.getElementById("caseDetailCard");
  const canResolve = data.hold_status === "OPEN";
  card.innerHTML = `
    <h3>Case ${sessionId} #${seq} (${data.hold_status || "N/A"})</h3>
    <p class="muted">${data.decision ? data.decision.explanation : ""}</p>
    <pre class="code-box">${JSON.stringify(data.decision ? data.decision.facts : {}, null, 2)}</pre>
    ${canResolve ? `
      <div class="form-row" style="margin-top:10px;">
        <label>Analyst Comment</label>
        <input type="text" id="verdictComment" placeholder="Investigation notes..." />
      </div>
      <div class="filters">
        <button class="btn btn-danger" onclick="submitVerdict('${sessionId}', ${seq}, 'FRAUD')">Confirm FRAUD</button>
        <button class="btn btn-ok" onclick="submitVerdict('${sessionId}', ${seq}, 'LEGIT')">Confirm LEGIT</button>
      </div>` : ""}
  `;
}

async function submitVerdict(sessionId, seq, verdict) {
  const comment = document.getElementById("verdictComment").value;
  await apiFetch(`/api/v1/investigations/${sessionId}/${seq}/verdict`, {
    method: "POST",
    body: JSON.stringify({ verdict, comment }),
  });
  await loadInvestigations();
  await inspectCase(sessionId, seq);
}

async function compilePreviewRule() {
  const id = document.getElementById("ruleIdInput").value;
  const text = document.getElementById("ruleTextInput").value;
  const res = await (await apiFetch("/api/v1/rules/compile", {
    method: "POST",
    body: JSON.stringify({ id, priority: 10, enabled: true, text }),
  })).json();
  document.getElementById("compileOutput").textContent = JSON.stringify(res, null, 2);
}

async function loadRulesets() {
  const rows = await (await apiFetch("/api/v1/rules/versions")).json();
  document.getElementById("rulesetsTbody").innerHTML = rows
    .map((r) => `<tr>
      <td>${r.id}</td><td>${r.session_id || "GLOBAL"}</td><td>${r.version}</td>
      <td>${r.is_active ? "YES" : "NO"}</td><td>${r.rule_count}</td>
      <td><button class="btn btn-sm btn-outline" onclick="activateRuleset(${r.id})">Activate</button></td>
    </tr>`).join("");
}

async function activateRuleset(id) {
  await apiFetch(`/api/v1/rules/versions/${id}/activate`, { method: "POST" });
  loadRulesets();
}

async function loadGraph() {
  const data = await (await apiFetch("/api/v1/graph/network")).json();
  const svg = document.getElementById("networkSvg");
  const width = svg.clientWidth || 900;
  const height = 460;
  const nodes = data.nodes.slice(0, 40);
  const pos = {};
  nodes.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(nodes.length, 1);
    pos[n.id] = { x: width / 2 + Math.cos(angle) * 170, y: height / 2 + Math.sin(angle) * 150 };
  });

  const edgesHtml = data.edges.map((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return "";
    const color = e.suspicious ? "#ef4444" : "#3b4c7a";
    return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${color}" stroke-width="${e.suspicious ? 2.5 : 1.2}" />`;
  }).join("");

  const nodesHtml = nodes.map((n) => {
    const p = pos[n.id];
    const fill = n.risk === "CONFIRMED_FRAUD" ? "#ef4444" : (n.type === "ACCOUNT" ? "#6366f1" : "#10b981");
    return `<g><circle cx="${p.x}" cy="${p.y}" r="14" fill="${fill}" /><text x="${p.x}" y="${p.y + 26}" fill="#e6ecff" font-size="11" text-anchor="middle">${n.label}</text></g>`;
  }).join("");

  svg.innerHTML = edgesHtml + nodesHtml;
}

async function runReplay() {
  const session_id = document.getElementById("replaySessionId").value.trim();
  const rsVal = document.getElementById("replayRulesetId").value.trim();
  if (!session_id) return;
  const body = { session_id };
  if (rsVal) body.ruleset_id = parseInt(rsVal, 10);
  const res = await (await apiFetch("/api/v1/replay/run", { method: "POST", body: JSON.stringify(body) })).json();
  document.getElementById("replaySummary").textContent = `Replayed ${res.events_replayed} events against ruleset ${res.ruleset_version}. Decision diffs: ${res.decision_diffs}`;
  document.getElementById("replayTbody").innerHTML = (res.results || [])
    .map((r) => `<tr><td>${r.seq}</td><td>${r.event_type}</td><td>${r.original_decision || "-"}</td><td>${r.replayed_decision}</td><td>${r.changed ? "CHANGED" : "SAME"}</td><td>${r.replayed_reason_codes.join(", ")}</td><td>${r.explanation}</td></tr>`)
    .join("");
}

async function loadAnalytics() {
  const profiles = await (await apiFetch("/api/v1/analytics/risk-profiles")).json();
  document.getElementById("riskProfilesTbody").innerHTML = profiles
    .map((p) => `<tr>
      <td>${p.session_id}</td><td>${p.account_id}</td><td>${p.avg_risk_score}</td><td>${p.flagged_txns}</td>
      <td>${p.is_frozen ? "YES" : "NO"}</td>
      <td><button class="btn btn-sm btn-outline" onclick="reconcile('${p.session_id}')">Reconcile</button></td>
    </tr>`).join("");

  const cats = await (await apiFetch("/api/v1/analytics/fraud-categories")).json();
  document.getElementById("categoriesTbody").innerHTML = cats
    .map((c) => `<tr><td>${c.reason_code}</td><td>${c.count}</td><td>${c.total_amount.toLocaleString()}</td></tr>`)
    .join("");

  const logs = await (await apiFetch("/api/v1/audit/logs")).json();
  document.getElementById("auditTbody").innerHTML = logs
    .map((l) => `<tr><td>${l.created_at}</td><td>${l.actor}</td><td>${l.role}</td><td>${l.action}</td><td>${l.resource_type}:${l.resource_id}</td><td>${l.correlation_id}</td></tr>`)
    .join("");
}

async function reconcile(sessionId) {
  const res = await (await apiFetch(`/api/v1/audit/reconcile/${sessionId}`)).json();
  document.getElementById("reconcileBox").textContent = JSON.stringify(res, null, 2);
}

initSessionUI();
