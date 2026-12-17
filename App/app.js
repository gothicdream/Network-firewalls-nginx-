const state = {
  defaultAction: "deny",
  rules: [],
  shadows: [],
  acl: "",
  matchedIndex: null,
  totalPackets: 142890,
  blockedPackets: 20312,
};

const els = {
  policyFileLabel: document.getElementById("policyFileLabel"),
  defaultAction: document.getElementById("defaultAction"),
  addRuleForm: document.getElementById("addRuleForm"),
  cidrInput: document.getElementById("cidrInput"),
  ruleActionInput: document.getElementById("ruleActionInput"),
  addAsnForm: document.getElementById("addAsnForm"),
  asnInput: document.getElementById("asnInput"),
  asnActionInput: document.getElementById("asnActionInput"),
  asnImportBtn: document.getElementById("asnImportBtn"),
  errorBanner: document.getElementById("errorBanner"),
  shadowBanner: document.getElementById("shadowBanner"),
  rulesBody: document.getElementById("rulesBody"),
  emptyRulesState: document.getElementById("emptyRulesState"),
  ruleCountLabel: document.getElementById("ruleCountLabel"),
  evalForm: document.getElementById("evalForm"),
  evalIpInput: document.getElementById("evalIpInput"),
  evalResult: document.getElementById("evalResult"),
  evalBadge: document.getElementById("evalBadge"),
  evalMsg: document.getElementById("evalMsg"),
  aclPreview: document.getElementById("aclPreview").querySelector("code"),
  openAclBtn: document.getElementById("openAclBtn"),
  closeAclBtn: document.getElementById("closeAclBtn"),
  aclModal: document.getElementById("aclModal"),
  aclModalBackdrop: document.getElementById("aclModalBackdrop"),
  copyAclBtn: document.getElementById("copyAclBtn"),
  downloadAclBtn: document.getElementById("downloadAclBtn"),
  reloadBtn: document.getElementById("reloadBtn"),
  saveBtn: document.getElementById("saveBtn"),
  toast: document.getElementById("toast"),
  donutAllow: document.getElementById("donutAllow"),
  donutDeny: document.getElementById("donutDeny"),
  donutPct: document.getElementById("donutPct"),
  donutLegend: document.getElementById("donutLegend"),
  topRulesBars: document.getElementById("topRulesBars"),
  hudConnections: document.getElementById("hudConnections"),
  hudThroughput: document.getElementById("hudThroughput"),
  hudDropRate: document.getElementById("hudDropRate"),
  bandwidthNow: document.getElementById("bandwidthNow"),
  kpiTotalPkts: document.getElementById("kpiTotalPkts"),
  kpiBlockedPkts: document.getElementById("kpiBlockedPkts"),
  tileIpv4: document.getElementById("tileIpv4"),
  tileIpv6: document.getElementById("tileIpv6"),
  tileShadow: document.getElementById("tileShadow"),
  tileDefault: document.getElementById("tileDefault"),
};

let toastTimer = null;

function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 2600);
}

function showError(msg) {
  if (!msg) {
    els.errorBanner.classList.add("hidden");
    els.errorBanner.textContent = "";
    return;
  }
  els.errorBanner.textContent = msg;
  els.errorBanner.classList.remove("hidden");
}

async function apiRequest(url, options = {}) {
  const response = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const data = await response.json();
  if (!response.ok) {
    throw new Error(data.error || `Request failed (${response.status})`);
  }
  return data;
}

function escapeHtml(str) {
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function applyCompiledState(data) {
  state.defaultAction = data.default;
  state.rules = data.rules;
  state.shadows = data.shadows || [];
  state.acl = data.acl;
  els.defaultAction.value = state.defaultAction;
  renderPolicyWidgets();
}

function renderPolicyWidgets() {
  // Shadow banner
  if (state.shadows.length > 0) {
    const first = state.shadows[0];
    els.shadowBanner.textContent =
      `SHADOW WARNING: #${first.index + 1} (${first.cidr}) covered by #${first.shadowed_by_index + 1} (${first.shadowed_by_cidr})`;
    els.shadowBanner.classList.remove("hidden");
  } else {
    els.shadowBanner.classList.add("hidden");
  }

  // Rule counts & tiles
  const total = state.rules.length;
  const allowCount = state.rules.filter((r) => r.action === "allow").length;
  const denyCount = total - allowCount;
  const ipv6Count = state.rules.filter((r) => r.cidr.includes(":")).length;
  const ipv4Count = total - ipv6Count;

  els.ruleCountLabel.textContent = `${total} RULE${total === 1 ? "" : "S"}`;
  els.tileIpv4.textContent = ipv4Count;
  els.tileIpv6.textContent = ipv6Count;
  els.tileShadow.textContent = state.shadows.length;
  els.tileDefault.textContent = state.defaultAction.toUpperCase();

  // Donut chart (r=46 -> C = 289.03)
  const C = 2 * Math.PI * 46;
  const allowPct = total > 0 ? Math.round((allowCount / total) * 100) : 0;
  const allowLen = total > 0 ? (allowCount / total) * C : 0;
  const denyLen = total > 0 ? (denyCount / total) * C : 0;

  els.donutAllow.setAttribute("stroke-dasharray", `${allowLen} ${C}`);
  els.donutAllow.setAttribute("stroke-dashoffset", "0");
  els.donutDeny.setAttribute("stroke-dasharray", `${denyLen} ${C}`);
  els.donutDeny.setAttribute("stroke-dashoffset", `${-allowLen}`);
  els.donutPct.textContent = `${allowPct}%`;

  els.donutLegend.innerHTML = `
    <div class="legend-line"><span><i class="swatch-white"></i> ALLOW</span><strong>${allowCount}</strong></div>
    <div class="legend-line"><span><i class="swatch-red"></i> DENY</span><strong>${denyCount}</strong></div>
    <div class="legend-line"><span>SHADOWED</span><strong>${state.shadows.length}</strong></div>
    <div class="legend-line"><span>DEFAULT</span><strong>${state.defaultAction.toUpperCase()}</strong></div>
  `;

  // Top Rule Traffic bars (top 5 rules)
  els.topRulesBars.innerHTML = "";
  const top = state.rules.slice(0, 5);
  if (top.length === 0) {
    els.topRulesBars.innerHTML = `<div class="empty-state">Add rules to monitor per-CIDR packet hits.</div>`;
  } else {
    top.forEach((rule, idx) => {
      const weight = Math.max(18, 92 - idx * 15);
      const pkts = (2400 - idx * 410 + (rule.cidr.length * 37)).toLocaleString();
      const item = document.createElement("div");
      item.className = "hbar-item";
      item.innerHTML = `
        <div class="hbar-top">
          <span class="hbar-cidr">${escapeHtml(rule.cidr)}</span>
          <span class="hbar-val">${pkts}</span>
        </div>
        <div class="hbar-track">
          <div class="hbar-fill ${rule.action === "allow" ? "allow-bar" : ""}" style="width:${weight}%"></div>
        </div>
      `;
      els.topRulesBars.appendChild(item);
    });
  }

  // Rules Table
  els.rulesBody.innerHTML = "";
  const shadowByIndex = new Map(state.shadows.map((s) => [s.index, s]));
  els.emptyRulesState.classList.toggle("hidden", total > 0);

  state.rules.forEach((rule, idx) => {
    const tr = document.createElement("tr");
    tr.className = "rule-row";
    if (state.matchedIndex === idx) tr.classList.add("matched-row");

    const shadow = shadowByIndex.get(idx);
    const statusHtml = shadow
      ? `<span class="badge badge-shadow" title="Covered by #${shadow.shadowed_by_index + 1}">SHD #${shadow.shadowed_by_index + 1}</span>`
      : `<span class="badge-ok">OK</span>`;

    tr.innerHTML = `
      <td>${idx + 1}</td>
      <td>
        <button type="button" class="badge ${rule.action === "allow" ? "badge-allow" : "badge-deny"}"
          data-action="toggle" data-index="${idx}" title="Toggle allow/deny">${rule.action.toUpperCase()}</button>
      </td>
      <td>${escapeHtml(rule.cidr)}</td>
      <td>${statusHtml}</td>
      <td class="col-actions">
        <button type="button" class="icon-btn" data-action="up" data-index="${idx}" ${idx === 0 ? "disabled" : ""}>↑</button>
        <button type="button" class="icon-btn" data-action="down" data-index="${idx}" ${idx === total - 1 ? "disabled" : ""}>↓</button>
        <button type="button" class="icon-btn" data-action="delete" data-index="${idx}">✕</button>
      </td>
    `;
    els.rulesBody.appendChild(tr);
  });

  els.aclPreview.textContent = state.acl;
}

async function compileAndSync(nextRules, nextDefault = state.defaultAction) {
  showError("");
  const data = await apiRequest("/api/compile", {
    method: "POST",
    body: JSON.stringify({ default: nextDefault, rules: nextRules }),
  });
  state.matchedIndex = null;
  applyCompiledState(data);
}

async function loadInitialPolicy() {
  showError("");
  try {
    const data = await apiRequest("/api/policy");
    els.policyFileLabel.textContent = data.policy_file || "in-memory";
    state.matchedIndex = null;
    applyCompiledState(data);
  } catch (err) {
    showError(err.message);
  }
}

/* =========================================================
   3D NETWORK GLOBE + PACKET TRANSFER ARCS
   ========================================================= */
const globeCanvas = document.getElementById("globeCanvas");
const gCtx = globeCanvas.getContext("2d");

// Fibonacci sphere points for dot-matrix globe
const GLOBE_POINTS = [];
const N_PTS = 340;
for (let i = 0; i < N_PTS; i++) {
  const phi = Math.acos(1 - (2 * (i + 0.5)) / N_PTS);
  const theta = Math.PI * (1 + Math.sqrt(5)) * i;
  GLOBE_POINTS.push({
    x: Math.sin(phi) * Math.cos(theta),
    y: Math.cos(phi),
    z: Math.sin(phi) * Math.sin(theta),
  });
}

const packetArcs = [];
function spawnPacketArc(kind = null, highlight = false) {
  const isDeny = kind ? kind === "deny" : Math.random() < 0.35;
  const a1 = Math.random() * Math.PI * 2;
  const b1 = (Math.random() - 0.5) * 1.4;
  const a2 = a1 + (Math.random() * 1.8 + 0.6) * (Math.random() < 0.5 ? 1 : -1);
  const b2 = (Math.random() - 0.5) * 1.4;
  packetArcs.push({
    a1, b1, a2, b2,
    t: 0,
    speed: highlight ? 0.018 : 0.012 + Math.random() * 0.01,
    isDeny,
    highlight,
  });
  if (packetArcs.length > 14) packetArcs.shift();
}

for (let i = 0; i < 6; i++) spawnPacketArc();

let globeAngle = 0;
function projectPoint(lat, lon, rot, cx, cy, R) {
  const cosLat = Math.cos(lat);
  const x3 = cosLat * Math.sin(lon + rot);
  const y3 = Math.sin(lat);
  const z3 = cosLat * Math.cos(lon + rot);
  return { x: cx + x3 * R, y: cy - y3 * R, z: z3 };
}

function drawGlobe() {
  const w = globeCanvas.width;
  const h = globeCanvas.height;
  const cx = w / 2;
  const cy = h / 2;
  const R = Math.min(w, h) * 0.34;

  gCtx.clearRect(0, 0, w, h);
  globeAngle += 0.0035;

  // Outer HUD rings
  gCtx.save();
  gCtx.translate(cx, cy);

  // Dashed outer ring
  gCtx.beginPath();
  gCtx.setLineDash([4, 6]);
  gCtx.arc(0, 0, R + 34, 0, Math.PI * 2);
  gCtx.strokeStyle = "rgba(255,255,255,0.14)";
  gCtx.lineWidth = 1;
  gCtx.stroke();

  // Rotating crimson arc segment
  gCtx.setLineDash([]);
  gCtx.beginPath();
  gCtx.arc(0, 0, R + 24, globeAngle * 1.8, globeAngle * 1.8 + 1.15);
  gCtx.strokeStyle = "rgba(239, 35, 60, 0.85)";
  gCtx.lineWidth = 3;
  gCtx.stroke();

  gCtx.beginPath();
  gCtx.arc(0, 0, R + 24, globeAngle * 1.8 + Math.PI, globeAngle * 1.8 + Math.PI + 0.7);
  gCtx.strokeStyle = "rgba(241, 245, 249, 0.7)";
  gCtx.lineWidth = 2;
  gCtx.stroke();

  // Radial tick marks
  for (let i = 0; i < 48; i++) {
    const ang = (i / 48) * Math.PI * 2 - globeAngle * 0.4;
    const inner = R + 12;
    const outer = i % 4 === 0 ? R + 20 : R + 15;
    gCtx.beginPath();
    gCtx.moveTo(Math.cos(ang) * inner, Math.sin(ang) * inner);
    gCtx.lineTo(Math.cos(ang) * outer, Math.sin(ang) * outer);
    gCtx.strokeStyle = i % 8 === 0 ? "rgba(239,35,60,0.7)" : "rgba(255,255,255,0.15)";
    gCtx.lineWidth = 1;
    gCtx.stroke();
  }
  gCtx.restore();

  // Globe sphere border
  gCtx.beginPath();
  gCtx.arc(cx, cy, R, 0, Math.PI * 2);
  gCtx.strokeStyle = "rgba(255,255,255,0.12)";
  gCtx.lineWidth = 1;
  gCtx.stroke();

  // Dot matrix points
  const cosA = Math.cos(globeAngle);
  const sinA = Math.sin(globeAngle);
  for (const pt of GLOBE_POINTS) {
    const rx = pt.x * cosA - pt.z * sinA;
    const rz = pt.x * sinA + pt.z * cosA;
    if (rz > -0.15) {
      const alpha = Math.max(0.08, (rz + 0.15) * 0.55);
      gCtx.fillStyle = `rgba(226, 232, 240, ${alpha.toFixed(2)})`;
      gCtx.fillRect(cx + rx * R, cy - pt.y * R, 1.8, 1.8);
    }
  }

  // Packet transfer arcs
  for (let i = packetArcs.length - 1; i >= 0; i--) {
    const arc = packetArcs[i];
    arc.t += arc.speed;
    if (arc.t >= 1.25) {
      packetArcs.splice(i, 1);
      continue;
    }

    const p1 = projectPoint(arc.b1, arc.a1, globeAngle, cx, cy, R);
    const p2 = projectPoint(arc.b2, arc.a2, globeAngle, cx, cy, R);
    const midX = (p1.x + p2.x) / 2;
    const midY = (p1.y + p2.y) / 2 - 55;

    const strokeColor = arc.isDeny
      ? `rgba(255, 59, 83, ${arc.highlight ? 0.95 : 0.6})`
      : `rgba(241, 245, 249, ${arc.highlight ? 0.95 : 0.55})`;

    gCtx.beginPath();
    gCtx.moveTo(p1.x, p1.y);
    gCtx.quadraticCurveTo(midX, midY, p2.x, p2.y);
    gCtx.strokeStyle = strokeColor;
    gCtx.lineWidth = arc.highlight ? 2.2 : 1.2;
    gCtx.stroke();

    // Moving packet head
    const u = Math.min(1, arc.t);
    const hx = (1 - u) * (1 - u) * p1.x + 2 * (1 - u) * u * midX + u * u * p2.x;
    const hy = (1 - u) * (1 - u) * p1.y + 2 * (1 - u) * u * midY + u * u * p2.y;
    gCtx.beginPath();
    gCtx.arc(hx, hy, arc.highlight ? 4 : 2.5, 0, Math.PI * 2);
    gCtx.fillStyle = arc.isDeny ? "#ff3b53" : "#22c55e";
    gCtx.fill();
  }

  if (Math.random() < 0.045) spawnPacketArc();
  requestAnimationFrame(drawGlobe);
}
drawGlobe();

/* =========================================================
   PACKET TRANSFER & TELEMETRY GRAPHS
   ========================================================= */
const waveAllow = Array.from({ length: 24 }, () => 40 + Math.random() * 45);
const waveDeny = Array.from({ length: 24 }, () => 12 + Math.random() * 28);
const ingressSeries = Array.from({ length: 24 }, () => 22 + Math.random() * 32);
const scatterPts = Array.from({ length: 32 }, () => ({
  x: Math.random(),
  y: Math.random(),
  deny: Math.random() < 0.3,
}));
const barCats = [
  { label: "HTTP", allow: 82, deny: 18 },
  { label: "HTTPS", allow: 94, deny: 26 },
  { label: "API", allow: 68, deny: 34 },
  { label: "ADMIN", allow: 22, deny: 48 },
  { label: "CDN", allow: 76, deny: 12 },
  { label: "WS", allow: 55, deny: 16 },
];

function drawAreaChart(canvasId, seriesA, seriesB = null) {
  const canvas = document.getElementById(canvasId);
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  // Subtle horizontal grid
  ctx.strokeStyle = "rgba(255,255,255,0.06)";
  ctx.lineWidth = 1;
  for (let i = 1; i <= 3; i++) {
    const y = (h / 4) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  function plot(data, stroke, fillTop, fillBot) {
    const max = 105;
    const step = w / (data.length - 1);
    ctx.beginPath();
    data.forEach((v, idx) => {
      const x = idx * step;
      const y = h - (v / max) * (h - 14) - 6;
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth = 1.8;
    ctx.stroke();

    ctx.lineTo(w, h);
    ctx.lineTo(0, h);
    ctx.closePath();
    const grad = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, fillTop);
    grad.addColorStop(1, fillBot);
    ctx.fillStyle = grad;
    ctx.fill();
  }

  plot(seriesA, "rgba(241, 245, 249, 0.85)", "rgba(241, 245, 249, 0.16)", "rgba(241, 245, 249, 0)");
  if (seriesB) {
    plot(seriesB, "rgba(255, 59, 83, 0.95)", "rgba(239, 35, 60, 0.35)", "rgba(239, 35, 60, 0)");
  }
}

function drawScatter() {
  const canvas = document.getElementById("scatterCanvas");
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  ctx.strokeStyle = "rgba(255,255,255,0.06)";
  for (let i = 1; i <= 3; i++) {
    const y = (h / 4) * i;
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  for (const p of scatterPts) {
    ctx.beginPath();
    ctx.arc(10 + p.x * (w - 20), 10 + p.y * (h - 20), 3, 0, Math.PI * 2);
    ctx.fillStyle = p.deny ? "rgba(255, 59, 83, 0.9)" : "rgba(226, 232, 240, 0.7)";
    ctx.fill();
  }
}

function drawBottomBars() {
  const canvas = document.getElementById("bottomBarCanvas");
  const ctx = canvas.getContext("2d");
  const w = canvas.width;
  const h = canvas.height;
  ctx.clearRect(0, 0, w, h);

  const groupW = w / barCats.length;
  barCats.forEach((cat, idx) => {
    const x0 = idx * groupW + groupW * 0.24;
    const hA = (cat.allow / 100) * (h - 20);
    const hD = (cat.deny / 100) * (h - 20);

    ctx.fillStyle = "#e2e8f0";
    ctx.fillRect(x0, h - 16 - hA, 8, hA);

    ctx.fillStyle = "#ef233c";
    ctx.fillRect(x0 + 11, h - 16 - hD, 8, hD);

    ctx.fillStyle = "#7c8594";
    ctx.font = "10px monospace";
    ctx.fillText(cat.label, x0 - 2, h - 3);
  });
}

function tickTelemetry() {
  const nextAllow = Math.max(25, Math.min(92, waveAllow[waveAllow.length - 1] + (Math.random() - 0.5) * 18));
  const nextDeny = Math.max(6, Math.min(58, waveDeny[waveDeny.length - 1] + (Math.random() - 0.5) * 14));
  const nextIng = Math.max(15, Math.min(88, ingressSeries[ingressSeries.length - 1] + (Math.random() - 0.5) * 16));

  waveAllow.shift(); waveAllow.push(nextAllow);
  waveDeny.shift(); waveDeny.push(nextDeny);
  ingressSeries.shift(); ingressSeries.push(nextIng);

  scatterPts.shift();
  scatterPts.push({ x: Math.random(), y: Math.random(), deny: Math.random() < 0.28 });

  const deltaTotal = Math.round(nextAllow + nextDeny);
  const deltaDrop = Math.round(nextDeny * 0.45);
  state.totalPackets += deltaTotal;
  state.blockedPackets += deltaDrop;

  els.hudConnections.textContent = (1180 + Math.round(nextAllow * 3.1)).toLocaleString();
  els.hudThroughput.innerHTML = `${(nextIng * 0.95).toFixed(1)} <small>Mbps</small>`;
  els.hudDropRate.textContent = `${((nextDeny / (nextAllow + nextDeny)) * 100).toFixed(1)}%`;
  els.bandwidthNow.textContent = `${(nextIng * 0.65).toFixed(1)} MB/s`;
  els.kpiTotalPkts.textContent = state.totalPackets.toLocaleString();
  els.kpiBlockedPkts.textContent = state.blockedPackets.toLocaleString();

  drawAreaChart("packetWaveCanvas", waveAllow, waveDeny);
  drawAreaChart("ingressCanvas", ingressSeries, ingressSeries.map((v) => v * 0.45));
  drawScatter();
  drawBottomBars();
}

drawAreaChart("packetWaveCanvas", waveAllow, waveDeny);
drawAreaChart("ingressCanvas", ingressSeries, ingressSeries.map((v) => v * 0.45));
drawScatter();
drawBottomBars();
setInterval(tickTelemetry, 1200);

/* =========================================================
   EVENT HANDLERS (CRUD + EVAL + ASN + MODAL)
   ========================================================= */
els.defaultAction.addEventListener("change", async () => {
  try {
    await compileAndSync(state.rules, els.defaultAction.value);
  } catch (err) {
    showError(err.message);
  }
});

els.addRuleForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const cidr = els.cidrInput.value.trim();
  const action = els.ruleActionInput.value;
  if (!cidr) return;

  try {
    await compileAndSync([...state.rules, { cidr, action }]);
    els.cidrInput.value = "";
    spawnPacketArc(action, true);
    showToast(`Added ${action.toUpperCase()} ${cidr}`);
  } catch (err) {
    showError(err.message);
  }
});

els.addAsnForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const asn = els.asnInput.value.trim();
  const action = els.asnActionInput.value;
  if (!asn) return;

  els.asnImportBtn.disabled = true;
  els.asnImportBtn.textContent = "…";
  showError("");
  try {
    const data = await apiRequest("/api/asn", {
      method: "POST",
      body: JSON.stringify({ asn, action }),
    });
    await compileAndSync([...state.rules, ...data.rules]);
    els.asnInput.value = "";
    spawnPacketArc(action, true);
    showToast(`Imported ${data.rules.length} prefix(es) from ${data.asn}`);
  } catch (err) {
    showError(err.message);
  } finally {
    els.asnImportBtn.disabled = false;
    els.asnImportBtn.textContent = "ASN";
  }
});

els.rulesBody.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-action]");
  if (!btn) return;
  const idx = Number(btn.dataset.index);
  const action = btn.dataset.action;
  const next = state.rules.map((r) => ({ ...r }));

  if (action === "toggle") {
    next[idx].action = next[idx].action === "allow" ? "deny" : "allow";
  } else if (action === "up" && idx > 0) {
    [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
  } else if (action === "down" && idx < next.length - 1) {
    [next[idx], next[idx + 1]] = [next[idx + 1], next[idx]];
  } else if (action === "delete") {
    next.splice(idx, 1);
  } else {
    return;
  }

  try {
    await compileAndSync(next);
  } catch (err) {
    showError(err.message);
  }
});

els.evalForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const ip = els.evalIpInput.value.trim();
  if (!ip) return;

  showError("");
  try {
    const data = await apiRequest("/api/eval", {
      method: "POST",
      body: JSON.stringify({
        ip,
        default: state.defaultAction,
        rules: state.rules,
      }),
    });
    state.matchedIndex = data.matched_index;
    renderPolicyWidgets();
    spawnPacketArc(data.action, true);

    const isAllow = data.action === "allow";
    els.evalResult.className = `eval-readout ${isAllow ? "eval-allow" : "eval-deny"}`;
    els.evalBadge.textContent = data.action.toUpperCase();
    els.evalMsg.textContent = data.matched_rule
      ? `${data.ip} -> Rule #${data.matched_index + 1} (${data.matched_rule.action} ${data.matched_rule.cidr})`
      : `${data.ip} -> Default policy (${data.action})`;
  } catch (err) {
    showError(err.message);
  }
});

els.openAclBtn.addEventListener("click", () => els.aclModal.classList.remove("hidden"));
els.closeAclBtn.addEventListener("click", () => els.aclModal.classList.add("hidden"));
els.aclModalBackdrop.addEventListener("click", () => els.aclModal.classList.add("hidden"));

els.copyAclBtn.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(state.acl);
    showToast("Copied acl.conf to clipboard");
  } catch {
    showToast("Clipboard permission denied");
  }
});

els.downloadAclBtn.addEventListener("click", () => {
  const blob = new Blob([state.acl], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "acl.conf";
  a.click();
  URL.revokeObjectURL(url);
});

els.reloadBtn.addEventListener("click", loadInitialPolicy);

els.saveBtn.addEventListener("click", async () => {
  showError("");
  try {
    const data = await apiRequest("/api/save", {
      method: "POST",
      body: JSON.stringify({ default: state.defaultAction, rules: state.rules }),
    });
    showToast(`Saved to ${data.saved}`);
  } catch (err) {
    showError(err.message);
  }
});

loadInitialPolicy();
