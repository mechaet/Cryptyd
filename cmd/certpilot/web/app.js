const state = {
  token: new URLSearchParams(location.search).get("token") || localStorage.getItem("certpilot.token") || "",
  view: "dashboard",
  editing: null,
  certs: [],
};

if (state.token) localStorage.setItem("certpilot.token", state.token);

function applyTheme(theme) {
  const resolved = theme === "system"
    ? (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")
    : theme;
  document.documentElement.setAttribute("data-theme", resolved);
  document.body.setAttribute("data-theme", resolved);
  localStorage.setItem("certpilot.theme", theme);
}

function initTheme() {
  const saved = localStorage.getItem("certpilot.theme");
  applyTheme(saved || "system");
}

async function api(path, opts = {}) {
  const headers = Object.assign({ "X-CertPilot-Token": state.token }, opts.headers || {});
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = j.error || msg; } catch {}
    throw new Error(msg);
  }
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) return res.json();
  return res;
}

function $(id) { return document.getElementById(id); }

function showView(name) {
  state.view = name;
  document.querySelectorAll(".view").forEach(v => v.classList.toggle("active", v.id === "view-" + name));
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.view === name));
  if (name === "dashboard") refreshDashboard();
  if (name === "settings") loadSettings();
  if (name === "activity") loadActivity();
}

function fmtDate(v) {
  if (!v || v.startsWith("0001")) return "—";
  return new Date(v).toLocaleString();
}

function countdown(cert) {
  if (!cert.notAfter || cert.notAfter.startsWith("0001")) return "—";
  const days = cert.daysRemaining;
  return `${new Date(cert.notAfter).toLocaleDateString()} · ${days}d`;
}

async function refreshDashboard() {
  const [status, certs] = await Promise.all([api("/api/status"), api("/api/certificates")]);
  state.certs = certs || [];
  $("service-pill").textContent = status.service?.running ? "Service running" : "Service idle";
  $("service-pill").classList.toggle("ok", !!status.service?.running);
  $("stats").innerHTML = [
    ["Active", status.active],
    ["Expiring soon", status.expiringSoon],
    ["Failed", status.failed],
    ["Service", status.service?.running ? "Running" : "Stopped"],
  ].map(([k, v]) => `<div class="stat"><div class="k">${k}</div><div class="v">${v}</div></div>`).join("");
  $("cert-rows").innerHTML = state.certs.map(c => `
    <tr>
      <td><strong>${escapeHtml(c.name)}</strong><div class="muted small">${(c.hostnames || []).map(escapeHtml).join(", ")}</div></td>
      <td>${escapeHtml(c.challenge)}</td>
      <td>${escapeHtml(c.environment)}</td>
      <td>${countdown(c)}</td>
      <td>${escapeHtml(c.ariStatus || "unavailable")}</td>
      <td><span class="badge ${c.status}">${escapeHtml(c.status)}</span>${c.lastError ? `<div class="muted small">${escapeHtml(c.lastError)}</div>` : ""}</td>
      <td class="actions">
        <button data-act="issue" data-id="${c.id}">Issue / Renew</button>
        <button data-act="edit" data-id="${c.id}">Edit</button>
        <button data-act="details" data-id="${c.id}">Details</button>
        <button data-act="revoke" data-id="${c.id}">Revoke</button>
        <button data-act="delete" data-id="${c.id}">Delete</button>
      </td>
    </tr>`).join("") || `<tr><td colspan="7" class="muted">No certificates yet. Add one to get started.</td></tr>`;
}

function openModal(cert) {
  state.editing = cert || null;
  $("modal-title").textContent = cert ? "Edit certificate" : "Add certificate";
  $("cert-name").value = cert?.name || "";
  $("cert-hosts").value = (cert?.hostnames || []).join(", ");
  const challenge = cert?.challenge === "dns-01" ? "dns-01" : (cert?.httpMode === "webroot" ? "http-01-webroot" : "http-01");
  $("cert-challenge").value = challenge;
  $("cert-webroot").value = cert?.webroot || "";
  $("cert-keyalg").value = cert?.keyAlg || "ecdsa-p256";
  $("cert-profile").value = cert?.profile || "auto";
  $("cert-env").value = cert?.environment || "staging";
  $("cert-store").checked = cert ? !!cert.installStore : true;
  $("cert-export").value = cert?.exportDir || "";
  $("cert-hook").value = cert?.hook || "";
  updateChallengeUI();
  $("modal").classList.remove("hidden");
}

function updateChallengeUI() {
  const hosts = $("cert-hosts").value;
  const wildcard = /(^|[\s,;])\*\./.test(hosts);
  $("wildcard-hint").hidden = !wildcard;
  if (wildcard) $("cert-challenge").value = "dns-01";
  $("webroot-wrap").classList.toggle("hidden", $("cert-challenge").value !== "http-01-webroot");
}

async function saveCert() {
  const challengeSel = $("cert-challenge").value;
  const body = {
    name: $("cert-name").value,
    hostnamesRaw: $("cert-hosts").value,
    challenge: challengeSel.startsWith("http-01") ? "http-01" : "dns-01",
    httpMode: challengeSel === "http-01-webroot" ? "webroot" : "standalone",
    webroot: $("cert-webroot").value,
    keyAlg: $("cert-keyalg").value,
    profile: $("cert-profile").value,
    environment: $("cert-env").value,
    installStore: $("cert-store").checked,
    exportDir: $("cert-export").value,
    hook: $("cert-hook").value,
  };
  if (state.editing) {
    await api("/api/certificates/" + state.editing.id, { method: "PUT", body: JSON.stringify(body) });
  } else {
    await api("/api/certificates", { method: "POST", body: JSON.stringify(body) });
  }
  $("modal").classList.add("hidden");
  await refreshDashboard();
}

async function loadSettings() {
  const [cfg, account, status] = await Promise.all([api("/api/settings"), api("/api/account"), api("/api/status")]);
  $("set-env").value = cfg.environment || "staging";
  $("set-dir").value = cfg.directoryUrl || "";
  $("set-email").value = cfg.email || "";
  $("set-tos").checked = !!cfg.tosAgreed;
  if (cfg.tosUrl) $("tos-link").href = cfg.tosUrl;
  $("account-kid").textContent = account.kid ? "Account URL: " + account.kid : "No ACME account registered yet for this environment.";
  $("set-http-bind").value = cfg.httpBind || "0.0.0.0";
  $("set-http-port").value = cfg.httpPort || 80;
  $("set-cf-token").value = cfg.cloudflareToken || "";
  $("set-cf-zone").value = cfg.cloudflareZoneId || "";
  $("set-dns-timeout").value = cfg.dnsTimeoutSec || 120;
  $("set-dns-delay").value = cfg.dnsDelaySec || 5;
  $("set-ari").checked = cfg.ariEnabled !== false;
  $("set-fresh-key").checked = cfg.renewFreshKey !== false;
  $("set-keyalg").value = cfg.defaultKeyAlg || "ecdsa-p256";
  $("set-profile").value = cfg.defaultProfile || "auto";
  $("svc-detail").textContent = `Service ${status.service?.name || "CertPilot"} · installed=${!!status.service?.installed} · running=${!!status.service?.running} · ${status.service?.state || ""}`;
}

async function saveSettings() {
  const body = {
    environment: $("set-env").value,
    directoryUrl: $("set-dir").value,
    email: $("set-email").value,
    tosAgreed: $("set-tos").checked,
    httpBind: $("set-http-bind").value,
    httpPort: Number($("set-http-port").value),
    cloudflareToken: $("set-cf-token").value,
    cloudflareZoneId: $("set-cf-zone").value,
    dnsTimeoutSec: Number($("set-dns-timeout").value),
    dnsDelaySec: Number($("set-dns-delay").value),
    ariEnabled: $("set-ari").checked,
    renewFreshKey: $("set-fresh-key").checked,
    defaultKeyAlg: $("set-keyalg").value,
    defaultProfile: $("set-profile").value,
    apiBind: "127.0.0.1",
    apiPort: 8447,
    theme: localStorage.getItem("certpilot.theme") || "system",
  };
  await api("/api/settings", { method: "PUT", body: JSON.stringify(body) });
  await loadSettings();
}

async function loadActivity() {
  const q = new URLSearchParams({ level: $("log-level").value, q: $("log-q").value });
  const [logs, history] = await Promise.all([api("/api/logs?" + q), api("/api/history")]);
  $("log-list").innerHTML = (logs || []).slice().reverse().map(e =>
    `<div class="log-item"><span class="lvl-${e.level}">${e.level}</span> ${fmtDate(e.time)} ${escapeHtml(e.message)}</div>`
  ).join("") || `<div class="muted">No log entries.</div>`;
  $("history-list").innerHTML = (history || []).slice().reverse().map(e =>
    `<div class="log-item">${fmtDate(e.time)} · ${escapeHtml(e.action)} · ${escapeHtml(e.status)} · ${escapeHtml(e.detail || "")}</div>`
  ).join("") || `<div class="muted">No orders yet.</div>`;
}

function showDetails(cert) {
  $("details-body").innerHTML = `
    <p><strong>${escapeHtml(cert.name)}</strong></p>
    <p class="muted">${(cert.hostnames || []).join(", ")}</p>
    <p>Status: ${escapeHtml(cert.status)}</p>
    <p>Expiry: ${fmtDate(cert.notAfter)}</p>
    <p>ARI CertID: ${escapeHtml(cert.ariCertId || "—")}</p>
    <p>ARI window: ${fmtDate(cert.ariWindowStart)} → ${fmtDate(cert.ariWindowEnd)}</p>
    <p>Scheduled renewal: ${fmtDate(cert.scheduledRenewal)}</p>
    <div class="row wrap">
      <a class="btn" href="/api/certificates/${cert.id}/export?file=fullchain.pem&token=${encodeURIComponent(state.token)}">fullchain.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=cert.pem&token=${encodeURIComponent(state.token)}">cert.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=privkey.pem&token=${encodeURIComponent(state.token)}">privkey.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=chain.pem&token=${encodeURIComponent(state.token)}">chain.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=cert.pfx&token=${encodeURIComponent(state.token)}">cert.pfx</a>
    </div>`;
  $("details").classList.remove("hidden");
}

function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

document.querySelectorAll(".nav-btn").forEach(b => b.addEventListener("click", () => showView(b.dataset.view)));
$("theme-toggle").addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  applyTheme(current === "dark" ? "light" : "dark");
});
$("btn-add").addEventListener("click", () => openModal(null));
$("modal-close").addEventListener("click", () => $("modal").classList.add("hidden"));
$("modal-cancel").addEventListener("click", () => $("modal").classList.add("hidden"));
$("modal-save").addEventListener("click", () => saveCert().catch(err => alert(err.message)));
$("details-close").addEventListener("click", () => $("details").classList.add("hidden"));
$("cert-hosts").addEventListener("input", updateChallengeUI);
$("cert-challenge").addEventListener("change", updateChallengeUI);
$("btn-save-settings").addEventListener("click", () => saveSettings().catch(err => alert(err.message)));
$("btn-cf-test").addEventListener("click", async () => {
  try {
    const res = await api("/api/cloudflare/test", { method: "POST", body: JSON.stringify({ token: $("set-cf-token").value }) });
    $("cf-test-result").textContent = `Connected. Zones: ${(res.zones || []).map(z => z.name).join(", ") || "(none)"}`;
  } catch (err) {
    $("cf-test-result").textContent = err.message;
  }
});
document.querySelectorAll("[data-svc]").forEach(btn => btn.addEventListener("click", async () => {
  try {
    await api("/api/service", { method: "POST", body: JSON.stringify({ action: btn.dataset.svc }) });
    await loadSettings();
  } catch (err) { alert(err.message); }
}));
$("cert-rows").addEventListener("click", async (ev) => {
  const btn = ev.target.closest("button");
  if (!btn) return;
  const cert = state.certs.find(c => c.id === btn.dataset.id);
  try {
    if (btn.dataset.act === "issue") await api(`/api/certificates/${btn.dataset.id}/issue`, { method: "POST" });
    if (btn.dataset.act === "edit") openModal(cert);
    if (btn.dataset.act === "details") showDetails(cert);
    if (btn.dataset.act === "revoke" && confirm("Revoke this certificate?")) {
      await api(`/api/certificates/${btn.dataset.id}/revoke`, { method: "POST", body: JSON.stringify({ reason: 0 }) });
    }
    if (btn.dataset.act === "delete" && confirm("Delete this certificate from CertPilot?")) {
      await api(`/api/certificates/${btn.dataset.id}`, { method: "DELETE" });
    }
    await refreshDashboard();
  } catch (err) { alert(err.message); }
});
$("log-level").addEventListener("change", loadActivity);
$("log-q").addEventListener("input", loadActivity);

initTheme();
showView("dashboard");
setInterval(() => { if (state.view === "dashboard") refreshDashboard().catch(() => {}); }, 8000);
