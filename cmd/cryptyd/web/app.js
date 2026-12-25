const state = {
  token: "",
  actor: new URLSearchParams(location.search).get("actor") || localStorage.getItem("cryptyd.actor") || "",
  code: new URLSearchParams(location.search).get("code") || "",
  view: "dashboard",
  editing: null,
  certs: [],
  postproc: defaultPostProcessing(),
  iisDraft: null,
  rdsDraft: null,
  linuxDraft: null,
  discoveredSites: [],
  mcp: null,
  mcpTab: "http",
  mcpSelectedId: "",
  mcpRevealed: {},
};

localStorage.removeItem("cryptyd.token");
if (state.actor) localStorage.setItem("cryptyd.actor", state.actor);

function defaultIIS() {
  return {
    enabled: false,
    sites: [],
    bindIp: "*",
    port: 443,
    hostnameMode: "auto",
    hostnames: [],
    requireSni: true,
    createBinding: true,
    store: "My",
  };
}

function defaultRDS() {
  return {
    enabled: false,
    rdGateway: true,
    rdWebAccess: true,
    connectionBroker: "",
    rdRedirector: false,
    rdPublishing: false,
    restartTsgateway: true,
  };
}

function defaultLinuxTarget() {
  return {
    name: "",
    host: "",
    port: 22,
    username: "",
    privateKeyPath: "",
    privateKeyInline: "",
    passphrase: "",
    knownHostsPath: "",
    hostFingerprint: "",
    insecureSkipHostKey: false,
    webServer: "apache2",
    certPath: "/etc/ssl/certs/example-fullchain.pem",
    keyPath: "/etc/ssl/private/example-privkey.pem",
    chainPath: "",
    updateConfig: true,
    configPath: "/etc/apache2/sites-available/example-ssl.conf",
    reloadCommand: "",
  };
}

function defaultLinuxSSH() {
  return { enabled: false, targets: [defaultLinuxTarget()] };
}

function defaultPostProcessing() {
  return { iis: defaultIIS(), rds: defaultRDS(), linuxSsh: defaultLinuxSSH() };
}

function clone(v) { return JSON.parse(JSON.stringify(v)); }

function applyTheme(theme) {
  const resolved = theme === "system"
    ? (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")
    : theme;
  document.documentElement.setAttribute("data-theme", resolved);
  document.body.setAttribute("data-theme", resolved);
  localStorage.setItem("cryptyd.theme", theme);
}

function initTheme() {
  const saved = localStorage.getItem("cryptyd.theme");
  applyTheme(saved || "system");
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.actor) headers["X-Cryptyd-Actor"] = state.actor;
  if (opts.body && !headers["Content-Type"]) headers["Content-Type"] = "application/json";
  const res = await fetch(path, Object.assign({}, opts, { headers, credentials: "include" }));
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
  if (!v || String(v).startsWith("0001")) return "—";
  return new Date(v).toLocaleString();
}

function countdown(cert) {
  if (!cert.notAfter || cert.notAfter.startsWith("0001")) return "—";
  const days = cert.daysRemaining;
  return `${new Date(cert.notAfter).toLocaleDateString()} · ${days}d`;
}

function workflowBadges(cert) {
  const pp = cert.postProcessing || {};
  const badges = [];
  if (pp.iis?.enabled) badges.push(badge("IIS", pp.iis.lastStatus));
  if (pp.rds?.enabled) {
    if (pp.rds.rdWebAccess !== false) badges.push(badge("RD Web", pp.rds.lastStatus));
    if (pp.rds.rdGateway !== false) badges.push(badge("RD Gateway", pp.rds.lastStatus));
  }
  if (pp.linuxSsh?.enabled) {
    const servers = new Set((pp.linuxSsh.targets || []).map(t => t.webServer || "apache2"));
    if (servers.has("apache2")) badges.push(badge("Apache2", linuxBadgeStatus(pp.linuxSsh, "apache2")));
    if (servers.has("nginx")) badges.push(badge("Nginx", linuxBadgeStatus(pp.linuxSsh, "nginx")));
    if (servers.has("custom") || servers.size === 0) badges.push(badge("Linux SSH", pp.linuxSsh.lastStatus));
  }
  return badges.length ? `<div class="pp-badges">${badges.join("")}</div>` : "";
}

function linuxBadgeStatus(linux, server) {
  const matches = (linux.targets || []).filter(t => (t.webServer || "apache2") === server);
  if (matches.some(t => t.lastStatus === "failed")) return "failed";
  if (matches.length && matches.every(t => t.lastStatus === "success")) return "success";
  return linux.lastStatus;
}

function badge(label, status) {
  const cls = status === "success" ? "ok" : (status === "failed" ? "bad" : "");
  return `<span class="pp-badge ${cls}">${escapeHtml(label)}</span>`;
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
      <td><strong>${escapeHtml(c.name)}</strong><div class="muted small">${(c.hostnames || []).map(escapeHtml).join(", ")}</div>${workflowBadges(c)}</td>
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

function loadPostProcessing(cert) {
  const src = cert?.postProcessing || {};
  const linuxTargets = (src.linuxSsh?.targets || []).map(t => Object.assign(defaultLinuxTarget(), t));
  state.postproc = {
    iis: Object.assign(defaultIIS(), src.iis || {}, { enabled: !!src.iis?.enabled }),
    rds: Object.assign(defaultRDS(), src.rds || {}, { enabled: !!src.rds?.enabled }),
    linuxSsh: Object.assign(defaultLinuxSSH(), src.linuxSsh || {}, {
      enabled: !!src.linuxSsh?.enabled,
      targets: linuxTargets.length ? linuxTargets : [defaultLinuxTarget()],
    }),
  };
  if (src.iis?.requireSni === undefined) state.postproc.iis.requireSni = state.postproc.iis.hostnameMode !== "blank";
  if (src.iis?.createBinding === undefined) state.postproc.iis.createBinding = true;
  $("pp-iis-enabled").checked = !!state.postproc.iis.enabled;
  $("pp-rds-enabled").checked = !!state.postproc.rds.enabled;
  $("pp-linux-enabled").checked = !!state.postproc.linuxSsh.enabled;
  renderPostProcessingSummary();
}

function renderPostProcessingSummary() {
  $("pp-iis-summary").textContent = state.postproc.iis.enabled ? iisSummary(state.postproc.iis) : "Disabled";
  $("pp-rds-summary").textContent = state.postproc.rds.enabled ? rdsSummary(state.postproc.rds) : "Disabled";
  $("pp-linux-summary").textContent = state.postproc.linuxSsh.enabled ? linuxSummary(state.postproc.linuxSsh) : "Disabled";
}

function linuxSummary(linux) {
  const targets = linux.targets || [];
  const servers = [...new Set(targets.map(t => {
    if (t.webServer === "nginx") return "Nginx";
    if (t.webServer === "custom") return "Files only";
    return "Apache2";
  }))];
  const count = targets.filter(t => t.host).length || targets.length;
  return `${count} server${count === 1 ? "" : "s"} · ${servers.join(", ") || "Apache2"}`;
}

function iisSummary(iis) {
  const sites = (iis.sites || []).join(", ") || "no sites selected";
  const host = iis.hostnameMode === "blank" ? "default hostname" : (iis.hostnameMode === "specific" ? ((iis.hostnames || []).join(", ") || "specific hostnames") : "SAN auto-match");
  return `${sites} · ${iis.bindIp || "*"}:${iis.port || 443} · ${host}`;
}

function rdsSummary(rds) {
  const roles = [];
  if (rds.rdGateway !== false) roles.push("RD Gateway");
  if (rds.rdWebAccess !== false) roles.push("RD Web Access");
  if (rds.rdRedirector) roles.push("Redirector");
  if (rds.rdPublishing) roles.push("Publishing");
  const broker = rds.connectionBroker ? ` · broker ${rds.connectionBroker}` : "";
  return (roles.join(", ") || "no roles selected") + broker;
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
  loadPostProcessing(cert);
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
  state.postproc.iis.enabled = $("pp-iis-enabled").checked;
  state.postproc.rds.enabled = $("pp-rds-enabled").checked;
  state.postproc.linuxSsh.enabled = $("pp-linux-enabled").checked;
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
    postProcessing: state.postproc,
  };
  if (state.editing) {
    await api("/api/certificates/" + state.editing.id, { method: "PUT", body: JSON.stringify(body) });
  } else {
    await api("/api/certificates", { method: "POST", body: JSON.stringify(body) });
  }
  $("modal").classList.add("hidden");
  await refreshDashboard();
}

async function openIISPanel() {
  state.iisDraft = clone(state.postproc.iis);
  $("iis-bind-ip").value = state.iisDraft.bindIp || "*";
  $("iis-port").value = state.iisDraft.port || 443;
  $("iis-host-mode").value = state.iisDraft.hostnameMode || "auto";
  $("iis-hosts").value = (state.iisDraft.hostnames || []).join(", ");
  $("iis-sni").checked = state.iisDraft.requireSni !== false;
  $("iis-create").checked = state.iisDraft.createBinding !== false;
  $("iis-store").value = state.iisDraft.store || "My";
  $("iis-hosts-wrap").classList.toggle("hidden", $("iis-host-mode").value !== "specific");
  $("iis-panel").classList.remove("hidden");
  $("iis-discover-status").textContent = "Discovering local IIS websites…";
  try {
    const res = await api("/api/discovery/iis-sites");
    state.discoveredSites = res.sites || [];
    $("iis-discover-status").textContent = res.message || (res.available ? "Select one or more IIS websites." : "IIS discovery is unavailable. Type a site name manually.");
  } catch (err) {
    state.discoveredSites = [];
    $("iis-discover-status").textContent = err.message + " You can still type a site name manually.";
  }
  renderIISSites();
}

function renderIISSites() {
  const selected = new Set((state.iisDraft?.sites || []).map(s => s.toLowerCase()));
  const names = [];
  const seen = new Set();
  for (const site of state.discoveredSites) {
    names.push(site);
    seen.add(site.name.toLowerCase());
  }
  for (const name of state.iisDraft?.sites || []) {
    if (!seen.has(name.toLowerCase())) names.push({ name, state: "Manual", bindings: [] });
  }
  $("iis-site-list").innerHTML = names.map(site => {
    const https = (site.bindings || []).map(b => b.bindingInformation).filter(Boolean).join(", ");
    return `<label class="site-item"><span class="check"><input type="checkbox" data-site="${escapeHtml(site.name)}" ${selected.has(site.name.toLowerCase()) ? "checked" : ""} /> ${escapeHtml(site.name)}</span><span class="muted small">${escapeHtml(site.state || "")}${https ? " · " + escapeHtml(https) : ""}</span></label>`;
  }).join("") || `<div class="muted">No IIS websites discovered. Add a site name below.</div>`;
}

function collectIISSites() {
  return Array.from($("iis-site-list").querySelectorAll("input[data-site]:checked")).map(el => el.dataset.site);
}

function saveIISPanel() {
  state.postproc.iis = {
    enabled: true,
    sites: collectIISSites(),
    bindIp: $("iis-bind-ip").value.trim() || "*",
    port: Number($("iis-port").value) || 443,
    hostnameMode: $("iis-host-mode").value,
    hostnames: $("iis-hosts").value.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean),
    requireSni: $("iis-sni").checked,
    createBinding: $("iis-create").checked,
    store: $("iis-store").value,
  };
  $("pp-iis-enabled").checked = true;
  $("iis-panel").classList.add("hidden");
  renderPostProcessingSummary();
}

function openRDSPanel() {
  state.rdsDraft = clone(state.postproc.rds);
  $("rds-gateway").checked = state.rdsDraft.rdGateway !== false;
  $("rds-web").checked = state.rdsDraft.rdWebAccess !== false;
  $("rds-broker").value = state.rdsDraft.connectionBroker || "";
  $("rds-redirector").checked = !!state.rdsDraft.rdRedirector;
  $("rds-publishing").checked = !!state.rdsDraft.rdPublishing;
  $("rds-restart").checked = state.rdsDraft.restartTsgateway !== false;
  $("rds-panel").classList.remove("hidden");
}

function openLinuxPanel() {
  state.linuxDraft = clone(state.postproc.linuxSsh);
  if (!state.linuxDraft.targets?.length) state.linuxDraft.targets = [defaultLinuxTarget()];
  renderLinuxTargets();
  $("linux-panel").classList.remove("hidden");
}

function renderLinuxTargets() {
  $("linux-targets").innerHTML = (state.linuxDraft.targets || []).map((t, i) => `
    <div class="linux-target" data-index="${i}" data-linux-id="${escapeHtml(t.id || "")}">
      <div class="linux-target-head">
        <strong>Target ${i + 1}</strong>
        <button type="button" class="btn" data-linux-remove="${i}">Remove</button>
      </div>
      <div class="row">
        <label>Target name <input data-linux="name" value="${escapeHtml(t.name || "")}" placeholder="web-1" /></label>
        <label>Host <input data-linux="host" value="${escapeHtml(t.host || "")}" placeholder="linux.example.com" /></label>
        <label>Port <input data-linux="port" type="number" value="${t.port || 22}" /></label>
      </div>
      <div class="row">
        <label>Username <input data-linux="username" value="${escapeHtml(t.username || "")}" placeholder="deploy" /></label>
        <label>Web server
          <select data-linux="webServer">
            <option value="apache2" ${t.webServer !== "nginx" && t.webServer !== "custom" ? "selected" : ""}>Apache2</option>
            <option value="nginx" ${t.webServer === "nginx" ? "selected" : ""}>Nginx</option>
            <option value="custom" ${t.webServer === "custom" ? "selected" : ""}>Custom / Files only</option>
          </select>
        </label>
      </div>
      <div class="row wrap">
        <button type="button" class="btn" data-linux-test="${i}">Test SSH connection</button>
        <span class="muted small ssh-test-result" data-linux-test-result="${i}"></span>
      </div>
      <label>Private key path (OpenSSH, PEM, or PuTTY .ppk) <input data-linux="privateKeyPath" value="${escapeHtml(t.privateKeyPath || "")}" placeholder="C:\\Users\\ops\\.ssh\\id_ed25519 or key.ppk" /></label>
      <label>Or paste private key (OpenSSH, PEM, or PuTTY .ppk v2/v3)
        <textarea data-linux="privateKeyInline" rows="2" placeholder="Paste an OpenSSH, PEM, or PuTTY .ppk (v2/v3) private key">${escapeHtml(t.privateKeyInline || "")}</textarea>
      </label>
      <label>Key passphrase <input data-linux="passphrase" type="password" value="${escapeHtml(t.passphrase || "")}" /></label>
      <div class="row">
        <label>known_hosts path <input data-linux="knownHostsPath" value="${escapeHtml(t.knownHostsPath || "")}" placeholder="Optional" /></label>
        <label>Host key fingerprint <input data-linux="hostFingerprint" value="${escapeHtml(t.hostFingerprint || "")}" placeholder="SHA256:… pin after Test SSH connection" /></label>
      </div>
      <label class="check"><input data-linux="insecureSkipHostKey" type="checkbox" ${t.insecureSkipHostKey ? "checked" : ""} /> Skip host key verification (lab/internal use only)</label>
      <label>Certificate / fullchain path <input data-linux="certPath" value="${escapeHtml(t.certPath || "")}" /></label>
      <label>Private key path on server <input data-linux="keyPath" value="${escapeHtml(t.keyPath || "")}" /></label>
      <label>Optional chain file path <input data-linux="chainPath" value="${escapeHtml(t.chainPath || "")}" placeholder="/etc/ssl/certs/example-chain.pem" /></label>
      <label class="check"><input data-linux="updateConfig" type="checkbox" ${t.updateConfig ? "checked" : ""} /> Update web server config file</label>
      <label>Remote config file path <input data-linux="configPath" value="${escapeHtml(t.configPath || "")}" /></label>
      <label>Custom reload command <input data-linux="reloadCommand" value="${escapeHtml(t.reloadCommand || "")}" placeholder="Optional override" /></label>
    </div>`).join("");
}

function collectLinuxTargets() {
  return Array.from($("linux-targets").querySelectorAll(".linux-target")).map(card => {
    const val = (name) => card.querySelector(`[data-linux="${name}"]`);
    return {
      id: card.dataset.linuxId || "",
      name: val("name").value.trim(),
      host: val("host").value.trim(),
      port: Number(val("port").value) || 22,
      username: val("username").value.trim(),
      webServer: val("webServer").value,
      privateKeyPath: val("privateKeyPath").value.trim(),
      privateKeyInline: val("privateKeyInline").value,
      passphrase: val("passphrase").value,
      knownHostsPath: val("knownHostsPath").value.trim(),
      hostFingerprint: val("hostFingerprint").value.trim(),
      insecureSkipHostKey: val("insecureSkipHostKey").checked,
      certPath: val("certPath").value.trim(),
      keyPath: val("keyPath").value.trim(),
      chainPath: val("chainPath").value.trim(),
      updateConfig: val("updateConfig").checked,
      configPath: val("configPath").value.trim(),
      reloadCommand: val("reloadCommand").value.trim(),
    };
  });
}

function saveLinuxPanel() {
  state.postproc.linuxSsh = { enabled: true, targets: collectLinuxTargets() };
  $("pp-linux-enabled").checked = true;
  $("linux-panel").classList.add("hidden");
  renderPostProcessingSummary();
}

function saveRDSPanel() {
  state.postproc.rds = {
    enabled: true,
    rdGateway: $("rds-gateway").checked,
    rdWebAccess: $("rds-web").checked,
    connectionBroker: $("rds-broker").value.trim(),
    rdRedirector: $("rds-redirector").checked,
    rdPublishing: $("rds-publishing").checked,
    restartTsgateway: $("rds-restart").checked,
  };
  $("pp-rds-enabled").checked = true;
  $("rds-panel").classList.add("hidden");
  renderPostProcessingSummary();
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
  $("svc-detail").textContent = `Service ${status.service?.name || "Cryptyd"} · installed=${!!status.service?.installed} · running=${!!status.service?.running} · ${status.service?.state || ""}`;
  await loadMCPSettings();
}

async function loadMCPSettings() {
  const mcp = await api("/api/mcp");
  state.mcp = mcp;
  $("mcp-enabled").checked = mcp.enabled !== false;
  $("mcp-bind").value = mcp.bind || "";
  $("mcp-allow-key").checked = !!mcp.allowPrivateKeyDelivery;
  $("mcp-tls-cert").value = mcp.tlsCertPath || "";
  $("mcp-tls-key").value = mcp.tlsKeyPath || "";
  $("mcp-endpoint").value = mcp.endpoint || "";
  const tokens = mcp.tokens || [];
  if (!tokens.some(t => t.id === state.mcpSelectedId)) {
    const preferred = tokens.find(t => t.enabled) || tokens[0];
    state.mcpSelectedId = preferred?.id || "";
  }
  renderMCPTokens();
  renderMCPSnippet();
}

function selectedMCPToken() {
  return (state.mcp?.tokens || []).find(t => t.id === state.mcpSelectedId) || null;
}

function renderMCPTokens() {
  const tokens = state.mcp?.tokens || [];
  $("mcp-token-list").innerHTML = tokens.map(tok => {
    const revealed = !!state.mcpRevealed[tok.id];
    const preview = revealed ? (tok.token || "") : "••••••••••••••••";
    const created = tok.createdAt ? fmtDate(tok.createdAt) : "—";
    const used = tok.lastUsedAt && !String(tok.lastUsedAt).startsWith("0001") ? fmtDate(tok.lastUsedAt) : "Never";
    return `<div class="mcp-token-card ${tok.id === state.mcpSelectedId ? "selected" : ""}" data-token-id="${escapeHtml(tok.id)}">
      <div class="row wrap">
        <label>Name <input data-token-name="${escapeHtml(tok.id)}" value="${escapeHtml(tok.name || "")}" /></label>
        <label class="check"><input type="checkbox" data-token-enabled="${escapeHtml(tok.id)}" ${tok.enabled ? "checked" : ""} /> <span class="${tok.enabled ? "mcp-status-on" : "mcp-status-off"}">${tok.enabled ? "Active" : "Disabled"}</span></label>
      </div>
      <div class="mcp-token-meta"><span>Created ${escapeHtml(created)}</span><span>Last used ${escapeHtml(used)}</span></div>
      <label>Token <input data-token-secret="${escapeHtml(tok.id)}" value="${escapeHtml(preview)}" readonly /></label>
      <div class="mcp-scope-row">
        ${["read", "issue", "deploy", "delete"].map(scope => `<label class="check"><input type="checkbox" data-token-scope="${escapeHtml(tok.id)}" value="${scope}" ${(tok.scopes || []).includes(scope) || (!(tok.scopes || []).length && scope === "read") ? "checked" : ""} /> ${scope}</label>`).join("")}
      </div>
      <label>Allowed domains <input data-token-domains="${escapeHtml(tok.id)}" value="${escapeHtml((tok.allowedDomains || []).join(", "))}" placeholder="Blank allows all domains; e.g. example.com, *.example.com" /></label>
      <div class="mcp-token-actions">
        <button type="button" class="btn" data-token-policy="${escapeHtml(tok.id)}">Save scopes</button>
        <button type="button" class="btn" data-token-reveal="${escapeHtml(tok.id)}">${revealed ? "Hide" : "Reveal"}</button>
        <button type="button" class="btn" data-token-copy="${escapeHtml(tok.id)}">Copy Token</button>
        <button type="button" class="btn" data-token-use="${escapeHtml(tok.id)}">Use in Client Config</button>
        <button type="button" class="btn" data-token-rename="${escapeHtml(tok.id)}">Rename</button>
        <button type="button" class="btn danger" data-token-delete="${escapeHtml(tok.id)}">Delete / Revoke</button>
      </div>
    </div>`;
  }).join("") || `<div class="muted">No MCP tokens yet. Create one to connect an agent.</div>`;
}

function renderMCPSnippet() {
  const mcp = state.mcp || {};
  const selected = selectedMCPToken();
  if (state.mcpTab === "stdio") {
    const name = selected?.name || "";
    $("mcp-snippet").value = JSON.stringify({
      mcpServers: { cryptyd: { command: "cryptyd", args: name ? ["mcp", "--token-name", name] : ["mcp"] } },
    }, null, 2);
  } else {
    $("mcp-snippet").value = JSON.stringify({
      mcpServers: {
        cryptyd: {
          url: mcp.endpoint || "",
          headers: { Authorization: "Bearer " + (selected?.token || mcp.token || "") },
        },
      },
    }, null, 2);
  }
  document.querySelectorAll(".mcp-tab").forEach(btn => btn.classList.toggle("active", btn.dataset.mcpTab === state.mcpTab));
}

async function saveMCPSettings() {
  const body = {
    enabled: $("mcp-enabled").checked,
    bind: $("mcp-bind").value.trim(),
    allowPrivateKeyDelivery: $("mcp-allow-key").checked,
    tlsCertPath: $("mcp-tls-cert").value.trim(),
    tlsKeyPath: $("mcp-tls-key").value.trim(),
  };
  state.mcp = await api("/api/mcp", { method: "PUT", body: JSON.stringify(body) });
  await loadMCPSettings();
  $("mcp-save-result").textContent = "MCP settings saved and applied.";
}

async function copyText(value, okMsg) {
  await navigator.clipboard.writeText(value || "");
  $("mcp-save-result").textContent = okMsg;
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
    theme: localStorage.getItem("cryptyd.theme") || "system",
  };
  await api("/api/settings", { method: "PUT", body: JSON.stringify(body) });
  await loadSettings();
}

async function loadActivity() {
  const q = new URLSearchParams({ level: $("log-level").value, q: $("log-q").value });
  const [logs, history] = await Promise.all([api("/api/logs?" + q), api("/api/history")]);
  $("log-list").innerHTML = (logs || []).slice().reverse().map(e =>
    `<div class="log-item">${mcpActorBadge(e)}<span class="lvl-${e.level}">${e.level}</span> ${fmtDate(e.time)} ${escapeHtml(e.message)}</div>`
  ).join("") || `<div class="muted">No log entries.</div>`;
  const qtext = ($("log-q").value || "").toLowerCase();
  $("history-list").innerHTML = (history || []).slice().reverse().filter(e => {
    if (!qtext) return true;
    return [e.action, e.status, e.detail, e.actor, e.source, e.certId].some(v => String(v || "").toLowerCase().includes(qtext));
  }).map(e =>
    `<div class="log-item">${mcpActorBadge(e)}${fmtDate(e.time)} · ${escapeHtml(e.action)} · ${escapeHtml(e.status)} · ${escapeHtml(e.detail || "")}</div>`
  ).join("") || `<div class="muted">No orders yet.</div>`;
}

function mcpActorBadge(entry) {
  if (!entry) return "";
  if (entry.source === "gui" && entry.actor) return `<span class="gui-badge">GUI: ${escapeHtml(entry.actor)}</span>`;
  if (entry.source === "mcp" && entry.actor) return `<span class="mcp-badge">MCP: ${escapeHtml(entry.actor)}</span>`;
  if (entry.source === "system") return `<span class="system-badge">System</span>`;
  if (entry.actor && String(entry.detail || entry.message || "").includes("MCP")) {
    return `<span class="mcp-badge">MCP: ${escapeHtml(entry.actor)}</span>`;
  }
  if (entry.source === "mcp" || String(entry.detail || entry.message || "").includes("MCP")) {
    return `<span class="mcp-badge">MCP</span>`;
  }
  return "";
}

async function loadWhoami() {
  try {
    const who = await api("/api/whoami");
    if (!state.actor && who?.username) {
      state.actor = who.username;
      localStorage.setItem("cryptyd.actor", state.actor);
    }
  } catch {}
  if ($("gui-user-pill")) $("gui-user-pill").textContent = state.actor ? ("GUI: " + state.actor) : "GUI";
}

function workflowDetail(title, wf) {
  if (!wf?.enabled) return `<p>${escapeHtml(title)}: disabled</p>`;
  const status = wf.lastStatus || "not run yet";
  const when = wf.lastAt ? fmtDate(wf.lastAt) : "—";
  const err = wf.lastError ? `<div class="muted small">${escapeHtml(wf.lastError)}</div>` : "";
  return `<p>${escapeHtml(title)}: ${escapeHtml(status)} · ${when}${err}</p>`;
}

function showDetails(cert) {
  const pp = cert.postProcessing || {};
  $("details-body").innerHTML = `
    <p><strong>${escapeHtml(cert.name)}</strong></p>
    <p class="muted">${(cert.hostnames || []).join(", ")}</p>
    <p>Status: ${escapeHtml(cert.status)}</p>
    <p>Expiry: ${fmtDate(cert.notAfter)}</p>
    <p>ARI CertID: ${escapeHtml(cert.ariCertId || "—")}</p>
    <p>ARI window: ${fmtDate(cert.ariWindowStart)} → ${fmtDate(cert.ariWindowEnd)}</p>
    <p>Scheduled renewal: ${fmtDate(cert.scheduledRenewal)}</p>
    ${workflowDetail("IIS Website", pp.iis)}
    ${workflowDetail("RD Web & RD Gateway", pp.rds)}
    ${workflowDetail("Linux SSH", pp.linuxSsh)}
    ${(pp.linuxSsh?.targets || []).map(t => `<p class="muted small">${escapeHtml(t.name || t.host || "target")} · ${escapeHtml(t.webServer || "apache2")} · ${escapeHtml(t.lastStatus || "not run yet")}${t.lastError ? " · " + escapeHtml(t.lastError) : ""}</p>`).join("")}
    <div class="row wrap">
      <button class="btn primary" id="details-deploy" data-id="${cert.id}">Run post-processing</button>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=fullchain.pem">fullchain.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=cert.pem">cert.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=privkey.pem">privkey.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=chain.pem">chain.pem</a>
      <a class="btn" href="/api/certificates/${cert.id}/export?file=cert.pfx">cert.pfx</a>
    </div>`;
  $("details").classList.remove("hidden");
  $("details-deploy")?.addEventListener("click", async () => {
    try {
      await api(`/api/certificates/${cert.id}/deploy`, { method: "POST" });
      await refreshDashboard();
      const updated = state.certs.find(c => c.id === cert.id);
      if (updated) showDetails(updated);
    } catch (err) {
      alert(err.message);
      await refreshDashboard();
    }
  });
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
$("pp-iis-enabled").addEventListener("change", () => {
  state.postproc.iis.enabled = $("pp-iis-enabled").checked;
  renderPostProcessingSummary();
});
$("pp-rds-enabled").addEventListener("change", () => {
  state.postproc.rds.enabled = $("pp-rds-enabled").checked;
  if (state.postproc.rds.enabled) {
    if (state.postproc.rds.rdGateway === undefined) state.postproc.rds.rdGateway = true;
    if (state.postproc.rds.rdWebAccess === undefined) state.postproc.rds.rdWebAccess = true;
  }
  renderPostProcessingSummary();
});
$("pp-iis-configure").addEventListener("click", () => openIISPanel().catch(err => alert(err.message)));
$("pp-rds-configure").addEventListener("click", openRDSPanel);
$("pp-linux-enabled").addEventListener("change", () => {
  state.postproc.linuxSsh.enabled = $("pp-linux-enabled").checked;
  renderPostProcessingSummary();
});
$("pp-linux-configure").addEventListener("click", openLinuxPanel);
$("linux-panel-close").addEventListener("click", () => $("linux-panel").classList.add("hidden"));
$("linux-panel-cancel").addEventListener("click", () => $("linux-panel").classList.add("hidden"));
$("linux-panel-save").addEventListener("click", saveLinuxPanel);
$("linux-target-add").addEventListener("click", () => {
  state.linuxDraft.targets = collectLinuxTargets();
  state.linuxDraft.targets.push(defaultLinuxTarget());
  renderLinuxTargets();
});
$("linux-targets").addEventListener("click", async (ev) => {
  const remove = ev.target.closest("[data-linux-remove]");
  if (remove) {
    state.linuxDraft.targets = collectLinuxTargets().filter((_, i) => i !== Number(remove.dataset.linuxRemove));
    if (!state.linuxDraft.targets.length) state.linuxDraft.targets = [defaultLinuxTarget()];
    renderLinuxTargets();
    return;
  }
  const testBtn = ev.target.closest("[data-linux-test]");
  if (!testBtn) return;
  const index = Number(testBtn.dataset.linuxTest);
  const targets = collectLinuxTargets();
  const resultEl = document.querySelector(`[data-linux-test-result="${index}"]`);
  resultEl.textContent = "Testing…";
  try {
    const body = Object.assign({}, targets[index], {
      certId: state.editing?.id || "",
      targetIndex: index,
    });
    const res = await api("/api/discovery/test-ssh", { method: "POST", body: JSON.stringify(body) });
    resultEl.textContent = `${res.message || "Connected"} · sudo=${!!res.sudo} · apache2=${!!res.apache2} · nginx=${!!res.nginx}${res.fingerprint ? " · " + res.fingerprint : ""}`;
    if (res.fingerprint) {
      const fp = document.querySelectorAll(".linux-target")[index]?.querySelector('[data-linux="hostFingerprint"]');
      if (fp && !fp.value.trim()) fp.value = res.fingerprint;
    }
  } catch (err) {
    resultEl.textContent = err.message;
  }
});
$("iis-panel-close").addEventListener("click", () => $("iis-panel").classList.add("hidden"));
$("iis-panel-cancel").addEventListener("click", () => $("iis-panel").classList.add("hidden"));
$("iis-panel-save").addEventListener("click", saveIISPanel);
$("iis-host-mode").addEventListener("change", () => {
  $("iis-hosts-wrap").classList.toggle("hidden", $("iis-host-mode").value !== "specific");
  if ($("iis-host-mode").value === "blank") $("iis-sni").checked = false;
  else if (!$("iis-sni").checked) $("iis-sni").checked = true;
});
$("iis-site-add").addEventListener("click", () => {
  const name = $("iis-site-manual").value.trim();
  if (!name) return;
  state.iisDraft.sites = Array.from(new Set([...(state.iisDraft.sites || []), name]));
  $("iis-site-manual").value = "";
  renderIISSites();
});
$("rds-panel-close").addEventListener("click", () => $("rds-panel").classList.add("hidden"));
$("rds-panel-cancel").addEventListener("click", () => $("rds-panel").classList.add("hidden"));
$("rds-panel-save").addEventListener("click", saveRDSPanel);
$("btn-save-settings").addEventListener("click", () => saveSettings().catch(err => alert(err.message)));
$("mcp-save").addEventListener("click", () => saveMCPSettings().catch(err => alert(err.message)));
$("mcp-copy-endpoint").addEventListener("click", () => copyText($("mcp-endpoint").value, "Endpoint URL copied.").catch(err => alert(err.message)));
$("mcp-copy-snippet").addEventListener("click", () => copyText($("mcp-snippet").value, "MCP client config copied.").catch(err => alert(err.message)));
$("mcp-create-token").addEventListener("click", async () => {
  const name = $("mcp-new-name").value.trim();
  if (!name) { alert("Enter a token name."); return; }
  try {
    state.mcp = await api("/api/mcp/tokens", { method: "POST", body: JSON.stringify({ name }) });
    $("mcp-new-name").value = "";
    const created = (state.mcp.tokens || []).find(t => t.name === name);
    if (created) state.mcpSelectedId = created.id;
    await loadMCPSettings();
    $("mcp-save-result").textContent = `Created token ${name}.`;
  } catch (err) { alert(err.message); }
});
$("mcp-token-list").addEventListener("click", async (ev) => {
  const reveal = ev.target.closest("[data-token-reveal]");
  const copy = ev.target.closest("[data-token-copy]");
  const use = ev.target.closest("[data-token-use]");
  const rename = ev.target.closest("[data-token-rename]");
  const del = ev.target.closest("[data-token-delete]");
  try {
    if (reveal) {
      const id = reveal.dataset.tokenReveal;
      state.mcpRevealed[id] = !state.mcpRevealed[id];
      renderMCPTokens();
      return;
    }
    if (copy) {
      const tok = (state.mcp?.tokens || []).find(t => t.id === copy.dataset.tokenCopy);
      await copyText(tok?.token || "", "MCP token copied.");
      return;
    }
    if (use) {
      state.mcpSelectedId = use.dataset.tokenUse;
      renderMCPTokens();
      renderMCPSnippet();
      $("mcp-save-result").textContent = "Client config updated for the selected token.";
      return;
    }
    if (ev.target.closest("[data-token-policy]")) {
      const id = ev.target.closest("[data-token-policy]").dataset.tokenPolicy;
      const scopes = [...document.querySelectorAll(`[data-token-scope="${id}"]:checked`)].map(el => el.value);
      const domains = (document.querySelector(`[data-token-domains="${id}"]`)?.value || "").split(",").map(s => s.trim()).filter(Boolean);
      state.mcp = await api("/api/mcp/tokens/" + id, { method: "PUT", body: JSON.stringify({ scopes, allowedDomains: domains }) });
      await loadMCPSettings();
      $("mcp-save-result").textContent = "Token scopes saved.";
      return;
    }
    if (rename) {
      const id = rename.dataset.tokenRename;
      const input = document.querySelector(`[data-token-name="${id}"]`);
      state.mcp = await api("/api/mcp/tokens/" + id, { method: "PUT", body: JSON.stringify({ name: input.value.trim() }) });
      await loadMCPSettings();
      $("mcp-save-result").textContent = "Token renamed.";
      return;
    }
    if (del) {
      if (!confirm("Delete / revoke this MCP token? Agents using it will stop working.")) return;
      state.mcp = await api("/api/mcp/tokens/" + del.dataset.tokenDelete, { method: "DELETE" });
      await loadMCPSettings();
      $("mcp-save-result").textContent = "Token deleted.";
    }
  } catch (err) { alert(err.message); }
});
$("mcp-token-list").addEventListener("change", async (ev) => {
  const toggle = ev.target.closest("[data-token-enabled]");
  if (!toggle) return;
  try {
    state.mcp = await api("/api/mcp/tokens/" + toggle.dataset.tokenEnabled, {
      method: "PUT",
      body: JSON.stringify({ enabled: toggle.checked }),
    });
    await loadMCPSettings();
    $("mcp-save-result").textContent = toggle.checked ? "Token enabled." : "Token disabled.";
  } catch (err) { alert(err.message); }
});
document.querySelectorAll(".mcp-tab").forEach(btn => btn.addEventListener("click", () => {
  state.mcpTab = btn.dataset.mcpTab;
  renderMCPSnippet();
}));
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
    if (btn.dataset.act === "delete" && confirm("Delete this certificate from Cryptyd?")) {
      await api(`/api/certificates/${btn.dataset.id}`, { method: "DELETE" });
    }
    await refreshDashboard();
  } catch (err) { alert(err.message); }
});
$("log-level").addEventListener("change", loadActivity);
$("log-q").addEventListener("input", loadActivity);

async function exchangeLoginCode() {
  if (!state.code) return;
  const res = await fetch("/api/auth/exchange", {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: state.code }),
  });
  state.code = "";
  const clean = new URL(location.href);
  clean.searchParams.delete("code");
  clean.searchParams.delete("token");
  history.replaceState({}, "", clean.pathname + clean.search);
  if (!res.ok) throw new Error("GUI login code was rejected");
}

initTheme();
exchangeLoginCode().catch(err => console.error(err)).finally(() => loadWhoami().finally(() => showView("dashboard")));
setInterval(() => { if (state.view === "dashboard") refreshDashboard().catch(() => {}); }, 8000);
