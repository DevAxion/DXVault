const state = {
  targets: [],
  hosts: [],
  vms: [],
  repos: [],
  jobs: [],
  repoBackups: [],
  schedules: [],
  proxies: [],
  agents: [],
  cloudTargets: [],
  liveMounts: [],
  nasMounts: [],
  sanOverview: { hbas: [], luns: [], mounts: [] },
  serverPlatform: "windows",
  security: null,
  mailSettings: null,
  users: [],
  authStatus: { configured: false, authenticated: true, username: null, totpEnabled: false, destructiveLock: false, role: "Admin" },
};

const $ = (id) => document.getElementById(id);

window.closeModal = (id) => $(id).classList.add("hidden");

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(2)} ${units[i]}`;
}

function formatTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function formatTimeFull(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function showToast(msg, type = "ok") {
  const el = $("toast");
  el.textContent = msg;
  el.className = `toast ${type}`;
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add("hidden"), 6000);
}

function askDestructiveConfirm(msg) {
  return new Promise((resolve, reject) => {
    $("confirmPromptMsg").textContent = msg || "Bu silmə əməliyyatını təsdiqləyin.";
    $("confirmPromptLabel").textContent = state.authStatus?.totpEnabled
      ? "2FA (Authenticator) 6 rəqəmli kodu"
      : "Admin şifrəsi";
    $("cfmCode").value = "";
    $("confirmModal").classList.remove("hidden");
    setTimeout(() => $("cfmCode").focus(), 30);

    const cleanup = () => {
      $("confirmModal").classList.add("hidden");
      $("confirmForm").onsubmit = null;
      $("btnCancelConfirm").onclick = null;
      $("btnCancelConfirmX").onclick = null;
    };
    $("confirmForm").onsubmit = (e) => {
      e.preventDefault();
      const val = $("cfmCode").value.trim();
      cleanup();
      resolve(val);
    };
    const cancel = () => {
      cleanup();
      reject(new Error("Əməliyyat ləğv edildi."));
    };
    $("btnCancelConfirm").onclick = cancel;
    $("btnCancelConfirmX").onclick = cancel;
  });
}

async function api(url, options = {}) {
  const { headers: extraHeaders, _retried, ...rest } = options;
  const res = await fetch(url, {
    ...rest,
    headers: { "Content-Type": "application/json", ...(extraHeaders || {}) },
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => null);
  if (res.status === 403 && data?.setupRequired) {
    showSetupGate();
    throw new Error(data.error);
  }
  if (res.status === 401 && !url.startsWith("/api/auth/")) {
    showLoginGate();
    throw new Error(data?.error || "Giriş tələb olunur.");
  }
  if (res.status === 403 && data?.requireConfirm && !_retried) {
    const code = await askDestructiveConfirm(data.error);
    return api(url, {
      ...options,
      _retried: true,
      headers: { ...(extraHeaders || {}), "X-DXVault-Confirm": code },
    });
  }
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data;
}

async function refreshAll() {
  const [summary, targets, hosts, repos, jobs, schedules, proxies, agents, cloudTargets, security, mailSettings, users, liveMounts, nasMounts, sanOverview, iscsiSessions, repoVerify] = await Promise.all([
    api("/api/summary"),
    api("/api/targets"),
    api("/api/hosts"),
    api("/api/repositories"),
    api("/api/jobs"),
    api("/api/schedules"),
    api("/api/proxies"),
    api("/api/agents"),
    api("/api/cloud-targets"),
    api("/api/security/overview"),
    api("/api/alerts/mail"),
    api("/api/users").catch(() => []),
    api("/api/live-mounts").catch(() => []),
    api("/api/nas-mounts").catch(() => []),
    api("/api/san/overview").catch(() => ({ hbas: [], luns: [], mounts: [] })),
    api("/api/san/iscsi").catch(() => []),
    api("/api/repositories/verify").catch(() => []),
  ]);
  state.targets = targets;
  state.hosts = hosts;
  state.repos = repos;
  state.jobs = jobs;
  state.schedules = schedules;
  state.proxies = proxies;
  state.agents = agents;
  state.cloudTargets = cloudTargets;
  state.security = security;
  state.mailSettings = mailSettings;
  state.users = users || [];
  state.liveMounts = liveMounts || [];
  state.nasMounts = nasMounts || [];
  state.sanOverview = sanOverview || { hbas: [], luns: [], mounts: [] };
  state.iscsiSessions = iscsiSessions || [];
  state.repoVerify = Object.fromEntries((repoVerify || []).map((v) => [v.repositoryId, v]));

  renderSummary(summary);
  renderTargets();
  renderHosts();
  renderRepos();
  renderNasMounts();
  renderSanStorage();
  renderJobs();
  renderSchedules();
  renderProxies();
  renderAgents();
  renderCloudTargets();
  renderLiveMounts();
  renderSecurity();
  renderMailSettings();
  renderUsers();
  populateTargetFilter();
  populateRepoSelectors();
  populateProxySelector();
  await refreshVms();
  renderOverview();
  window.fsRefresh?.();

  if (state.repos.length > 0 && $("restoreRepoSelect").value) {
    await loadRepoBackups();
  }
  scheduleJobPollIfRunning();
}

function isJobActive(j) {
  return j.status === "Running" || j.status === "Paused" || j.status === "Cancelling";
}

function scheduleJobPollIfRunning() {
  clearTimeout(window._jobPollT);
  if (state.jobs.some(isJobActive)) {
    window._jobPollT = setTimeout(async () => {
      state.jobs = await api("/api/jobs");
      renderJobs();
      renderOverview();
      $("navJobsCount").textContent = state.jobs.length;
      if (!state.jobs.some(isJobActive)) {
        await refreshAll();
        return;
      }
      scheduleJobPollIfRunning();
    }, 1000);
  }
}

async function refreshVms() {
  const params = new URLSearchParams();
  const targetId = $("vmTargetFilter").value;
  const search = $("vmSearch").value.trim();
  const power = $("vmPowerFilter").value;
  const cbt = $("vmCbtFilter").value;
  if (targetId) params.set("targetId", targetId);
  if (search) params.set("search", search);
  if (power) params.set("powerState", power);
  if (cbt) params.set("cbtOnly", cbt);

  const qs = params.toString();
  state.vms = await api(`/api/vms${qs ? `?${qs}` : ""}`);
  renderVms();
}

function renderSummary(s) {
  $("kpiTargets").textContent = `${s.connectedTargets} / ${s.totalTargets}`;
  $("kpiHosts").textContent = s.totalHosts;
  $("kpiVms").textContent = s.totalVms;
  $("kpiVmsSub").textContent = `${s.poweredOnVms} işlək • ${s.cbtEnabledVms} CBT`;
  $("kpiDisk").textContent = formatBytes(s.totalProvisionedBytes);
  $("kpiDiskSub").textContent = `İstifadə: ${formatBytes(s.totalCommittedBytes)}`;

  $("navTargetsCount").textContent = s.totalTargets;
  $("navHostsCount").textContent = s.totalHosts;
  $("navVmsCount").textContent = s.totalVms;
  $("navReposCount").textContent = state.repos.length;
  $("navJobsCount").textContent = state.jobs.length;
  $("navSchedulesCount").textContent = state.schedules.length;
  $("navProxiesCount").textContent = state.proxies.length + 1;
  $("navAgentsCount").textContent = state.agents.length;
  $("navCloudCount").textContent = state.cloudTargets.length;

  const activeJobs = (state.jobs || []).filter(isJobActive).length;
  if ($("topTelTargets")) $("topTelTargets").textContent = `${s.connectedTargets}/${s.totalTargets}`;
  if ($("topTelVms")) $("topTelVms").textContent = s.totalVms;
  if ($("topTelRepos")) $("topTelRepos").textContent = state.repos.length;
  if ($("topTelRunning")) $("topTelRunning").textContent = activeJobs;
  if ($("topTelLed")) $("topTelLed").classList.toggle("busy", activeJobs > 0);
}

// ---------- Overview (İcmal) ----------
const OV_DAY = 86400000;
const JOB_TYPE_LABELS = { full: "Full", incremental: "Incremental", restore: "Bərpa", deploy: "Agent quraşdırma" };

function isBackupJob(j) {
  return j.backupType !== "restore" && j.backupType !== "deploy";
}

function jobTime(j) {
  const t = Date.parse(j.finishedUtc || j.startedUtc);
  return Number.isNaN(t) ? 0 : t;
}

function vmKey(targetId, moRef, name) {
  return moRef ? `${targetId || ""}|${moRef}` : `name|${name || ""}`;
}

function formatAgo(ms) {
  if (ms < 60000) return "indicə";
  const m = Math.floor(ms / 60000);
  if (m < 60) return `${m} dəq`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} saat`;
  return `${Math.floor(h / 24)} gün`;
}

function formatDuration(j) {
  const s = Date.parse(j.startedUtc);
  const e = j.finishedUtc ? Date.parse(j.finishedUtc) : Date.now();
  if (Number.isNaN(s) || Number.isNaN(e) || e < s) return "-";
  const sec = Math.round((e - s) / 1000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(Math.floor(sec / 3600))}:${pad(Math.floor((sec % 3600) / 60))}:${pad(sec % 60)}`;
}

function jobBadge(j) {
  switch (j.status) {
    case "Succeeded": return `<span class="badge badge-ok">Uğurlu</span>`;
    case "Running": return `<span class="badge badge-warn">İşləyir</span>`;
    case "Paused": return `<span class="badge badge-warn">Pauza</span>`;
    case "Cancelling": return `<span class="badge badge-warn">Dayandırılır</span>`;
    case "Cancelled": return `<span class="badge badge-muted">Ləğv edildi</span>`;
    default: return `<span class="badge badge-err" title="${esc(j.errorMessage)}">Xəta</span>`;
  }
}

function ovAlert(color, title, sub, tab) {
  const cls = tab ? "ov-alert ov-link" : "ov-alert";
  const click = tab ? ` onclick="switchTab('${tab}')"` : "";
  return `<div class="${cls}"${click}><svg style="color:var(--${color})" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M12 3 2 20h20z"/><path d="M12 10v4M12 17h.01"/></svg><div>${esc(title)}${sub ? `<div class="cell-sub" style="max-width:none;white-space:normal">${esc(sub)}</div>` : ""}</div></div>`;
}

function renderOverview() {
  if (!$("tab-overview")) return;
  const now = Date.now();
  const jobs = state.jobs || [];
  const backups = jobs.filter(isBackupJob);
  const finished = backups.filter((j) => !isJobActive(j) && j.status !== "Cancelled");
  const ok = finished.filter((j) => j.status === "Succeeded");

  // Protected = has a successful backup in the last 7 days.
  const protectedKeys = new Set(ok.filter((j) => now - jobTime(j) < 7 * OV_DAY).map((j) => vmKey(j.targetId, j.vmMoRef, j.vmName)));
  const vms = state.vms || [];
  const unprotected = vms.filter((v) => !protectedKeys.has(vmKey(v.targetId, v.moRef, v.name)));
  $("ovProtected").textContent = protectedKeys.size;
  $("ovProtectedSub").innerHTML = vms.length
    ? `${vms.length} VM · ${unprotected.length ? `<span class="dn">${unprotected.length} qorunmur</span>` : `<span class="up">hamısı qorunur</span>`}`
    : "Son 7 gündə uğurlu backup olanlar";

  const week = finished.filter((j) => now - jobTime(j) < 7 * OV_DAY);
  const weekOk = week.filter((j) => j.status === "Succeeded").length;
  $("ovSuccess").textContent = week.length ? `${((weekOk / week.length) * 100).toFixed(1)}%` : "—";
  $("ovSuccessSub").textContent = week.length ? `${weekOk} uğurlu · ${week.length - weekOk} xəta` : "Son 7 gündə backup yoxdur";

  const month = ok.filter((j) => now - jobTime(j) < 30 * OV_DAY);
  const raw = month.reduce((a, j) => a + (j.rawBytes || 0), 0);
  const stored = month.reduce((a, j) => a + (j.storedBytes || 0), 0);
  $("ovStored").textContent = formatBytes(stored);
  $("ovStoredSub").innerHTML = stored > 0 && raw > stored
    ? `Dedup + sıxma: <b class="up">${(raw / stored).toFixed(1)}×</b> qənaət`
    : `${month.length} uğurlu backup`;

  const last = ok.slice().sort((a, b) => jobTime(b) - jobTime(a))[0];
  $("ovLast").textContent = last ? formatAgo(now - jobTime(last)) : "—";
  $("ovLastSub").textContent = last ? `${last.vmName || "-"} · ${formatTime(last.finishedUtc)}` : "Hələ uğurlu backup yoxdur";
  $("ovRepoCount").textContent = state.repos.length;

  // 30-day strip (local days, oldest → today)
  const today = new Date(); today.setHours(0, 0, 0, 0);
  const days = Array.from({ length: 30 }, (_, i) => ({ t: today.getTime() - (29 - i) * OV_DAY, ok: 0, err: 0 }));
  for (const j of finished) {
    const jt = new Date(jobTime(j)); jt.setHours(0, 0, 0, 0);
    const idx = 29 - Math.round((today.getTime() - jt.getTime()) / OV_DAY);
    if (idx < 0 || idx > 29) continue;
    if (j.status === "Succeeded") days[idx].ok++; else days[idx].err++;
  }
  const maxDay = Math.max(1, ...days.map((d) => d.ok + d.err));
  $("ovHeat").innerHTML = days.map((d) => {
    const n = d.ok + d.err;
    const cls = !n ? "" : d.err && d.ok ? " w" : d.err ? " e" : "";
    const h = n ? 35 + (65 * n) / maxDay : 0;
    const label = new Date(d.t).toLocaleDateString();
    return `<div class="heat-d${cls}" title="${label}: ${d.ok} uğurlu, ${d.err} xəta">${n ? `<i style="height:${h}%"></i>` : ""}</div>`;
  }).join("");

  // 14-day sparklines under the KPIs
  const SP = 14;
  const sp = Array.from({ length: SP }, () => ({ vms: new Set(), ok: 0, all: 0, stored: 0 }));
  for (const j of finished) {
    const jt = new Date(jobTime(j)); jt.setHours(0, 0, 0, 0);
    const idx = SP - 1 - Math.round((today.getTime() - jt.getTime()) / OV_DAY);
    if (idx < 0 || idx >= SP) continue;
    sp[idx].all++;
    if (j.status === "Succeeded") {
      sp[idx].ok++;
      sp[idx].stored += j.storedBytes || 0;
      sp[idx].vms.add(vmKey(j.targetId, j.vmMoRef, j.vmName));
    }
  }
  drawSpark("ovProtectedSpark", sp.map((d) => d.vms.size), "var(--primary)");
  drawSpark("ovSuccessSpark", sp.map((d) => (d.all ? (d.ok / d.all) * 100 : null)), "var(--ok)", 100);
  drawSpark("ovStoredSpark", sp.map((d) => d.stored), "var(--warn)");
  drawSpark("ovLastSpark", sp.map((d) => d.ok), "var(--cyan)");

  // Running jobs
  const running = jobs.filter(isJobActive);
  if ($("topTelRunning")) $("topTelRunning").textContent = running.length;
  if ($("topTelLed")) $("topTelLed").classList.toggle("busy", running.length > 0);
  $("ovRunningCount").innerHTML = running.length ? `<span class="badge badge-warn">${running.length} aktiv</span>` : "";
  $("ovRunning").innerHTML = running.length
    ? running.map((j) => {
        const pct = (j.progressPercent || 0).toFixed(0);
        return `<div class="ov-row ov-link" onclick="switchTab('jobs')">
          <div class="ov-rt"><b>${esc(j.vmName || "-")}</b><span class="cell-sub">${esc(JOB_TYPE_LABELS[j.backupType] || j.backupType || "")}</span><span class="pct">${pct}%</span></div>
          <div class="prog-bar"><div class="prog-fill ${j.status === "Paused" ? "paused" : ""}" style="width:${pct}%"></div></div>
          <div class="ov-rm"><span>${formatBytes(j.bytesProcessed)} / ${formatBytes(j.totalBytes)}</span><span>${(j.speedMbS || 0).toFixed(1)} MB/s</span><span>${formatDuration(j)}</span></div>
        </div>`;
      }).join("")
    : `<div class="ov-empty">Hazırda işləyən tapşırıq yoxdur.</div>`;

  // Recent jobs
  const recent = jobs.slice().sort((a, b) => Date.parse(b.startedUtc) - Date.parse(a.startedUtc)).slice(0, 7);
  $("ovJobsEmpty").classList.toggle("hidden", recent.length > 0);
  $("ovJobs").innerHTML = recent.map((j) => `
    <tr class="clickable" onclick="switchTab('jobs')">
      <td><div class="cell-title">${esc(j.vmName || "-")}</div><div class="cell-sub">${esc(j.targetName || "")}${j.repositoryName ? ` · ${esc(j.repositoryName)}` : ""}</div></td>
      <td>${esc(JOB_TYPE_LABELS[j.backupType] || j.backupType || "-")}</td>
      <td>${jobBadge(j)}</td>
      <td class="mono">${formatDuration(j)}</td>
      <td class="mono">${j.status === "Succeeded" && j.storedBytes > 0 && isBackupJob(j) ? formatBytes(j.storedBytes) : "—"}</td>
      <td class="cell-sub">${formatTime(j.startedUtc)}</td>
    </tr>`).join("");

  // Attention list
  const alerts = [];
  const latestByVm = new Map();
  for (const j of finished.slice().sort((a, b) => jobTime(a) - jobTime(b))) latestByVm.set(vmKey(j.targetId, j.vmMoRef, j.vmName), j);
  const failing = [...latestByVm.values()].filter((j) => j.status !== "Succeeded");
  for (const j of failing.slice(0, 3)) alerts.push(ovAlert("err", `${j.vmName || "-"} backup-ı uğursuz oldu`, j.errorMessage || formatTime(j.finishedUtc), "jobs"));
  if (failing.length > 3) alerts.push(ovAlert("err", `Daha ${failing.length - 3} iş yükünün son backup-ı uğursuzdur`, "", "jobs"));
  if (unprotected.length) {
    const names = unprotected.slice(0, 3).map((v) => v.name).join(", ") + (unprotected.length > 3 ? " …" : "");
    alerts.push(ovAlert("warn", `${unprotected.length} VM-in son 7 gündə uğurlu backup-ı yoxdur`, names, "vms"));
  }
  const sec = state.security;
  if (sec && sec.entropyAlertsCount > 0) alerts.push(ovAlert("err", `${sec.entropyAlertsCount} ransomware şübhəsi (entropy) aşkarlandı`, "Təhlükəsizlik bölməsini yoxlayın", "security"));
  if (sec && sec.authConfigured === false) alerts.push(ovAlert("warn", "Admin istifadəçi yaradılmayıb", "Konsol və API parolsuz açıqdır", "security"));
  for (const r of state.repos) {
    if (!r.totalBytes) continue;
    const pct = ((r.totalBytes - (r.freeBytes || 0)) / r.totalBytes) * 100;
    if (pct >= 80) alerts.push(ovAlert(pct >= 90 ? "err" : "warn", `Repository "${r.name}" diski ${pct.toFixed(0)}% doludur`, `${formatBytes(r.freeBytes || 0)} boş qalıb`, "repos"));
  }
  for (const v of Object.values(state.repoVerify || {})) {
    if (v.state === "done" && v.result && !v.result.ok) {
      const r = state.repos.find((x) => x.id === v.repositoryId);
      alerts.push(ovAlert("err", `Repository "${r?.name || "?"}" yoxlaması problem tapdı`, `itkin ${v.result.missing_chunks}, zədəli ${v.result.corrupt_chunks} chunk`, "repos"));
    }
  }
  if (!state.repos.length) alerts.push(ovAlert("warn", "Repository yoxdur", "Backup saxlamaq üçün repository yaradın", "repos"));
  $("ovAlerts").innerHTML = alerts.length
    ? alerts.join("")
    : `<div class="ov-empty"><span class="up">●</span> Hər şey qaydasındadır.</div>`;
}

function renderTargets() {
  const body = $("targetsBody");
  $("targetsEmpty").classList.toggle("hidden", state.targets.length > 0);
  body.innerHTML = state.targets.map((t) => {
    const statusBadge =
      t.status === "Connected"
        ? `<span class="badge badge-ok">Connected</span>`
        : t.status === "Error"
        ? `<span class="badge badge-err" title="${esc(t.lastError)}">Error</span>`
        : `<span class="badge badge-muted">Pending</span>`;

    const apiBadge = t.status !== "Connected"
      ? `<span class="badge badge-muted">-</span>`
      : t.apiType === "ProxmoxVE"
      ? `<span class="badge badge-ok">PVE vzdump + API</span>`
      : t.apiType === "AzureRM"
      ? `<span class="badge badge-ok">Azure SAS + PageDelta</span>`
      : t.apiReadOnly
      ? `<span class="badge badge-warn">Read-Only (SSH)</span>`
      : `<span class="badge badge-ok">VADP + CBT</span>`;

    const kind = t.apiType === "VirtualCenter" ? "vCenter" : t.apiType === "HostAgent" ? "ESXi" : t.apiType === "ProxmoxVE" ? "Proxmox VE" : t.apiType === "AzureRM" ? "Azure" : "Auto";

    return `
      <tr>
        <td>
          <strong>${esc(t.name)}</strong>
          ${t.lastError ? `<div class="muted" style="color:var(--err-text);font-size:12px;">${esc(t.lastError)}</div>` : ""}
        </td>
        <td><code>${esc(t.endpoint)}</code><div class="muted" style="font-size:12px;">${esc(t.username)} • Proxy: ${esc(t.proxyName || "Lokal")}</div></td>
        <td><strong>${kind}</strong> ${esc(t.apiVersion)}<div class="muted" style="font-size:12px;">${esc(t.productName)}</div></td>
        <td>${apiBadge}</td>
        <td><span class="nowrap">${t.hostCount} host / ${t.vmCount} VM</span></td>
        <td>${statusBadge}</td>
        <td><span class="nowrap" title="${esc(formatTimeFull(t.lastSyncedUtc))}">${formatTime(t.lastSyncedUtc)}</span></td>
        <td class="right"><div class="action-row">
          <button class="btn btn-secondary btn-sm" onclick="syncTarget('${t.id}')">Sync</button>
          <button class="btn btn-secondary btn-sm" onclick="openEditTarget('${t.id}')">Düzəliş</button>
          <button class="btn btn-danger btn-sm" onclick="deleteTarget('${t.id}', '${esc(t.name)}')">Sil</button>
        </div></td>
      </tr>
    `;
  }).join("");
}

function renderHosts() {
  const body = $("hostsBody");
  $("hostsEmpty").classList.toggle("hidden", state.hosts.length > 0);
  body.innerHTML = state.hosts.map((h) => {
    const mode = h.apiReadOnly
      ? `<span class="badge badge-warn">API Read-Only</span>`
      : `<span class="badge badge-ok">API Write (VADP)</span>`;
    return `
      <tr>
        <td><strong>${esc(h.name)}</strong> <span class="muted">(${esc(h.moRef)})</span></td>
        <td>${esc(h.targetName)}</td>
        <td>${esc(h.product)}</td>
        <td><span class="badge ${h.connectionState === "connected" ? "badge-ok" : "badge-warn"}">${esc(h.connectionState)}</span></td>
        <td>${mode}</td>
        <td>${esc(h.readOnlyReason || h.licenseSummary || "-")}</td>
      </tr>
    `;
  }).join("");
}

window._collapsedVmGroups = new Set();

function buildHostLookup() {
  const map = new Map();
  for (const h of state.hosts || []) {
    map.set(`${h.targetId}|${h.moRef}`, h.name);
  }
  return map;
}

function formatOsTag(guestOs) {
  const g = (guestOs || "").toLowerCase();
  if (g.includes("windows")) return `<span class="os-tag win">Win</span>`;
  if (g.includes("linux") || g.includes("ubuntu") || g.includes("centos") || g.includes("debian") || g.includes("rhel") || g.includes("suse")) {
    return `<span class="os-tag lin">Linux</span>`;
  }
  return `<span class="os-tag">VM</span>`;
}

function renderVmRow(vm, idx, hostMap) {
  const pwrClass = vm.powerState === "poweredOn" ? "on" : vm.powerState === "suspended" ? "susp" : "off";
  const pwrLabel = vm.powerState === "poweredOn"
    ? `<span class="badge badge-ok">On</span>`
    : vm.powerState === "suspended"
    ? `<span class="badge badge-warn">Susp</span>`
    : `<span class="badge badge-muted">Off</span>`;
  const cbtBadge = vm.cbtEnabled
    ? `<span class="badge badge-ok" title="CBT Aktiv">CBT</span>`
    : `<span class="badge badge-muted" title="CBT Bağlı">No CBT</span>`;
  const snapBadge = vm.hasSnapshot
    ? ` <span class="badge badge-warn" title="Aktiv Snapshot var">Snap</span>`
    : "";
  const hostName = hostMap.get(`${vm.targetId}|${vm.hostMoRef}`) || "";
  const prov = vm.totalDiskBytes || 0;
  const comm = vm.committedBytes || 0;
  const ratio = prov > 0 ? Math.min(Math.round((comm / prov) * 100), 100) : 0;

  return `
    <tr>
      <td class="clickable" onclick="openVmDetails(${idx})">
        <div class="vm-name-line">
          <span class="pwr-dot ${pwrClass}" title="${esc(vm.powerState)}"></span>
          <strong>${esc(vm.name)}</strong>
          <span class="muted" style="font-size:11px;">(${esc(vm.moRef)})</span>
        </div>
        <div class="vm-sub">${formatOsTag(vm.guestOs)} <span>${esc(vm.guestOs || "Guest OS məlum deyil")}</span></div>
      </td>
      <td><div class="status-stack">${pwrLabel}${cbtBadge}${snapBadge}</div></td>
      <td>
        <div class="cell-title">${esc(vm.targetName)}</div>
        <div class="cell-sub" title="${esc(hostName || "-")}">${esc(hostName || "-")}</div>
      </td>
      <td>
        <div class="mini-bar-wrap">
          <div class="mini-bar-text">
            <span><strong>${formatBytes(comm)}</strong> / ${formatBytes(prov)}</span>
            <span class="muted">${vm.disks.length}d</span>
          </div>
          <div class="mini-bar"><div class="mini-bar-fill" style="width:${ratio}%"></div></div>
        </div>
      </td>
      <td class="right"><div class="action-row">
        <button class="btn btn-secondary btn-sm" onclick="openVmDetails(${idx})">Disklər</button>
        <button class="btn btn-primary btn-sm" onclick="openBackupModal(${idx})">Backup Al</button>
      </div></td>
    </tr>
  `;
}

window.toggleVmGroup = (encodedKey) => {
  const key = decodeURIComponent(encodedKey);
  if (window._collapsedVmGroups.has(key)) window._collapsedVmGroups.delete(key);
  else window._collapsedVmGroups.add(key);
  renderVms();
};

function renderVms() {
  const body = $("vmsBody");
  const mode = $("vmGroupMode")?.value || "target";
  const hostMap = buildHostLookup();
  $("vmsEmpty").classList.toggle("hidden", state.vms.length > 0);
  if ($("btnToggleVmGroups")) {
    $("btnToggleVmGroups").classList.toggle("hidden", mode === "flat" || state.vms.length === 0);
  }

  const onCnt = state.vms.filter((v) => v.powerState === "poweredOn").length;
  const cbtCnt = state.vms.filter((v) => v.cbtEnabled).length;
  const snapCnt = state.vms.filter((v) => v.hasSnapshot).length;
  const totalProv = state.vms.reduce((a, v) => a + (v.totalDiskBytes || 0), 0);
  const totalComm = state.vms.reduce((a, v) => a + (v.committedBytes || 0), 0);
  if ($("vmStatsBar")) {
    $("vmStatsBar").innerHTML = `
      <span class="badge badge-muted">${state.vms.length} VM</span>
      <span class="badge badge-ok">${onCnt} İşlək</span>
      <span class="badge badge-ok">${cbtCnt} CBT</span>
      ${snapCnt > 0 ? `<span class="badge badge-warn">${snapCnt} Snapshot</span>` : ""}
      <span>Həcm: <strong>${formatBytes(totalComm)}</strong> / ${formatBytes(totalProv)}</span>
    `;
  }

  if (mode === "flat") {
    body.innerHTML = state.vms.map((vm, idx) => renderVmRow(vm, idx, hostMap)).join("");
    return;
  }

  const groups = new Map();
  state.vms.forEach((vm, idx) => {
    const hostName = hostMap.get(`${vm.targetId}|${vm.hostMoRef}`) || "Host təyin olunmayıb";
    const key = mode === "host" ? `${vm.targetName} → ${hostName}` : vm.targetName;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push({ vm, idx });
  });

  const html = [];
  for (const [groupKey, items] of groups.entries()) {
    const collapsed = window._collapsedVmGroups.has(groupKey);
    const enc = encodeURIComponent(groupKey);
    const gOn = items.filter((x) => x.vm.powerState === "poweredOn").length;
    const gProv = items.reduce((a, x) => a + (x.vm.totalDiskBytes || 0), 0);
    html.push(`
      <tr class="vm-group-row" onclick="toggleVmGroup('${enc}')">
        <td colspan="5">
          <div class="vm-group-meta">
            <span>${collapsed ? "▸" : "▾"}</span>
            <span>${esc(groupKey)}</span>
            <span class="badge badge-muted">${items.length} VM</span>
            <span class="badge badge-ok">${gOn} On</span>
            <span class="muted" style="font-weight:500;">${formatBytes(gProv)}</span>
          </div>
        </td>
      </tr>
    `);
    if (!collapsed) {
      for (const item of items) {
        html.push(renderVmRow(item.vm, item.idx, hostMap));
      }
    }
  }
  body.innerHTML = html.join("");
}


/** Tiny inline SVG trend line. null values = no data that day (line breaks). */
function drawSpark(id, values, color, fixedMax) {
  const el = $(id);
  if (!el) return;
  const nums = values.filter((v) => v !== null);
  if (nums.length < 2 || nums.every((v) => v === 0)) { el.innerHTML = ""; return; }
  const max = fixedMax ?? Math.max(...nums);
  const min = fixedMax ? 0 : Math.min(0, ...nums);
  const w = 120, h = 36, pad = 3;
  const x = (i) => (i / (values.length - 1)) * w;
  const y = (v) => h - pad - ((v - min) / (max - min || 1)) * (h - pad * 2);
  let d = "", area = "", started = false, firstX = 0, lastX = 0;
  values.forEach((v, i) => {
    if (v === null) { started = false; return; }
    const px = x(i).toFixed(1), py = y(v).toFixed(1);
    if (!started) { d += `M${px} ${py}`; if (!area) { area = `M${px} ${h}L${px} ${py}`; firstX = px; } else area += `L${px} ${py}`; started = true; }
    else { d += `L${px} ${py}`; area += `L${px} ${py}`; }
    lastX = px;
  });
  area += `L${lastX} ${h}Z`;
  const gid = `${id}G`;
  el.innerHTML = `<defs><linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${color}" stop-opacity=".28"/><stop offset="1" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>
    <path d="${area}" fill="url(#${gid})"/><path d="${d}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"/>`;
}

function repoFillBar(r) {
  if (!r.totalBytes) return `<span class="muted">—</span>`;
  const used = r.totalBytes - (r.freeBytes || 0);
  const pct = Math.min(100, Math.max(0, (used / r.totalBytes) * 100));
  const cls = pct >= 90 ? " crit" : pct >= 80 ? " high" : "";
  return `<div class="fill${cls}" title="Repo-nun yerləşdiyi diskin doluluğu">
    <div class="fill-bar"><i style="width:${pct.toFixed(1)}%"></i></div>
    <div class="fill-txt"><b>${pct.toFixed(0)}%</b> · ${formatBytes(used)} / ${formatBytes(r.totalBytes)}</div></div>`;
}

function repoVerifyLine(id) {
  const v = state.repoVerify?.[id];
  if (!v) return "";
  if (v.state === "running") return `<div class="cell-sub"><span class="badge badge-warn">Yoxlanılır…</span> ${v.quick ? "sürətli" : "tam"} yoxlama, ${formatTime(v.startedUtc)}</div>`;
  if (v.state === "error") return `<div class="cell-sub"><span class="badge badge-err" title="${esc(v.error)}">Yoxlama alınmadı</span> ${esc((v.error || "").slice(0, 120))}</div>`;
  const r = v.result;
  if (r.ok) return `<div class="cell-sub"><span class="badge badge-ok">Sağlam</span> ${r.manifests} backup · ${r.chunks_checked} chunk${r.mode === "full" ? ` · ${formatBytes(r.bytes_verified)} oxundu` : ""}${r.immutable_files ? ` · ${r.immutable_files} WORM` : ""} · ${formatTime(v.finishedUtc)}</div>`;
  const first = (r.errors || [])[0] || "";
  return `<div class="cell-sub"><span class="badge badge-err" title="${esc((r.errors || []).join("\n"))}">Problem tapıldı</span> itkin ${r.missing_chunks} · zədəli ${r.corrupt_chunks} · qırıq zəncir ${r.broken_chains}${first ? ` — ${esc(first.slice(0, 140))}` : ""}</div>`;
}

let _verifyPoll = null;
function pollRepoVerify() {
  if (_verifyPoll) return;
  _verifyPoll = setInterval(async () => {
    try {
      const list = await api("/api/repositories/verify");
      state.repoVerify = Object.fromEntries(list.map((v) => [v.repositoryId, v]));
      renderRepos();
      if (!list.some((v) => v.state === "running")) {
        clearInterval(_verifyPoll); _verifyPoll = null;
        const bad = list.filter((v) => v.state === "done" && v.result && !v.result.ok);
        showToast(bad.length ? "Repository yoxlaması problem tapdı — detallar cədvəldə." : "Repository yoxlaması bitdi.", bad.length ? "err" : "ok");
        if (typeof renderOverview === "function") renderOverview();
      }
    } catch { /* keep polling */ }
  }, 4000);
}

window.verifyRepo = async (id, name) => {
  const full = confirm(`"${name}" yoxlansın?\n\nOK = TAM yoxlama: hər chunk oxunur, deşifrə edilir və SHA-256 yoxlanır (böyük repo-da saatlarla çəkə bilər, bu müddətdə həmin repo-ya backup gözləyir).\nLəğv et = SÜRƏTLİ yoxlama (yalnız manifest, zəncir və indeks).`);
  try {
    await api(`/api/repositories/${id}/verify`, { method: "POST", body: JSON.stringify({ quick: !full }) });
    const list = await api("/api/repositories/verify");
    state.repoVerify = Object.fromEntries(list.map((v) => [v.repositoryId, v]));
    renderRepos();
    showToast(`"${name}" ${full ? "tam" : "sürətli"} yoxlaması başladı.`, "ok");
    pollRepoVerify();
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.cleanupJobSnapshots = async (jobId) => {
  if (!confirm("Bu VM-də qalmış dxvault-* snapshot-ları axtarılıb silinsin? (Başqa snapshot-lara toxunulmur)")) return;
  try {
    showToast("vSphere-də yetim snapshot-lar axtarılır…");
    const res = await api(`/api/jobs/${jobId}/cleanup-snapshots`, { method: "POST" });
    const removed = (res.actions || []).filter((a) => a.startsWith("Removed snapshot")).length;
    showToast(removed ? `${removed} snapshot silindi.` : (res.actions || [])[0] || "Yetim snapshot tapılmadı.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

const REPO_KINDS = [["all", "Hamısı"], ["local", "Lokal"], ["nas", "NAS"], ["san", "SAN"]];
state.repoFilter = "all";

function repoKind(r) {
  const norm = (x) => x.toLowerCase().replaceAll("\\", "/");
  const p = norm(r.path || "");
  const under = (m) => m && p.startsWith(norm(m).replace(/\/+$/, "") + "/");
  if ((state.sanOverview?.mounts || []).some((m) => under(m.mountPath))) return "san";
  if ((state.nasMounts || []).some((m) => under(m.mountPath)) || p.startsWith("//")) return "nas";
  return "local";
}

function renderRepoTabs() {
  const el = $("repoTabs");
  if (!el) return;
  const counts = { all: state.repos.length, local: 0, nas: 0, san: 0 };
  for (const r of state.repos) counts[repoKind(r)]++;
  el.innerHTML = REPO_KINDS.map(([k, label]) =>
    `<button type="button" class="${state.repoFilter === k ? "on" : ""}" onclick="setRepoFilter('${k}')">${label}<span>${counts[k]}</span></button>`).join("");
}

window.setRepoFilter = (k) => { state.repoFilter = k; renderRepos(); };

function renderRepos() {
  const body = $("reposBody");
  renderRepoTabs();
  const list = state.repoFilter === "all" ? state.repos : state.repos.filter((r) => repoKind(r) === state.repoFilter);
  $("reposEmpty").classList.toggle("hidden", list.length > 0);
  body.innerHTML = list.map((r) => `
    <tr>
      <td><strong>${esc(r.name)}</strong> <span class="badge badge-muted">${{ local: "Lokal", nas: "NAS", san: "SAN" }[repoKind(r)]}</span>${repoVerifyLine(r.id)}</td>
      <td><code>${esc(r.path)}</code></td>
      <td>${repoFillBar(r)}</td>
      <td><span class="nowrap" title="${esc(formatTimeFull(r.createdUtc))}">${formatTime(r.createdUtc)}</span></td>
      <td class="right"><div class="action-row">
        <button class="btn btn-secondary btn-sm" onclick="viewRepoBackups('${r.id}')">Backuplara Bax</button>
        <button class="btn btn-secondary btn-sm" onclick="verifyRepo('${r.id}', '${esc(r.name)}')" ${state.repoVerify?.[r.id]?.state === "running" ? "disabled" : ""}>Yoxla</button>
        <button class="btn btn-secondary btn-sm" onclick="runRepoGC('${r.id}', '${esc(r.name)}')">GC / Təmizlə</button>
        <button class="btn btn-danger btn-sm" onclick="deleteRepo('${r.id}', '${esc(r.name)}')">Siyahıdan Sil</button>
      </div></td>
    </tr>
  `).join("");
}

function renderNasMounts() {
  const body = $("nasMountsBody");
  if (!body) return;
  $("nasMountsEmpty").classList.toggle("hidden", state.nasMounts.length > 0);
  body.innerHTML = state.nasMounts.map((n) => {
    const st = n.status === "Mounted"
      ? `<span class="badge badge-ok">Mounted</span>`
      : n.status === "Error"
      ? `<span class="badge badge-err" title="${esc(n.lastError)}">Error</span>`
      : `<span class="badge badge-muted">${esc(n.status)}</span>`;
    const space = n.totalBytes > 0
      ? `<span class="nowrap">${formatBytes(n.freeBytes)} boş / ${formatBytes(n.totalBytes)}</span>`
      : `<span class="muted">-</span>`;
    const shareDesc = n.protocol === "nfs"
      ? `${n.host}:${n.sharePath.startsWith("/") ? n.sharePath : "/" + n.sharePath}`
      : `//${n.host}/${n.sharePath.replace(/^[\\/]+/, "")}`;
    return `
      <tr>
        <td><strong>${esc(n.name)}</strong>${n.lastError ? `<div class="cell-sub" style="color:var(--err-text);" title="${esc(n.lastError)}">${esc(n.lastError)}</div>` : ""}</td>
        <td><span class="badge badge-muted">${esc(n.protocol.toUpperCase())}</span> <code class="code-wrap">${esc(shareDesc)}</code></td>
        <td><code>${esc(n.mountPath)}</code></td>
        <td>${space}</td>
        <td>${st}</td>
        <td class="right"><div class="action-row">
          <button class="btn btn-primary btn-sm" onclick="createRepoOnNas('${esc(n.name)}', '${esc(n.suggestedRepoPath)}')">Repo Yarat</button>
          <button class="btn btn-secondary btn-sm" onclick="remountNas('${n.id}')">Yenidən Qoş</button>
          <button class="btn btn-danger btn-sm" onclick="deleteNasMount('${n.id}', '${esc(n.name)}')">Sil</button>
        </div></td>
      </tr>
    `;
  }).join("");
}

window.createRepoOnNas = (nasName, suggestedPath) => {
  $("rName").value = `Repo-${nasName}`;
  $("rPath").value = suggestedPath;
  openRepoModalWithDisks();
};

window.remountNas = async (id) => {
  try {
    showToast("NAS yenidən qoşulur...");
    const updated = await api(`/api/nas-mounts/${id}/remount`, { method: "POST" });
    await refreshAll();
    showToast(`${updated.name}: ${updated.status}`, updated.status === "Mounted" ? "ok" : "err");
  } catch (err) {
    await refreshAll();
    showToast(err.message, "err");
  }
};

window.deleteNasMount = async (id, name) => {
  if (!confirm(`NAS paylaşımı "${name}" ayırılsın və siyahıdan silinsin?`)) return;
  try {
    await api(`/api/nas-mounts/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`NAS "${name}" silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

function renderSanStorage() {
  const hbaEl = $("sanHbaStrip");
  const body = $("sanLunsBody");
  const emptyEl = $("sanLunsEmpty");
  if (!hbaEl || !body) return;

  const ov = state.sanOverview || { hbas: [], luns: [], mounts: [] };
  const hbas = ov.hbas || [];
  const luns = ov.luns || [];
  const mounts = ov.mounts || [];

  hbaEl.innerHTML = renderSanIdentity(hbas, ov.host);

  emptyEl.classList.toggle("hidden", luns.length > 0);
  body.innerHTML = luns.map((l) => {
    const managed = mounts.find((m) => m.devicePath === l.devicePath || (l.wwn && m.wwn === l.wwn));
    const stBadge = l.isOsDisk
      ? `<span class="badge badge-muted">Sistem Diski</span>`
      : l.isVmfs
      ? `<span class="badge badge-warn" title="ESXi VMFS Datastore — Direct SAN backup üçün toxunulmur">VMFS (ESXi SAN)</span>`
      : l.isMounted
      ? `<span class="badge badge-ok">Mounted</span>`
      : `<span class="badge badge-muted">Hazır (Mount edilməyib)</span>`;

    const transBadge = `<span class="badge badge-muted">${esc((l.transport || "scsi").toUpperCase())}${l.isMultipath ? " MPATH" : ""}</span>`;
    let actionHtml = "";
    if (l.isVmfs) {
      actionHtml = `<span class="muted" style="font-size:12px;">Direct SAN (Read-Only)</span>`;
    } else if (l.isOsDisk) {
      actionHtml = `<span class="muted" style="font-size:12px;">Qorunur</span>`;
    } else if (l.isMounted && l.mountPoint) {
      const suggested = managed?.suggestedRepoPath || (state.serverPlatform === "windows"
        ? `${l.mountPoint.replace(/\\+$/, "")}\\DXVaultRepo`
        : `${l.mountPoint.replace(/\/+$/, "")}/dxvault-repo`);
      const unmountBtn = managed
        ? `<button class="btn btn-danger btn-sm" onclick="deleteSanMount('${managed.id}', '${esc(managed.name)}')">Ayır</button>`
        : "";
      actionHtml = `<button class="btn btn-primary btn-sm" onclick="createRepoOnNas('${esc(managed?.name || l.name)}', '${esc(suggested)}')">Repo Yarat</button> ${unmountBtn}`;
    } else if (l.canMountOrFormat) {
      const label = !l.fsType ? "Format &amp; Qoş" : l.fsType.startsWith("naməlum") ? "Online et &amp; Qoş" : "Qoş";
      actionHtml = `<button class="btn btn-primary btn-sm" onclick="openSanMountModal('${esc(l.devicePath)}', '${esc(l.name)}', '${esc(l.fsType || "")}', ${l.sizeBytes})">${label}</button>`;
    }

    return `
      <tr>
        <td><strong>${esc(l.name)}</strong><div class="cell-sub"><code>${esc(l.devicePath)}</code></div></td>
        <td><div class="cell-sub" title="${esc(l.wwn || "-")}">${esc(l.wwn || "-")}</div><div class="muted" style="font-size:11.5px;">${esc(l.model || "-")}</div></td>
        <td>${transBadge}</td>
        <td><span class="nowrap">${formatBytes(l.sizeBytes)}</span></td>
        <td><span class="nowrap">${esc(l.fsType || "Boş (Raw)")}</span></td>
        <td><div class="status-stack">${stBadge}${l.mountPoint ? `<code>${esc(l.mountPoint)}</code>` : ""}</div></td>
        <td class="right"><div class="action-row">${actionHtml}</div></td>
      </tr>
    `;
  }).join("");
}

function sanIdRow(label, value, sub) {
  return `<div class="ov-row"><div class="ov-rt" style="flex-wrap:wrap"><span class="muted" style="min-width:92px">${esc(label)}</span>
    <code style="white-space:normal;word-break:break-all">${esc(value)}</code>${sub ? `<span class="cell-sub">${sub}</span>` : ""}
    <button type="button" class="btn btn-secondary btn-sm" style="margin-left:auto" onclick="copySanId(this, '${esc(value)}')">Kopyala</button></div></div>`;
}

window.copySanId = async (btn, value) => {
  try {
    await navigator.clipboard.writeText(value);
    btn.textContent = "Kopyalandı";
    setTimeout(() => (btn.textContent = "Kopyala"), 1500);
  } catch {
    showToast(value, "ok");
  }
};

function renderSanIdentity(hbas, host) {
  const rows = [];
  for (const h of hbas.filter((x) => x.hostName !== "iSCSI")) {
    const ok = (h.portState || "").toLowerCase() === "online";
    rows.push(sanIdRow(`FC WWPN`, h.portNameWwpn || "-",
      `<span class="badge ${ok ? "badge-ok" : "badge-warn"}">${esc(h.portState || "?")}</span>${h.nodeNameWwnn ? ` WWNN ${esc(h.nodeNameWwnn)}` : ""}`));
  }
  if (host?.iscsiIqn) {
    rows.push(sanIdRow("iSCSI IQN", host.iscsiIqn,
      host.iscsiIqnIsDefault ? `<span class="badge badge-warn" title="Admin hüququ olmadan oxunmadı; Windows-un standart adıdır">standart (təxmini)</span>` : ""));
  }
  if (!rows.length) {
    rows.push(`<div class="ov-empty">Bu serverdə FC WWPN və ya iSCSI IQN tapılmadı.</div>`);
  }
  for (const s of state.iscsiSessions || []) {
    rows.push(`<div class="ov-row"><div class="ov-rt" style="flex-wrap:wrap"><span class="muted" style="min-width:92px">iSCSI target</span>
      <code style="white-space:normal;word-break:break-all">${esc(s.targetIqn)}</code>
      <span class="badge ${s.connected ? "badge-ok" : "badge-warn"}">${s.connected ? "qoşulub" : "qoşulmayıb"}</span>
      ${s.portal ? `<span class="cell-sub">${esc(s.portal)}</span>` : ""}
      <button type="button" class="btn btn-danger btn-sm" style="margin-left:auto" onclick="disconnectIscsi('${esc(s.targetIqn)}')">Ayır</button></div></div>`);
  }
  const hints = (host?.hints || []).map((t) => ovAlert("warn", t, "")).join("");
  return `<div class="card" style="margin-bottom:12px">
    <div class="card-head"><h3>Bu serverin storage identifikatorları</h3>
      <div class="r">Storage-də host yaradın → bu WWPN / IQN-i əlavə edin → LUN-u həmin hosta map edin → <b>Rescan</b></div></div>
    ${rows.join("")}
    ${hints}
  </div>`;
}

window.openSanMountModal = (devicePath, name, fsType, sizeBytes) => {
  const win = state.serverPlatform === "windows";
  $("sanFsType").innerHTML = win
    ? `<option value="refs">ReFS (tövsiyə — Windows Server, block cloning)</option><option value="ntfs">NTFS (Windows 10/11 üçün)</option>`
    : `<option value="xfs">XFS (tövsiyə — sürətli, reflink)</option><option value="ext4">ext4</option>`;
  $("sanFsWrap").classList.toggle("hidden", Boolean(fsType));
  $("sanMountTitle").textContent = fsType ? "LUN-u qoş" : "Boş LUN-u formatla və qoş";
  $("sanDevPath").value = devicePath;
  $("sanName").value = `SAN-${name.replace(/[^A-Za-z0-9_-]/g, "")}`;
  $("sanMountDevInfo").textContent = `Cihaz: ${devicePath} (${formatBytes(sizeBytes)})${fsType ? " • Mövcud FS: " + fsType : " • Boş LUN"}`;
  $("sanFormatWrap").classList.toggle("hidden", Boolean(fsType));
  $("sanFormatChk").checked = !fsType;
  $("sanMountStatus").classList.add("hidden");
  $("sanMountModal").classList.remove("hidden");
};

window.deleteSanMount = async (id, name) => {
  if (!confirm(`SAN mount "${name}" ayırılsın? (Diskdəki məlumatlar silinmir)`)) return;
  try {
    await api(`/api/san/mounts/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`SAN "${name}" ayrıldı.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

function populateProxySelector() {
  $("fProxyId").innerHTML = `<option value="">Lokal Proxy (Bu server)</option>` +
    state.proxies.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.baseUrl)})</option>`).join("");
}

function renderProxies() {
  const localRow = `
    <tr>
      <td><strong>Lokal Proxy (Built-in)</strong></td>
      <td><code>dxvault-proxy.exe</code></td>
      <td>Windows CLI</td>
      <td><code>http-nfc, datastore-http, ssh</code></td>
      <td><span class="badge badge-ok">Online</span></td>
      <td class="right">-</td>
    </tr>
  `;
  const remoteRows = state.proxies.map((p) => {
    const st = p.status === "Online"
      ? `<span class="badge badge-ok">Online</span>`
      : p.status === "Offline"
      ? `<span class="badge badge-err" title="${esc(p.lastError)}">Offline</span>`
      : `<span class="badge badge-muted">Pending</span>`;
    const vddk = p.vddkAvailable
      ? `<span class="badge badge-ok">VDDK Aktiv</span> `
      : `<span class="badge badge-muted">VDDK Yox</span> `;
    return `
      <tr>
        <td><strong>${esc(p.name)}</strong>${p.lastError ? `<div class="muted" style="color:var(--err-text);font-size:12px;">${esc(p.lastError)}</div>` : ""}</td>
        <td><code>${esc(p.baseUrl)}</code></td>
        <td>${esc(p.osArch || "-")} <div class="muted" style="font-size:11px;">${esc(p.version || "")}</div></td>
        <td>${vddk}<code>${esc((p.transportModes || []).join(", "))}</code></td>
        <td>${st}</td>
        <td class="right">
          <button class="btn btn-secondary btn-sm" onclick="testProxy('${p.id}')">Test</button>
          <button class="btn btn-danger btn-sm" onclick="deleteProxy('${p.id}', '${esc(p.name)}')">Sil</button>
        </td>
      </tr>
    `;
  }).join("");
  $("proxiesBody").innerHTML = localRow + remoteRows;
}

window.testProxy = async (id) => {
  try {
    showToast("Proxy yoxlanılır...");
    const res = await api(`/api/proxies/${id}/test`, { method: "POST" });
    await refreshAll();
    if (res.status === "Online") {
      showToast(`${res.name} Online (${res.osArch}, VDDK=${res.vddkAvailable})`, "ok");
    } else {
      showToast(`${res.name}: ${res.lastError || "Offline"}`, "err");
    }
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.deleteProxy = async (id, name) => {
  if (!confirm(`Proxy "${name}" silinsin?`)) return;
  try {
    await api(`/api/proxies/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`Proxy "${name}" silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

function renderCloudTargets() {
  const body = $("cloudBody");
  $("cloudEmpty").classList.toggle("hidden", state.cloudTargets.length > 0);
  body.innerHTML = state.cloudTargets.map((c) => {
    const st = c.status === "Synced"
      ? `<span class="badge badge-ok">Synced</span>`
      : c.status === "Error"
      ? `<span class="badge badge-err" title="${esc(c.lastError)}">Error</span>`
      : `<span class="badge badge-muted">Pending</span>`;
    const statsTxt = c.lastStats
      ? `${c.lastStats.files_uploaded} yükləndi (${formatBytes(c.lastStats.bytes_uploaded)}) • ${c.lastStats.files_skipped} atlandı`
      : (c.lastError ? `<span style="color:var(--err-text);font-size:12px;">${esc(c.lastError)}</span>` : "-");
    return `
      <tr>
        <td><strong>${esc(c.name)}</strong></td>
        <td><span class="nowrap">${esc(c.repositoryName)}</span></td>
        <td><span class="badge badge-muted">${esc(c.provider)}</span> <code class="code-wrap">${esc(c.summary)}</code></td>
        <td style="font-size:12px;">${statsTxt}</td>
        <td>${st}</td>
        <td><span class="nowrap" title="${esc(formatTimeFull(c.lastSyncUtc))}">${formatTime(c.lastSyncUtc)}</span></td>
        <td class="right"><div class="action-row">
          <button class="btn btn-primary btn-sm" onclick="syncCloudTarget('${c.id}')">İndi Kopyala</button>
          <button class="btn btn-secondary btn-sm" onclick="openCloudPull('${c.id}')">Pull Et</button>
          <button class="btn btn-danger btn-sm" onclick="deleteCloudTarget('${c.id}', '${esc(c.name)}')">Sil</button>
        </div></td>
      </tr>
    `;
  }).join("");
}

window.syncCloudTarget = async (id) => {
  try {
    showToast("Buluda / 2-ci diskə sinxronlaşdırılır...");
    const updated = await api(`/api/cloud-targets/${id}/sync`, { method: "POST" });
    await refreshAll();
    const st = updated.lastStats;
    showToast(`${updated.name}: ${st.files_uploaded} fayl (${formatBytes(st.bytes_uploaded)}) yükləndi, ${st.files_skipped} dəyişməz atlandı.`, "ok");
  } catch (err) {
    await refreshAll();
    showToast(err.message, "err");
  }
};

window.openCloudPull = (id) => {
  $("cpTargetId").value = id;
  $("cpLocalDir").value = state.serverPlatform === "linux" ? "/var/lib/dxvault/pulled-repo" : "D:\\DXVaultPulledRepo";
  $("cloudPullModal").classList.remove("hidden");
};

window.deleteCloudTarget = async (id, name) => {
  if (!confirm(`"${name}" siyahıdan silinsin?`)) return;
  try {
    await api(`/api/cloud-targets/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`"${name}" silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

async function openRepoModalWithDisks() {
  $("repoModal").classList.remove("hidden");
  const chips = $("repoDiskChips");
  chips.innerHTML = `<span class="muted">Disklər oxunur...</span>`;
  try {
    const disks = await api("/api/storage/disks");
    const nasItems = (state.nasMounts || []).filter((n) => n.status === "Mounted");
    const diskBtns = disks.map((d) => `
      <button type="button" class="disk-chip" onclick="selectWorkingDisk('${esc(d.name)}', '${esc(d.suggestedRepoPath)}')">
        <strong>${esc(d.name)}</strong> (${esc(d.label)}) • ${formatBytes(d.freeBytes)} boş
      </button>
    `);
    const nasBtns = nasItems
      .filter((n) => !disks.some((d) => d.name.replace(/\/+$/, "") === n.mountPath.replace(/\/+$/, "")))
      .map((n) => `
        <button type="button" class="disk-chip" onclick="selectWorkingDisk('NAS-${esc(n.name)}', '${esc(n.suggestedRepoPath)}')">
          <strong>NAS: ${esc(n.name)}</strong> (${esc(n.protocol.toUpperCase())}) • ${formatBytes(n.freeBytes)} boş
        </button>
      `);
    chips.innerHTML = [...diskBtns, ...nasBtns].join("") || `<span class="muted">Disk tapılmadı</span>`;
  } catch {
    chips.innerHTML = "";
  }
}

window.selectWorkingDisk = (driveName, suggestedPath) => {
  const letter = driveName.replace(/[^A-Za-z0-9]/g, "") || "Disk";
  if (!$("rName").value.trim()) $("rName").value = `Repo-${letter}`;
  $("rPath").value = suggestedPath;
};

function renderAgents() {
  const body = $("agentsBody");
  $("agentsEmpty").classList.toggle("hidden", state.agents.length > 0);
  body.innerHTML = state.agents.map((a, idx) => {
    const st = a.status === "Online"
      ? `<span class="badge badge-ok">Online</span>`
      : a.status === "Offline"
      ? `<span class="badge badge-err" title="${esc(a.lastError)}">Offline</span>`
      : `<span class="badge badge-muted">Pending</span>`;
    const vols = (a.volumes || []).map((v) => `${v.path} (${formatBytes(v.free_bytes)} boş)`).join(", ");
    return `
      <tr>
        <td><strong>${esc(a.name)}</strong><div class="cell-sub" title="${esc(a.hostname || "-")}">${esc(a.hostname || "-")}</div></td>
        <td><code>${esc(a.baseUrl)}</code>${a.lastError ? `<div class="cell-sub" style="color:var(--err-text);" title="${esc(a.lastError)}">${esc(a.lastError)}</div>` : ""}</td>
        <td><div class="status-stack"><span class="nowrap">${esc(a.osArch || "-")}</span> <span class="badge badge-muted">${esc(a.snapshotTech || "Direct")}</span></div></td>
        <td style="font-size:12px;"><div class="cell-sub" title="${esc(vols || "-")}">${esc(vols || "-")}</div></td>
        <td>${st}</td>
        <td class="right"><div class="action-row">
          <button class="btn btn-primary btn-sm" onclick="openAgentBackupModal(${idx})">Backup Al</button>
          <button class="btn btn-secondary btn-sm" onclick="openRestoreForAgent(${idx})">Restore</button>
          <button class="btn btn-secondary btn-sm" onclick="openPitrModal(${idx})">DB PITR</button>
          <button class="btn btn-secondary btn-sm" onclick="testAgent('${a.id}')">Test</button>
          <button class="btn btn-danger btn-sm" onclick="deleteAgent('${a.id}', '${esc(a.name)}')">Sil</button>
        </div></td>
      </tr>
    `;
  }).join("");
}

window.testAgent = async (id) => {
  try {
    showToast("Agent yoxlanılır...");
    const res = await api(`/api/agents/${id}/test`, { method: "POST" });
    await refreshAll();
    showToast(`${res.name}: ${res.status}`, res.status === "Online" ? "ok" : "err");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.deleteAgent = async (id, name) => {
  if (!confirm(`Agent "${name}" silinsin?`)) return;
  try {
    await api(`/api/agents/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`Agent "${name}" silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.openAgentBackupModal = (idx) => {
  const a = state.agents[idx];
  if (!a) return;
  if (state.repos.length === 0) {
    showToast("Əvvəlcə Repository yaradın.", "err");
    $("repoModal").classList.remove("hidden");
    return;
  }
  $("abTitle").textContent = `Backup: ${a.name}`;
  $("abAgentId").value = a.id;
  const defPath = (a.volumes && a.volumes.length > 0) ? a.volumes[0].path : "C:\\Data";
  $("abSourcePath").value = defPath;
  $("abScope").value = "system";
  $("abSourceWrap").classList.add("hidden");
  $("abSnapshot").checked = true;
  $("agentBackupModal").classList.remove("hidden");
};

function defaultAgentRestorePath(agentObj, backupId) {
  const isLinAgent = (agentObj?.osArch || "").toLowerCase().includes("linux");
  return isLinAgent ? `/var/lib/dxvault/restore/${backupId}` : `C:\\DXVaultRestore\\${backupId}`;
}

window.openAgentRestoreModal = (backupId, vmName, preselectAgentId = null) => {
  if (state.agents.length === 0) {
    showToast("Əvvəlcə In-Guest Agent əlavə edin.", "err");
    return;
  }
  const repoId = $("restoreRepoSelect").value || (state.repos[0]?.id || "");
  $("arRepoId").value = repoId;
  $("arAgentId").innerHTML = state.agents
    .map((a) => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.baseUrl)})</option>`)
    .join("");
  const preferred = (preselectAgentId && state.agents.find((a) => a.id === preselectAgentId))
    || state.agents.find((a) => a.name === vmName || a.hostname === vmName)
    || state.agents[0];
  if (preferred) $("arAgentId").value = preferred.id;

  const applySelection = (selId) => {
    const selAgent = state.agents.find((a) => a.id === $("arAgentId").value) || preferred;
    $("arBackupId").value = selId;
    $("arInfo").textContent = `Agent: ${vmName} | Backup: ${selId}`;
    $("arOutDir").value = defaultAgentRestorePath(selAgent, selId);
  };
  $("arAgentId").onchange = () => {
    const selId = $("arBackupId").value || backupId;
    const selAgent = state.agents.find((a) => a.id === $("arAgentId").value);
    $("arOutDir").value = defaultAgentRestorePath(selAgent, selId);
  };

  populateRestorePointSelect($("arBackupSelect"), backupId, vmName, applySelection);
  applySelection($("arBackupSelect").value || backupId);
  $("btnArBrowseFiles").onclick = () => {
    const selBackup = $("arBackupSelect").value || $("arBackupId").value;
    const selAgentId = $("arAgentId").value;
    closeModal("agentRestoreModal");
    openFlrModal(selBackup, vmName, selAgentId);
  };
  $("agentRestoreModal").classList.remove("hidden");
};

window.openRestoreForAgent = async (idx) => {
  const a = state.agents[idx];
  if (!a) return;
  if (state.repos.length === 0) {
    showToast("Əvvəlcə Repository yaradın.", "err");
    return;
  }
  if (!$("restoreRepoSelect").value && state.repos.length > 0) {
    $("restoreRepoSelect").value = state.repos[0].id;
  }
  await loadRepoBackups();
  const isAgentFmt = (b) => b.disk_format === "agent-tar" || b.disk_format === "agent-system" || b.disk_format === "agent-raw" || (b.disk_format || "").startsWith("db-");
  const matches = state.repoBackups
    .filter((b) => isAgentFmt(b) && (b.vm_name === a.name || b.vm_name === a.hostname || b.vm_moref === `agent-${a.name}` || b.vm_moref === `agent-${a.hostname}`))
    .sort((x, y) => new Date(y.created_utc) - new Date(x.created_utc));
  const fallback = matches.length > 0 ? matches : state.repoBackups.filter(isAgentFmt).sort((x, y) => new Date(y.created_utc) - new Date(x.created_utc));
  if (fallback.length === 0) {
    showToast(`Repository-də "${a.name}" üçün restore ediləcək agent backup tapılmadı.`, "err");
    return;
  }
  openAgentRestoreModal(fallback[0].backup_id, fallback[0].vm_name, a.id);
};

function renderSchedules() {
  const body = $("schedulesBody");
  $("schedulesEmpty").classList.toggle("hidden", state.schedules.length > 0);
  body.innerHTML = state.schedules.map((s) => {
    const schedDesc = s.scheduleType === "cdp"
      ? `<span class="badge badge-ok">CDP</span> Hər ${s.rpoSeconds || 60} san`
      : s.scheduleType === "interval"
      ? `Hər ${s.intervalHours} saat`
      : `Hər gün ${esc(s.runTimeLocal)}`;
    const badge = s.enabled
      ? `<span class="badge badge-ok">Aktiv</span>`
      : `<span class="badge badge-muted">Dayandırılıb</span>`;
    const kindBadge = s.sourceKind === "agent" ? `<span class="badge badge-ok">Agent</span> ` : "";
    const transBadge = (!s.sourceKind || s.sourceKind === "vm") && s.transport && s.transport !== "auto"
      ? `<span class="badge badge-muted">${esc(s.transport.toUpperCase())}</span>`
      : "";
    const syncBadge = s.autoCloudSync ? `<span class="badge badge-ok" title="Backup sonrası Bulud/Disk Sync">Auto-Sync</span>` : "";
    const fullLabels = {
      daily_synthetic: "Gündəlik Synth Full",
      daily_active: "Gündəlik Active Full",
      weekly_synthetic: "Həftəlik Synth Full",
      weekly_active: "Həftəlik Active Full",
    };
    const fullBadge = s.periodicFullMode && fullLabels[s.periodicFullMode]
      ? `<span class="badge badge-ok" title="Dövri tam backup (${esc(s.periodicFullTimeLocal || "20:00")})">${fullLabels[s.periodicFullMode]} ${esc(s.periodicFullTimeLocal || "20:00")}</span>`
      : "";
    return `
      <tr>
        <td><div class="status-stack"><strong>${esc(s.name)}</strong> ${kindBadge}</div></td>
        <td><div class="cell-title">${esc(s.vmName)}</div><div class="cell-sub" title="${esc(s.targetName)}">${esc(s.targetName)}</div></td>
        <td><div class="status-stack"><span class="nowrap">${esc(s.repositoryName)}</span> <span class="badge badge-muted">${esc(s.mode)}</span> ${transBadge} ${fullBadge} ${syncBadge}</div></td>
        <td><span class="nowrap">${schedDesc}</span></td>
        <td><code>L:${s.keepLast} D:${s.keepDaily} W:${s.keepWeekly} M:${s.keepMonthly}${s.keepYearly ? ` Y:${s.keepYearly}` : ""}${s.keepWithinDays ? ` Hamısı:${s.keepWithinDays}g` : ""}</code></td>
        <td><span class="nowrap" title="${esc(formatTimeFull(s.nextRunUtc))}">${formatTime(s.nextRunUtc)}</span></td>
        <td>${badge}</td>
        <td class="right"><div class="action-row">
          <button class="btn btn-primary btn-sm" onclick="runScheduleNow('${s.id}')">İndi İşlət</button>
          <button class="btn btn-secondary btn-sm" onclick="openEditSchedule('${s.id}')">Düzəlt</button>
          <button class="btn btn-secondary btn-sm" onclick="toggleSchedule('${s.id}')">${s.enabled ? "Dayandır" : "Aktiv Et"}</button>
          <button class="btn btn-danger btn-sm" onclick="deleteSchedule('${s.id}', '${esc(s.name)}')">Sil</button>
        </div></td>
      </tr>
    `;
  }).join("");
}

function renderJobs() {
  const body = $("jobsBody");
  $("jobsEmpty").classList.toggle("hidden", state.jobs.length > 0);
  body.innerHTML = state.jobs.map((j, idx) => {
    const st =
      j.status === "Succeeded" ? `<span class="badge badge-ok">Succeeded</span>`
      : j.status === "Running" ? `<span class="badge badge-warn">Running</span>`
      : j.status === "Paused" ? `<span class="badge badge-warn">Paused</span>`
      : j.status === "Cancelling" ? `<span class="badge badge-warn">Cancelling...</span>`
      : j.status === "Cancelled" ? `<span class="badge badge-muted">Cancelled</span>`
      : `<span class="badge badge-err" title="${esc(j.errorMessage)}">Failed</span>`;

    const isRestore = j.backupType === "restore";
    const isDeploy = j.backupType === "deploy";
    let middleHtml = "";
    if (isJobActive(j)) {
      const pct = (j.progressPercent || 0).toFixed(1);
      const speed = j.status === "Paused" ? "Pauza (snapshot açıqdır)" : `${(j.speedMbS || 0).toFixed(1)} MB/s`;
      middleHtml = `
        <div class="prog-wrap">
          <div class="prog-bar"><div class="prog-fill ${j.status === "Paused" ? "paused" : ""}" style="width:${pct}%"></div></div>
          <div class="prog-meta"><strong>${pct}%</strong> • ${formatBytes(j.bytesProcessed)} / ${formatBytes(j.totalBytes)} • ${speed}</div>
        </div>
      `;
    } else if (j.status === "Succeeded") {
      middleHtml = isRestore
        ? `<div class="nowrap"><strong>${j.rawBytes > 0 ? formatBytes(j.rawBytes) : "Tamamlandı"}</strong> bərpa</div><div class="cell-sub" title="${esc(j.vmMoRef || "-")}">${j.storedBytes || 1} disk • ${esc(j.vmMoRef || "-")}</div>`
        : isDeploy
        ? `<div class="nowrap"><strong>Agent quraşdırıldı</strong></div><div class="cell-sub">${j.rawBytes > 0 ? formatBytes(j.rawBytes) + " • " : ""}${esc(j.backupId || "DXVaultAgent")}</div>`
        : `<div class="nowrap">${formatBytes(j.rawBytes)} &rarr; <strong>${formatBytes(j.storedBytes)}</strong></div><div class="cell-sub">${j.uniqueChunks} unique / ${j.dedupedChunks} dedup</div>`;
    } else {
      middleHtml = j.errorMessage ? `<span style="color:var(--err-text);font-size:12px;">${esc(j.errorMessage)}</span>` : "-";
    }

    let actionsHtml = "";
    if (j.status === "Running") {
      if (isDeploy) {
        actionsHtml = `<span class="muted" style="font-size:12px;">Quraşdırılır...</span>`;
      } else {
        const pauseBtn = isRestore
          ? ""
          : `<button class="btn btn-secondary btn-sm" title="Qısa fasilə üçün (snapshot açıq qalır)" onclick="controlJob('${j.id}', 'pause')">Pause</button> `;
        actionsHtml = `${pauseBtn}<button class="btn btn-danger btn-sm" onclick="controlJob('${j.id}', 'cancel')">Ləğv Et</button>`;
      }
    } else if (j.status === "Paused") {
      actionsHtml = `
        <button class="btn btn-primary btn-sm" onclick="controlJob('${j.id}', 'resume')">Davam Et</button>
        <button class="btn btn-danger btn-sm" onclick="controlJob('${j.id}', 'cancel')">Ləğv Et</button>
      `;
    } else {
      const logBtn = j.logOutput ? `<button class="btn btn-secondary btn-sm" onclick="openJobLog(${idx})">Log</button> ` : "";
      const snapBtn = (j.status === "Failed" || j.status === "Cancelled") && !isRestore && !isDeploy && j.vmMoRef
        ? `<button class="btn btn-secondary btn-sm" title="VM-də qalmış dxvault-* snapshot-ları sil" onclick="cleanupJobSnapshots('${j.id}')">Snapshot təmizlə</button> ` : "";
      actionsHtml = `${snapBtn}${logBtn}<button class="btn btn-danger btn-sm" onclick="deleteJob('${j.id}')">Sil</button>`;
    }

    const typeBadge = isRestore
      ? `<span class="badge badge-ok" style="margin-left:4px;">Restore</span>`
      : isDeploy
      ? `<span class="badge badge-ok" style="margin-left:4px;">Agent Deploy</span>`
      : j.backupType === "incremental"
      ? `<span class="badge badge-ok" style="margin-left:4px;">CBT Inc</span>`
      : j.backupType === "full"
      ? `<span class="badge badge-muted" style="margin-left:4px;">Full</span>`
      : "";
    const flowHtml = isRestore
      ? `<div class="nowrap">${esc(j.repositoryName)}</div><div class="cell-sub" title="${esc(j.targetName)}">&rarr; ${esc(j.targetName)}</div>`
      : isDeploy
      ? `<div class="nowrap">${esc(j.targetName)}</div><div class="cell-sub" title="${esc(j.repositoryName)}">${esc(j.repositoryName)}</div>`
      : `<div class="nowrap">${esc(j.targetName)}</div><div class="cell-sub" title="${esc(j.repositoryName)}">&rarr; ${esc(j.repositoryName)}</div>`;

    const isAgentJob = (j.targetId || "").startsWith("agent:");
    let vmTitle = j.vmName || "";
    let vmDetail = j.vmMoRef ? `(${j.vmMoRef})` : "";
    if (isAgentJob && vmTitle.includes(" (")) {
      const cut = vmTitle.indexOf(" (");
      vmDetail = vmTitle.slice(cut + 2, vmTitle.endsWith(")") ? -1 : undefined);
      vmTitle = vmTitle.slice(0, cut);
    }

    return `
      <tr>
        <td><div class="cell-title">${esc(vmTitle)}</div>${vmDetail ? `<div class="cell-sub" title="${esc(vmDetail)}">${esc(vmDetail)}</div>` : ""}</td>
        <td>${flowHtml}</td>
        <td><div class="status-stack">${st}${typeBadge}</div></td>
        <td>${middleHtml}</td>
        <td><code>${esc(j.backupId || "-")}</code></td>
        <td><span class="nowrap" title="${esc(formatTimeFull(j.startedUtc))}">${formatTime(j.startedUtc)}</span></td>
        <td class="right"><div class="action-row">${actionsHtml}</div></td>
      </tr>
    `;
  }).join("");
}

window.deleteJob = async (jobId) => {
  try {
    await api(`/api/jobs/${jobId}`, { method: "DELETE" });
    state.jobs = await api("/api/jobs");
    renderJobs();
    $("navJobsCount").textContent = state.jobs.length;
  } catch (err) {
    showToast(err.message, "err");
  }
};

$("btnClearJobs").addEventListener("click", async () => {
  try {
    await api("/api/jobs", { method: "DELETE" });
    state.jobs = await api("/api/jobs");
    renderJobs();
    $("navJobsCount").textContent = state.jobs.length;
    showToast("Bitmiş/xətalı job tarixçəsi təmizləndi.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
});

window.controlJob = async (jobId, action) => {
  try {
    await api(`/api/jobs/${jobId}/${action}`, { method: "POST" });
    state.jobs = await api("/api/jobs");
    renderJobs();
    scheduleJobPollIfRunning();
    if (action === "cancel") showToast("Backup ləğv edilir, ESXi snapshot təmizlənir...", "ok");
    if (action === "pause") showToast("Backup pauzaya alındı (uzun müddət saxlamayın).", "ok");
    if (action === "resume") showToast("Backup davam etdirilir.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window._expandedBackupVms = new Set();

function backupGroupKey(b) {
  return `${b.vm_moref || ""}|${b.vm_name || ""}`;
}

function buildBackupBadgesAndActions(b) {
  const disks = b.disks || [];
  const total = disks.reduce((acc, d) => acc + (d.stream_bytes || 0), 0);
  const kind = b.backup_type === "incremental"
    ? `<span class="badge badge-ok">Incremental</span>`
    : `<span class="badge badge-muted">Full</span>`;
  const isAgentBackup = b.disk_format === "agent-tar" || b.disk_format === "agent-system" || b.disk_format === "agent-raw" || (b.disk_format || "").startsWith("db-");
  const isProxmoxBackup = b.disk_format === "proxmox-qemu" || b.disk_format === "proxmox-lxc";
  const isAzureBackup = b.disk_format === "azure-vhd";
  const isAwsBackup = b.disk_format === "aws-ebs-raw";
  const isKvmBackup = b.disk_format === "kvm-qcow2";
  const isHyperVBackup = b.disk_format === "hyperv-vhdx";
  const isLocked = b.locked_until_utc && new Date(b.locked_until_utc) > new Date();
  const lockBadge = isLocked
    ? `<span class="badge badge-ok" title="Silinməyə qarşı kilidli: ${formatTime(b.locked_until_utc)}">Immutable</span>`
    : "";
  const entropyBadge = b.entropy_alert
    ? `<span class="badge badge-err" title="${esc(b.anomaly_reason || "Yüksək entropiya aşkarlandı")}">Ransomware Şübhəsi (H:${Number(b.entropy_score || 0).toFixed(2)})</span>`
    : "";
  const restoreAction = isAgentBackup
    ? `<button class="btn btn-primary btn-sm" onclick="openAgentRestoreModal('${esc(b.backup_id)}', '${esc(b.vm_name)}')">Agent-ə Restore</button>`
    : isProxmoxBackup
    ? `<button class="btn btn-primary btn-sm" onclick="openRestoreEsxiModal('${esc(b.backup_id)}', '${esc(b.vm_name)}', 'proxmox')">Proxmox-a Restore</button>`
    : isAzureBackup
    ? `<button class="btn btn-primary btn-sm" onclick="openRestoreEsxiModal('${esc(b.backup_id)}', '${esc(b.vm_name)}', 'azure')">Azure-a Restore</button>`
    : isAwsBackup
    ? `<button class="btn btn-primary btn-sm" onclick="openRestoreEsxiModal('${esc(b.backup_id)}', '${esc(b.vm_name)}', 'aws')">AWS-ə Restore</button>`
    : isKvmBackup
    ? `<button class="btn btn-primary btn-sm" onclick="openRestoreEsxiModal('${esc(b.backup_id)}', '${esc(b.vm_name)}', 'kvm')">KVM-ə Restore</button>`
    : isHyperVBackup
    ? `<button class="btn btn-primary btn-sm" onclick="openRestoreEsxiModal('${esc(b.backup_id)}', '${esc(b.vm_name)}', 'hyperv')">Hyper-V-yə Restore</button>`
    : `<button class="btn btn-primary btn-sm" onclick="openRestoreEsxiModal('${esc(b.backup_id)}', '${esc(b.vm_name)}', 'vmware')">ESXi-yə Restore</button>`;
  const bmrBtn = (b.disk_format === "agent-raw" || b.disk_format === "agent-system" || isProxmoxBackup)
    ? `<button class="btn btn-secondary btn-sm" onclick="openBmrKitModal('${esc(b.backup_id)}')">BMR Kit</button>`
    : "";
  const actions = `
    ${restoreAction}
    <button class="btn btn-secondary btn-sm" onclick="openFlrModal('${esc(b.backup_id)}', '${esc(b.vm_name)}')">Fayllar (FLR)</button>
    <button class="btn btn-secondary btn-sm" onclick="startLiveMount('${esc(b.backup_id)}')">Live Mount</button>
    ${bmrBtn}
    <button class="btn btn-secondary btn-sm" onclick="lockRepoBackup('${esc(b.backup_id)}', 14)">Kilidlə (14g)</button>
    <button class="btn btn-secondary btn-sm" onclick="openRestoreModal('${esc(b.backup_id)}', '${esc(b.vm_name)}')">Lokal Restore</button>
    <button class="btn btn-danger btn-sm" onclick="deleteRepoBackup('${esc(b.backup_id)}')">Sil</button>
  `;
  return { disks, total, badges: `${kind} ${lockBadge} ${entropyBadge}`, actions };
}

window.toggleRestorePoints = (encodedKey) => {
  const key = decodeURIComponent(encodedKey);
  if (window._expandedBackupVms.has(key)) window._expandedBackupVms.delete(key);
  else window._expandedBackupVms.add(key);
  renderRepoBackups();
};

window._selBackups = window._selBackups || new Set();

function updateBackupSelectionUI() {
  const sel = window._selBackups;
  const ids = new Set(state.repoBackups.map((b) => b.backup_id));
  for (const id of [...sel]) if (!ids.has(id)) sel.delete(id);
  const btn = $("btnDeleteSelectedBackups");
  btn.classList.toggle("hidden", sel.size === 0);
  btn.textContent = `Seçilənləri sil (${sel.size})`;
  const all = $("selAllBackups");
  all.checked = sel.size > 0 && sel.size === ids.size;
  all.indeterminate = sel.size > 0 && sel.size < ids.size;
  document.querySelectorAll("#repoBackupsBody input[data-group]").forEach((c) => {
    const pts = state.repoBackups.filter((b) => backupGroupKey(b) === decodeURIComponent(c.dataset.group));
    const n = pts.filter((p) => sel.has(p.backup_id)).length;
    c.checked = n > 0 && n === pts.length;
    c.indeterminate = n > 0 && n < pts.length;
  });
  document.querySelectorAll("#repoBackupsBody input[data-bid]").forEach((c) => (c.checked = sel.has(c.dataset.bid)));
}

window.toggleBackupSel = (id, on) => {
  on ? window._selBackups.add(id) : window._selBackups.delete(id);
  updateBackupSelectionUI();
};
window.toggleBackupGroupSel = (encKey, on) => {
  const key = decodeURIComponent(encKey);
  state.repoBackups.filter((b) => backupGroupKey(b) === key).forEach((b) => (on ? window._selBackups.add(b.backup_id) : window._selBackups.delete(b.backup_id)));
  updateBackupSelectionUI();
};
window.toggleAllBackups = (on) => {
  if (on) state.repoBackups.forEach((b) => window._selBackups.add(b.backup_id));
  else window._selBackups.clear();
  updateBackupSelectionUI();
};

window.deleteSelectedBackups = async () => {
  const repoId = $("restoreRepoSelect").value;
  const ids = [...window._selBackups];
  if (!ids.length) return;
  const chosen = state.repoBackups.filter((b) => window._selBackups.has(b.backup_id));
  const vms = [...new Set(chosen.map((b) => b.vm_name))];
  const locked = chosen.filter((b) => b.locked_until_utc && new Date(b.locked_until_utc) > new Date()).length;
  const msg = `${ids.length} backup silinsin? (${vms.slice(0, 4).join(", ")}${vms.length > 4 ? ` və daha ${vms.length - 4} VM` : ""})\n\n`
    + `Zəncir tam seçilibsə incremental-lar əvvəl silinir. Seçilməmiş incremental-ı olan Full backup qorunur.`
    + (locked ? `\n${locked} backup immutable kilidlidir — onlar silinməyəcək.` : "")
    + `\nSonda bir dəfə GC işləyəcək. Bu geri qaytarılmır.`;
  if (!confirm(msg)) return;
  const btn = $("btnDeleteSelectedBackups");
  btn.disabled = true;
  btn.textContent = "Silinir…";
  try {
    const res = await api(`/api/repositories/${repoId}/backups/delete`, { method: "POST", body: JSON.stringify({ backupIds: ids }) });
    const del = res.deleted_ids || res.deletedIds || [];
    const failed = res.failed || [];
    del.forEach((id) => window._selBackups.delete(id));
    await loadRepoBackups();
    const gc = res.gc ? `, ${formatBytes(res.gc.bytes_reclaimed)} yer boşaldı` : "";
    if (failed.length) {
      showToast(`${del.length} backup silindi${gc}. ${failed.length} silinmədi: ${failed[0].error}${failed.length > 1 ? " …" : ""}`, "err");
      console.warn("Silinməyən backup-lar", failed);
    } else {
      showToast(`${del.length} backup silindi${gc}.`, "ok");
    }
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
    updateBackupSelectionUI();
  }
};

function renderRepoBackups() {
  const body = $("repoBackupsBody");
  $("repoBackupsEmpty").classList.toggle("hidden", state.repoBackups.length > 0);
  if ($("repoPointCount")) {
    $("repoPointCount").textContent = `${state.repoBackups.length} Restore Point`;
  }

  const groupsMap = new Map();
  for (const b of state.repoBackups) {
    const key = backupGroupKey(b);
    if (!groupsMap.has(key)) groupsMap.set(key, []);
    groupsMap.get(key).push(b);
  }
  const groups = [...groupsMap.entries()].map(([key, pts]) => {
    pts.sort((a, b) => new Date(b.created_utc) - new Date(a.created_utc));
    return { key, points: pts, latest: pts[0] };
  });
  groups.sort((a, b) => new Date(b.latest.created_utc) - new Date(a.latest.created_utc));

  body.innerHTML = groups.map((g) => {
    const b = g.latest;
    const { disks, total, badges, actions } = buildBackupBadgesAndActions(b);
    const expanded = window._expandedBackupVms.has(g.key);
    const encKey = encodeURIComponent(g.key);
    const pointBtn = `<button type="button" class="badge badge-ok" style="cursor:pointer;border:0;margin-left:6px;" onclick="toggleRestorePoints('${encKey}')" title="Bütün restore point-ləri göstər/gizlət">${g.points.length} Restore Point ${expanded ? "▴" : "▾"}</button>`;

    const groupBox = g.points.length > 1
      ? `<input type="checkbox" data-group="${encKey}" title="Bu VM-in bütün ${g.points.length} restore point-ini seç" onchange="toggleBackupGroupSel('${encKey}', this.checked)" />`
      : `<input type="checkbox" data-bid="${esc(b.backup_id)}" onchange="toggleBackupSel(this.dataset.bid, this.checked)" />`;
    let rowsHtml = `
      <tr>
        <td>${groupBox}</td>
        <td><div class="status-stack"><code>${esc(b.backup_id)}</code>${badges}</div></td>
        <td>
          <div class="cell-title">${esc(b.vm_name)}</div>
          <div class="status-stack" style="margin-top:4px;">
            <span class="muted" style="font-size:11.5px;">${esc(b.vm_moref)}</span>
            ${pointBtn}
          </div>
        </td>
        <td><span class="nowrap" title="${esc(formatTimeFull(b.created_utc))}">${formatTime(b.created_utc)}</span></td>
        <td><span class="nowrap">${disks.length}</span></td>
        <td><span class="nowrap">${formatBytes(total)}</span></td>
        <td class="right"><div class="action-row">${actions}</div></td>
      </tr>
    `;

    if (expanded) {
      rowsHtml += g.points.map((pt, idx) => {
        const info = buildBackupBadgesAndActions(pt);
        return `
          <tr style="background: rgba(148, 163, 184, 0.06);">
            <td style="padding-left: 14px;"><input type="checkbox" data-bid="${esc(pt.backup_id)}" onchange="toggleBackupSel(this.dataset.bid, this.checked)" /></td>
            <td style="padding-left: 20px;"><div class="status-stack"><span class="muted">#${idx + 1}</span><code>${esc(pt.backup_id)}</code>${info.badges}</div></td>
            <td class="muted">${idx === 0 ? "Ən son nöqtə" : "Əvvəlki nöqtə"}</td>
            <td><span class="nowrap" title="${esc(formatTimeFull(pt.created_utc))}">${formatTime(pt.created_utc)}</span></td>
            <td><span class="nowrap">${info.disks.length}</span></td>
            <td><span class="nowrap">${formatBytes(info.total)}</span></td>
            <td class="right"><div class="action-row">${info.actions}</div></td>
          </tr>
        `;
      }).join("");
    }
    return rowsHtml;
  }).join("");
  updateBackupSelectionUI();
}

function populateTargetFilter() {
  const sel = $("vmTargetFilter");
  const cur = sel.value;
  sel.innerHTML = `<option value="">Bütün vCenter / ESXi-lər</option>` +
    state.targets.map((t) => `<option value="${t.id}">${esc(t.name)} (${esc(t.endpoint)})</option>`).join("");
  sel.value = cur;
}

function populateRepoSelectors() {
  const opts = state.repos.map((r) => `<option value="${r.id}">${esc(r.name)} (${esc(r.path)})</option>`).join("");
  $("bRepoId").innerHTML = opts || `<option value="">Əvvəlcə Repository yaradın</option>`;
  $("sRepoId").innerHTML = opts || `<option value="">Əvvəlcə Repository yaradın</option>`;
  $("abRepoId").innerHTML = opts || `<option value="">Əvvəlcə Repository yaradın</option>`;
  $("pitrRepoId").innerHTML = opts || `<option value="">Əvvəlcə Repository yaradın</option>`;
  $("cRepoId").innerHTML = opts || `<option value="">Əvvəlcə Repository yaradın</option>`;
  const curRestore = $("restoreRepoSelect").value;
  $("restoreRepoSelect").innerHTML = opts || `<option value="">Repository yoxdur</option>`;
  if (curRestore && state.repos.some((r) => r.id === curRestore)) {
    $("restoreRepoSelect").value = curRestore;
  }
}

window.runRepoGC = async (repoId, name) => {
  try {
    showToast(`${name}: Garbage Collection & Repack gedir...`);
    const st = await api(`/api/repositories/${repoId}/gc`, { method: "POST" });
    showToast(`${name}: ${st.dead_chunks_removed} ölü chunk silindi, ${formatBytes(st.bytes_reclaimed)} yer boşaldı.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.openBmrKitModal = async (backupId) => {
  const repoId = $("restoreRepoSelect").value;
  try {
    const kit = await api(`/api/repositories/${repoId}/backups/${backupId}/bmr-kit`);
    $("logModalPre").textContent =
      `=== BARE-METAL RECOVERY KIT (${kit.vmName} | Format: ${kit.diskFormat} | Disks: ${kit.diskCount}) ===\n\n` +
      `${kit.linuxScript}\n\n` +
      `--------------------------------------------------\n` +
      `${kit.winPeScript}\n`;
    $("logModal").classList.remove("hidden");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.lockRepoBackup = async (backupId, days = 14) => {
  const repoId = $("restoreRepoSelect").value;
  try {
    await api(`/api/repositories/${repoId}/backups/${backupId}/lock`, {
      method: "POST",
      body: JSON.stringify({ days }),
    });
    await Promise.all([loadRepoBackups(), refreshSecurity()]);
    showToast(`Backup ${backupId} ${days} gün müddətinə Immutable kilidləndi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.deleteRepoBackup = async (backupId) => {
  const repoId = $("restoreRepoSelect").value;
  if (!confirm(`Backup "${backupId}" silinsin və GC işlədilsin?`)) return;
  try {
    await api(`/api/repositories/${repoId}/backups/${backupId}`, { method: "DELETE" });
    await loadRepoBackups();
    showToast(`Backup ${backupId} silindi və GC tamamlandı.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

function toggleScheduleSourceUI() {
  const isAgent = $("sSourceKind").value === "agent";
  $("sVmWrap").classList.toggle("hidden", isAgent);
  $("sVmModeWrap").classList.toggle("hidden", isAgent);
  if ($("sTransportWrap")) $("sTransportWrap").classList.toggle("hidden", isAgent);
  $("sAgentWrap").classList.toggle("hidden", !isAgent);
  const isPath = isAgent && $("sAgentScope").value === "path";
  $("sAgentPathWrap").classList.toggle("hidden", !isPath);
  $("sSourcePath").required = isPath;
  updateScheduleValidationUI();
}

function syncScheduleTimingUI() {
  const typ = $("sType").value;
  $("sIntervalWrap").classList.toggle("hidden", typ !== "interval");
  $("sDailyWrap").classList.toggle("hidden", typ !== "daily");
  if ($("sCdpWrap")) $("sCdpWrap").classList.toggle("hidden", typ !== "cdp");
  if ($("sPeriodicFullTimeWrap")) $("sPeriodicFullTimeWrap").classList.toggle("hidden", !($("sPeriodicFull")?.value));
  if (typ === "cdp" && !$("sEditId").value && $("sKeepLast").value === "3") {
    $("sKeepLast").value = "24";
  }
  updateScheduleValidationUI();
}

function applyRecommendedDailySynthFull() {
  const sel = $("sPeriodicFull");
  if (!sel || sel.disabled) return;
  sel.value = "daily_synthetic";
  syncScheduleTimingUI();
}
window.applyRecommendedDailySynthFull = applyRecommendedDailySynthFull;

/** Azure VM backups are always full (snapshot + SAS copy); periodic synthetic/active full does not apply. */
function isAzureTargetId(targetId) {
  const t = (state.targets || []).find((x) => x.id === targetId);
  return Boolean(t && (t.apiType === "AzureRM" || (t.targetType || "").toLowerCase() === "azure"));
}

function updateScheduleValidationUI() {
  const pfSel = $("sPeriodicFull");
  const advice = $("sPlanAdvice");
  const saveBtn = $("btnSaveSchedule");
  if (!pfSel || !advice) return;

  const isAgent = $("sSourceKind").value === "agent";
  const vmMode = $("sMode").value;
  const agentScope = $("sAgentScope").value;
  const schedType = $("sType").value;
  const intHours = parseInt($("sIntervalHours").value || "0", 10) || 0;
  const kl = parseInt($("sKeepLast").value || "0", 10) || 0;
  const kd = parseInt($("sKeepDaily").value || "0", 10) || 0;
  const kw = parseInt($("sKeepWeekly").value || "0", 10) || 0;
  const km = parseInt($("sKeepMonthly").value || "0", 10) || 0;
  const ky = parseInt($("sKeepYearly")?.value || "0", 10) || 0;
  const kwd = parseInt($("sKeepWithin")?.value || "0", 10) || 0;

  const isAzureVm = !isAgent && isAzureTargetId(($("sVmKey")?.value || "").split("|")[0]);
  const isAlwaysFullVm = !isAgent && (vmMode === "full" || vmMode === "ssh" || isAzureVm);
  const isAgentTar = isAgent && agentScope !== "system-raw";
  const isAgentRaw = isAgent && agentScope === "system-raw";

  pfSel.disabled = isAlwaysFullVm || isAgentTar;
  for (const opt of pfSel.options) {
    if (isAlwaysFullVm || isAgentTar) {
      opt.disabled = opt.value !== "";
    } else if (isAgentRaw) {
      opt.disabled = opt.value === "daily_active" || opt.value === "weekly_active";
    } else {
      opt.disabled = false;
    }
  }
  if (pfSel.options[pfSel.selectedIndex]?.disabled) {
    pfSel.value = "";
  }
  if ($("sPeriodicFullTimeWrap")) {
    $("sPeriodicFullTimeWrap").classList.toggle("hidden", !pfSel.value);
  }
  pfSel.title = isAzureVm ? "Azure VM backup-ları hər dəfə tam alınır — dövri full lazım deyil." : "";

  let level = ""; // "", "err", "warn", "info"
  let html = "";
  if (kl <= 0 && kd <= 0 && kw <= 0 && km <= 0 && ky <= 0 && kwd <= 0) {
    level = "err";
    html = "<strong>Retention xətası:</strong> Ən azı bir limit (Keep Last / Daily / Weekly / Monthly / Yearly) 0-dan böyük olmalıdır.";
  } else if (isAlwaysFullVm) {
    level = "info";
    html = "Seçilmiş rejim (<strong>" + esc(vmMode.toUpperCase()) + "</strong>) hər işdə onsuz da müstəqil Full backup yaradır; Dövri Full tələb olunmur.";
  } else if (isAgentTar) {
    level = "info";
    html = "In-Guest Agent fayl/tar rejimi (<code>" + esc(agentScope) + "</code>) Dövri Synthetic Full tələb etmir.";
  } else if (!pfSel.value && (kd > 0 || kw > 0 || km > 0 || ky > 0)) {
    level = "warn";
    html = "<strong>Diqqət (Sonsuz Incremental Zəncir Riski):</strong> Dövri Full <em>Yoxdur</em> seçilib. CBT incremental zənciri qırılmadığı üçün GFS köhnə günlük/həftəlik/aylıq/illik nöqtələri silə bilməyəcək və fayllar yığılacaq. "
      + "<button type=\"button\" class=\"btn btn-secondary btn-sm\" style=\"margin-left:6px;padding:2px 8px;\" onclick=\"applyRecommendedDailySynthFull()\">Gündəlik Synthetic Full Seç</button>";
  } else if ((pfSel.value === "weekly_synthetic" || pfSel.value === "weekly_active") && kd > 0 && (schedType === "cdp" || (schedType === "interval" && intHours < 24))) {
    level = "warn";
    html = "<strong>Qeyd:</strong> Tez-tez incremental + Həftəlik Full seçildikdə son <strong>" + kd + "</strong> günün incremental zəncirləri Bazar gününə qədər qorunur. Gündəlik təmizlik və minimal yer üçün <strong>Gündəlik Synthetic Full</strong> daha uyğundur.";
  }

  if (saveBtn) saveBtn.disabled = level === "err";
  if (!html) {
    advice.classList.add("hidden");
    advice.innerHTML = "";
  } else {
    advice.classList.remove("hidden");
    if (level === "err") {
      advice.style.borderColor = "var(--err)";
      advice.style.background = "var(--err-bg)";
      advice.style.color = "var(--err-text)";
    } else if (level === "info") {
      advice.style.borderColor = "var(--border)";
      advice.style.background = "var(--surface-2, rgba(148,163,184,0.1))";
      advice.style.color = "var(--text-muted)";
    } else {
      advice.style.borderColor = "var(--warn)";
      advice.style.background = "var(--warn-bg)";
      advice.style.color = "var(--warn-text)";
    }
    advice.innerHTML = html;
  }
}

async function openScheduleModal(existing = null) {
  const isEdit = Boolean(existing && existing.id);
  if (state.repos.length === 0) {
    showToast("Əvvəlcə Repository yaradın.", "err");
    $("repoModal").classList.remove("hidden");
    return;
  }
  const allVms = await api("/api/vms");
  if (!isEdit && allVms.length === 0 && state.agents.length === 0) {
    showToast("Əvvəlcə vCenter/ESXi və ya In-Guest Agent qoşun.", "err");
    return;
  }
  $("sVmKey").innerHTML = allVms.length > 0
    ? allVms.map((v) => `<option value="${esc(v.targetId)}|${esc(v.moRef)}">${esc(v.name)} (${esc(v.targetName)})</option>`).join("")
    : `<option value="">VM yoxdur</option>`;
  $("sAgentId").innerHTML = state.agents.length > 0
    ? state.agents.map((a) => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.hostname || a.baseUrl)})</option>`).join("")
    : `<option value="">Agent yoxdur</option>`;

  if (isEdit) {
    $("sEditId").value = existing.id;
    $("scheduleModalTitle").textContent = `Backup Planını Düzəlt: ${existing.name}`;
    $("btnSaveSchedule").textContent = "Yadda Saxla";
    $("sName").value = existing.name || "";
    ["sAgentScope", "sAgentId", "sSourceKind"].forEach((id) => { $(id).disabled = false; });
    $("sAgentScope").querySelector('option[value="fileshare"]')?.remove();
    const isAgent = existing.sourceKind === "agent";
    $("sSourceKind").value = isAgent ? "agent" : "vm";
    if (isAgent) {
      $("sAgentId").value = existing.targetId;
      // File share plans are created from the File Share page; keep their mode,
      // share and agent as they are when the plan is edited here.
      const isFs = existing.mode === "fileshare";
      $("sAgentScope").querySelector('option[value="fileshare"]')?.remove();
      if (isFs) $("sAgentScope").insertAdjacentHTML("beforeend", '<option value="fileshare">File Share (dəyişdirilmir)</option>');
      $("sAgentScope").disabled = isFs;
      $("sAgentId").disabled = isFs;
      $("sSourceKind").disabled = isFs;
      $("sAgentScope").value = existing.mode || "system";
      $("sSourcePath").value = existing.sourcePath || "";
      $("sUseSnapshot").checked = existing.useSnapshot !== false;
    } else {
      const vmVal = `${existing.targetId}|${existing.vmMoRef}`;
      if (![...$("sVmKey").options].some((o) => o.value === vmVal)) {
        $("sVmKey").insertAdjacentHTML("afterbegin", `<option value="${esc(vmVal)}">${esc(existing.vmName)} (${esc(existing.targetName)})</option>`);
      }
      $("sVmKey").value = vmVal;
      $("sMode").value = existing.mode || "cbt";
      if ($("sTransport")) $("sTransport").value = existing.transport || "auto";
    }
    $("sRepoId").value = existing.repositoryId;
    $("sAutoCloudSync").checked = Boolean(existing.autoCloudSync);
    $("sType").value = existing.scheduleType === "cdp" ? "cdp" : (existing.scheduleType === "interval" ? "interval" : "daily");
    if ($("sRpoSeconds")) $("sRpoSeconds").value = String(existing.rpoSeconds || 60);
    $("sRunTime").value = existing.runTimeLocal || "02:00";
    $("sIntervalHours").value = String(existing.intervalHours || 6);
    $("sKeepLast").value = String(existing.keepLast ?? 3);
    $("sKeepDaily").value = String(existing.keepDaily ?? 7);
    $("sKeepWeekly").value = String(existing.keepWeekly ?? 4);
    $("sKeepMonthly").value = String(existing.keepMonthly ?? 6);
    $("sKeepYearly").value = String(existing.keepYearly ?? 0);
    $("sKeepWithin").value = String(existing.keepWithinDays ?? 0);
    if ($("sPeriodicFull")) $("sPeriodicFull").value = existing.periodicFullMode || "";
    if ($("sPeriodicFullTime")) $("sPeriodicFullTime").value = existing.periodicFullTimeLocal || "20:00";
  } else {
    $("sEditId").value = "";
    $("sAgentScope").querySelector('option[value="fileshare"]')?.remove();
    ["sAgentScope", "sAgentId", "sSourceKind"].forEach((id) => { $(id).disabled = false; });
    $("scheduleModalTitle").textContent = "Yeni Backup Planı (Schedule & GFS Retention)";
    $("btnSaveSchedule").textContent = "Planı Yarat";
    $("sName").value = "";
    $("sSourceKind").value = (allVms.length === 0 && state.agents.length > 0) ? "agent" : "vm";
    $("sAgentScope").value = "system";
    $("sSourcePath").value = "";
    $("sUseSnapshot").checked = true;
    if ($("sTransport")) $("sTransport").value = "auto";
    $("sAutoCloudSync").checked = state.cloudTargets.length > 0;
    $("sType").value = "daily";
    if ($("sRpoSeconds")) $("sRpoSeconds").value = "60";
    $("sRunTime").value = "02:00";
    $("sIntervalHours").value = "6";
    $("sKeepLast").value = "3";
    $("sKeepDaily").value = "7";
    $("sKeepWeekly").value = "4";
    $("sKeepMonthly").value = "6";
    $("sKeepYearly").value = "0";
    $("sKeepWithin").value = "0";
    if ($("sPeriodicFull")) $("sPeriodicFull").value = "";
    if ($("sPeriodicFullTime")) $("sPeriodicFullTime").value = "20:00";
  }

  toggleScheduleSourceUI();
  syncScheduleTimingUI();
  updateScheduleValidationUI();
  $("scheduleModal").classList.remove("hidden");
}

window.openEditSchedule = async (id) => {
  const sched = state.schedules.find((s) => s.id === id);
  if (!sched) {
    showToast("Backup planı tapılmadı.", "err");
    return;
  }
  await openScheduleModal(sched);
};

window.runScheduleNow = async (id) => {
  try {
    await api(`/api/schedules/${id}/run-now`, { method: "POST" });
    switchTab("jobs");
    await refreshAll();
    showToast("Plan üzrə backup başladıldı!", "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.toggleSchedule = async (id) => {
  try {
    await api(`/api/schedules/${id}/toggle`, { method: "PUT" });
    await refreshAll();
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.deleteSchedule = async (id, name) => {
  if (!confirm(`"${name}" planı silinsin?`)) return;
  try {
    await api(`/api/schedules/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`"${name}" silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

async function loadRepoBackups() {
  const repoId = $("restoreRepoSelect").value;
  if (!repoId) {
    state.repoBackups = [];
    renderRepoBackups();
    return;
  }
  try {
    state.repoBackups = await api(`/api/repositories/${repoId}/backups`);
    renderRepoBackups();
  } catch (err) {
    showToast(err.message, "err");
  }
}

window.viewRepoBackups = async (repoId) => {
  switchTab("jobs");
  $("restoreRepoSelect").value = repoId;
  await loadRepoBackups();
};

window.openJobLog = (idx) => {
  const j = state.jobs[idx];
  $("logModalPre").textContent = j?.logOutput || "Log boşdur.";
  $("logModal").classList.remove("hidden");
};

window.openBackupModal = (idx) => {
  const vm = state.vms[idx];
  if (!vm) return;
  if (state.repos.length === 0) {
    showToast("Əvvəlcə '+ Repository' düyməsi ilə backup qovluğu yaradın.", "err");
    $("repoModal").classList.remove("hidden");
    return;
  }
  $("backupModalTitle").textContent = `Backup: ${vm.name}`;
  $("bTargetId").value = vm.targetId;
  $("bVmMoRef").value = vm.moRef;
  $("bMode").value = vm.moRef.startsWith("pve:") ? "snapshot" : "cbt";
  $("bQuiesce").checked = false;
  $("backupModal").classList.remove("hidden");
};

function populateRestorePointSelect(selectEl, backupId, vmName, onChanged) {
  const clicked = state.repoBackups.find((x) => x.backup_id === backupId);
  const key = clicked ? backupGroupKey(clicked) : null;
  const points = state.repoBackups
    .filter((x) => (key ? backupGroupKey(x) === key : x.vm_name === vmName))
    .sort((a, b) => new Date(b.created_utc) - new Date(a.created_utc));
  const list = points.length > 0 ? points : (clicked ? [clicked] : []);

  selectEl.innerHTML = list.map((p, idx) => {
    const total = (p.disks || []).reduce((acc, d) => acc + (d.stream_bytes || 0), 0);
    const kind = p.backup_type === "incremental" ? "Incremental" : "Full";
    const warn = p.entropy_alert ? " [Ransomware!]" : "";
    return `<option value="${esc(p.backup_id)}">#${idx + 1} • ${formatTime(p.created_utc)} • ${kind} • ${formatBytes(total)}${warn} (${esc(p.backup_id)})</option>`;
  }).join("");
  if (backupId) selectEl.value = backupId;
  selectEl.onchange = () => onChanged(selectEl.value);
}

window.openRestoreModal = (backupId, vmName) => {
  const repoId = $("restoreRepoSelect").value;
  $("resRepoId").value = repoId;
  const applySelection = (selId) => {
    $("resBackupId").value = selId;
    $("resInfo").textContent = `VM: ${vmName} | Backup: ${selId}`;
    $("resOutDir").value = state.serverPlatform === "linux" ? `/var/lib/dxvault/restore/${selId}` : `D:\\DXVaultRestore\\${selId}`;
  };
  populateRestorePointSelect($("resBackupSelect"), backupId, vmName, applySelection);
  applySelection($("resBackupSelect").value || backupId);
  $("restoreModal").classList.remove("hidden");
};

let _reResources = { hosts: [], datastores: [], networks: [] };

function renderRestoreDatastores() {
  const selHost = $("reHost")?.value || "";
  const all = _reResources.datastores || [];
  const filtered = selHost
    ? all.filter((d) => !Array.isArray(d.hosts) || d.hosts.length === 0 || d.hosts.includes(selHost))
    : all;
  $("reDatastore").innerHTML = filtered.length > 0
    ? filtered.map((d) => {
        const hostHint = !selHost && Array.isArray(d.hosts) && d.hosts.length > 0 ? ` · ${d.hosts.length} host` : "";
        return `<option value="${esc(d.name)}">${esc(d.name)} (${formatBytes(d.free_bytes)} boş${esc(hostHint)})</option>`;
      }).join("")
    : `<option value="">${selHost ? `${esc(selHost)} hostunda aktiv datastore tapılmadı` : "Datastore tapılmadı"}</option>`;
}

async function loadEsxiTargetResources() {
  const targetId = $("reTargetId").value;
  if (!targetId) return;
  const target = state.targets.find((t) => t.id === targetId);
  $("reProxyInfo").textContent = `İdarəedici Proxy: ${target?.proxyName || "Lokal Proxy (Bu server)"}`;
  $("reHost").innerHTML = `<option value="">Yüklənir...</option>`;
  $("reDatastore").innerHTML = `<option value="">Yüklənir...</option>`;
  $("reNetwork").innerHTML = `<option value="">Yüklənir...</option>`;
  try {
    const res = await api(`/api/targets/${targetId}/resources`);
    _reResources = {
      hosts: res.hosts || [],
      datastores: res.datastores || [],
      networks: res.networks || [],
    };
    const hosts = _reResources.hosts;
    if (hosts.length > 0) {
      $("reHostWrap")?.classList.remove("hidden");
      const autoOpt = hosts.length > 1 ? `<option value="">Avtomatik (Datastore üzrə seç)</option>` : "";
      $("reHost").innerHTML = autoOpt + hosts.map((h) => `<option value="${esc(h)}">${esc(h)}</option>`).join("");
    } else {
      $("reHostWrap")?.classList.add("hidden");
      $("reHost").innerHTML = `<option value="">Avtomatik</option>`;
    }
    renderRestoreDatastores();
    const netList = _reResources.networks;
    $("reNetwork").innerHTML = `<option value="">(Şəbəkə əlavə etmə)</option>` +
      netList.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("");
  } catch (err) {
    $("reHost").innerHTML = `<option value="">Xəta</option>`;
    $("reDatastore").innerHTML = `<option value="">Xəta</option>`;
    showToast(err.message, "err");
  }
}

window.openRestoreEsxiModal = async (backupId, vmName, driverKind = "vmware") => {
  if (state.targets.length === 0) {
    showToast("Əvvəlcə Hypervisor (vCenter / ESXi / Proxmox) hədəfi əlavə edin.", "err");
    return;
  }
  $("reRepoId").value = $("restoreRepoSelect").value;
  const applySelection = (selId) => {
    $("reBackupId").value = selId;
    $("reInfo").textContent = `Mənbə VM: ${vmName} | Backup: ${selId}`;
  };
  populateRestorePointSelect($("reBackupSelect"), backupId, vmName, applySelection);
  applySelection($("reBackupSelect").value || backupId);
  $("reStatus").classList.add("hidden");
  $("reStatus").textContent = "";
  $("reStatus").style.color = "";
  $("reVmName").value = `${vmName}-restored`;
  const sorted = [...state.targets].sort((a, b) => {
    const matchFn = (t) =>
      driverKind === "proxmox" ? t.apiType === "ProxmoxVE" :
      driverKind === "azure" ? t.apiType === "AzureRM" :
      driverKind === "aws" ? t.apiType === "AWS-EC2" :
      driverKind === "kvm" ? t.apiType === "KVM-Libvirt" :
      driverKind === "hyperv" ? t.apiType === "Hyper-V" :
      !["ProxmoxVE", "AzureRM", "AWS-EC2", "KVM-Libvirt", "Hyper-V"].includes(t.apiType);
    return Number(matchFn(b)) - Number(matchFn(a));
  });
  $("reTargetId").innerHTML = sorted
    .map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.endpoint)})</option>`)
    .join("");
  $("restoreEsxiModal").classList.remove("hidden");
  await loadEsxiTargetResources();
};

window.openVmDetails = (idx) => {
  const vm = state.vms[idx];
  if (!vm) return;
  $("vmModalTitle").textContent = `${vm.name} — Disklər`;
  $("vmModalMeta").innerHTML = `
    <span>Target: <strong>${esc(vm.targetName)}</strong></span>
    <span>MoRef: <code>${esc(vm.moRef)}</code></span>
    <span>Power: <strong>${esc(vm.powerState)}</strong></span>
    <span>CBT: <strong>${vm.cbtEnabled}</strong></span>
  `;
  $("vmDisksBody").innerHTML = vm.disks.map((d) => `
    <tr>
      <td><strong>${esc(d.label)}</strong></td>
      <td>${formatBytes(d.capacity_bytes)}</td>
      <td>${d.thin_provisioned ? "Thin" : "Thick"}</td>
      <td>${esc(d.disk_mode || "-")}</td>
      <td><code>${esc(d.change_id || "-")}</code></td>
      <td><code>${esc(d.file_name)}</code></td>
    </tr>
  `).join("");
  $("vmModal").classList.remove("hidden");
};

function openAddTarget() {
  $("modalTitle").textContent = "Yeni Hypervisor (vCenter / ESXi / Proxmox)";
  $("fId").value = "";
  $("fTargetType").value = "auto";
  $("fName").value = "";
  $("fEndpoint").value = "";
  $("fUsername").value = "root";
  $("fPassword").value = "";
  $("fPassword").required = true;
  $("pwdHint").textContent = "";
  $("fInsecure").checked = true;
  $("fProxyId").value = "";
  $("targetModal").classList.remove("hidden");
}

window.openEditTarget = (id) => {
  const t = state.targets.find((x) => x.id === id);
  if (!t) return;
  $("modalTitle").textContent = `Düzəliş: ${t.name}`;
  $("fId").value = t.id;
  $("fTargetType").value = t.targetType || "auto";
  $("fName").value = t.name;
  $("fEndpoint").value = t.endpoint;
  $("fUsername").value = t.username;
  $("fPassword").value = "";
  $("fPassword").required = false;
  $("pwdHint").textContent = "(dəyişməmək üçün boş buraxın)";
  $("fInsecure").checked = t.insecureTls;
  $("fProxyId").value = t.proxyId || "";
  $("targetModal").classList.remove("hidden");
};

window.syncTarget = async (id) => {
  try {
    showToast("Sinxronlaşdırma gedir...");
    const updated = await api(`/api/targets/${id}/sync`, { method: "POST" });
    await refreshAll();
    if (updated.status === "Connected") {
      showToast(`${updated.name}: ${updated.hostCount} host, ${updated.vmCount} VM yeniləndi.`, "ok");
    } else {
      showToast(`${updated.name}: ${updated.lastError || "Bağlantı xətası"}`, "err");
    }
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.deleteTarget = async (id, name) => {
  if (!confirm(`"${name}" silinsin?`)) return;
  try {
    await api(`/api/targets/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`"${name}" silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.deleteRepo = async (id, name) => {
  if (!confirm(`"${name}" siyahıdan silinsin? (Diskdəki backup faylları silinmir)`)) return;
  try {
    await api(`/api/repositories/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`"${name}" siyahıdan silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

$("targetForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveTarget");
  btn.disabled = true;
  try {
    const id = $("fId").value;
    const payload = {
      name: $("fName").value.trim(),
      endpoint: $("fEndpoint").value.trim(),
      username: $("fUsername").value.trim(),
      password: $("fPassword").value || null,
      insecureTls: $("fInsecure").checked,
      proxyId: $("fProxyId").value || null,
      targetType: $("fTargetType").value,
    };
    const target = id
      ? await api(`/api/targets/${id}`, { method: "PUT", body: JSON.stringify(payload) })
      : await api("/api/targets", { method: "POST", body: JSON.stringify(payload) });

    $("targetModal").classList.add("hidden");
    showToast(`${target.name} yadda saxlandı, əlaqə test edilir...`);
    await window.syncTarget(target.id);
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("repoForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveRepo");
  btn.disabled = true;
  try {
    const payload = {
      name: $("rName").value.trim(),
      path: $("rPath").value.trim(),
      passphrase: $("rPass").value,
    };
    await api("/api/repositories", { method: "POST", body: JSON.stringify(payload) });
    closeModal("repoModal");
    $("rName").value = "";
    $("rPath").value = "";
    $("rPass").value = "";
    await refreshAll();
    showToast("Repository yaradıldı / qoşuldu.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("backupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnStartBackup");
  btn.disabled = true;
  try {
    const payload = {
      targetId: $("bTargetId").value,
      vmMoRef: $("bVmMoRef").value,
      repositoryId: $("bRepoId").value,
      quiesce: $("bQuiesce").checked,
      mode: $("bMode").value,
      transport: $("bTransport")?.value || "auto",
    };
    await api("/api/backups/start", { method: "POST", body: JSON.stringify(payload) });
    closeModal("backupModal");
    switchTab("jobs");
    await refreshAll();
    showToast("Backup başladıldı! Status avtomatik yenilənəcək.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("restoreForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnRunRestore");
  btn.disabled = true;
  try {
    showToast("Restore və SHA-256 doğrulama gedir...");
    const payload = {
      repositoryId: $("resRepoId").value,
      backupId: $("resBackupId").value,
      outDir: $("resOutDir").value.trim(),
    };
    const res = await api("/api/restore", { method: "POST", body: JSON.stringify(payload) });
    closeModal("restoreModal");
    showToast(`Restore tamamlandı: ${res.outDir}`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("btnSyncAll").addEventListener("click", async () => {
  const btn = $("btnSyncAll");
  btn.disabled = true;
  try {
    showToast("Bütün targetlər sinxronlaşdırılır...");
    await api("/api/targets/sync-all", { method: "POST" });
    await refreshAll();
    showToast("Bütün targetlər sinxronlaşdırıldı.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

const TAB_TITLES = {
  overview: "İcmal",
  jobs: "Backup & Bərpa",
  schedules: "Planlar & Retention",
  targets: "Hypervisor / Cloud",
  vms: "Virtual maşınlar",
  hosts: "Hostlar & Lisenziya",
  agents: "In-Guest Agentlər",
  proxies: "Proxy-lər",
  repos: "Repository-lər",
  cloud: "Bulud & Copy",
  security: "Təhlükəsizlik",
};

function switchTab(tab) {
  const panel = $(`tab-${tab}`);
  if (!panel) tab = "overview";
  $("pageTitle").textContent = TAB_TITLES[tab] || "DXVault";
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
  localStorage.setItem("dxvault_tab", tab);
  if (location.hash !== `#${tab}`) {
    history.replaceState(null, "", `#${tab}`);
  }
  if (tab === "jobs" && $("restoreRepoSelect")?.value) {
    void loadRepoBackups();
  }
}

$("btnAddTarget").addEventListener("click", openAddTarget);
$("btnDeployAgent").addEventListener("click", () => {
  $("adOs").value = "linux";
  $("adTransport").value = "auto";
  $("adRemotePort").value = "22";
  $("adUser").value = "root";
  $("adStatus").classList.add("hidden");
  $("adStatus").textContent = "";
  $("adStatus").style.color = "";
  $("agentDeployModal").classList.remove("hidden");
});
$("adOs").addEventListener("change", () => {
  const isWin = $("adOs").value === "windows";
  const tr = $("adTransport").value;
  $("adUser").value = isWin ? "Administrator" : "root";
  if (isWin && (tr === "winrm" || tr === "auto")) {
    $("adRemotePort").value = tr === "winrm" ? "5985" : ($("adRemotePort").value === "22" ? "5985" : $("adRemotePort").value);
  } else if (!isWin) {
    $("adRemotePort").value = "22";
  }
});
$("adTransport").addEventListener("change", () => {
  const t = $("adTransport").value;
  if (t === "ssh") $("adRemotePort").value = "22";
  if (t === "winrm") $("adRemotePort").value = "5985";
});
$("agentDeployForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnRunAgentDeploy");
  const statusEl = $("adStatus");
  btn.disabled = true;
  try {
    const host = $("adHost").value.trim();
    const payload = {
      name: $("adName").value.trim(),
      host,
      targetOs: $("adOs").value,
      transport: $("adTransport").value,
      remotePort: parseInt($("adRemotePort").value, 10) || 0,
      username: $("adUser").value.trim(),
      password: $("adPassword").value,
      agentPort: parseInt($("adAgentPort").value, 10) || 8444,
      authToken: $("adToken").value.trim() || null,
      useTls: $("adTls").checked,
    };
    await api("/api/agents/deploy/start", { method: "POST", body: JSON.stringify(payload) });
    closeModal("agentDeployModal");
    $("adPassword").value = "";
    $("adToken").value = "";
    switchTab("jobs");
    await refreshAll();
    showToast(`Agent Push-Deploy başladıldı: ${payload.name || host}`, "ok");
  } catch (err) {
    statusEl.classList.remove("hidden");
    statusEl.style.color = "var(--err-text)";
    statusEl.textContent = `Deploy xətası: ${err.message}`;
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("btnAddAgent").addEventListener("click", () => $("agentModal").classList.remove("hidden"));
$("agentForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveAgent");
  btn.disabled = true;
  try {
    const payload = {
      name: $("aName").value.trim(),
      baseUrl: $("aUrl").value.trim(),
      authToken: $("aToken").value,
      insecureTls: $("aInsecure").checked,
    };
    const res = await api("/api/agents", { method: "POST", body: JSON.stringify(payload) });
    closeModal("agentModal");
    $("aName").value = "";
    $("aUrl").value = "";
    $("aToken").value = "";
    await refreshAll();
    showToast(`Agent "${res.name}" əlavə edildi (${res.status}).`, res.status === "Online" ? "ok" : "err");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("abScope").addEventListener("change", () => {
  const isPath = $("abScope").value === "path";
  $("abSourceWrap").classList.toggle("hidden", !isPath);
  $("abSourcePath").required = isPath;
});
$("agentBackupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnStartAgentBackup");
  btn.disabled = true;
  try {
    const id = $("abAgentId").value;
    const scope = $("abScope").value;
    const payload = {
      scope,
      sourcePath: scope === "path" ? $("abSourcePath").value.trim() : null,
      repositoryId: $("abRepoId").value,
      useSnapshot: $("abSnapshot").checked,
      appQuiesce: $("abAppQuiesce").value || null,
    };
    await api(`/api/agents/${id}/backup`, { method: "POST", body: JSON.stringify(payload) });
    closeModal("agentBackupModal");
    switchTab("jobs");
    await refreshAll();
    showToast("In-Guest Agent backup başladıldı!", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("agentRestoreForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnRunAgentRestore");
  btn.disabled = true;
  try {
    const id = $("arAgentId").value;
    const payload = {
      repositoryId: $("arRepoId").value,
      backupId: $("arBackupSelect").value || $("arBackupId").value,
      outDir: $("arOutDir").value.trim(),
    };
    await api(`/api/agents/${id}/restore/start`, { method: "POST", body: JSON.stringify(payload) });
    closeModal("agentRestoreModal");
    switchTab("jobs");
    await refreshAll();
    scheduleJobPollIfRunning();
    showToast("Agent-ə restore tapşırığı başladıldı!", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("btnAddProxy").addEventListener("click", () => $("proxyModal").classList.remove("hidden"));
$("proxyForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveProxy");
  btn.disabled = true;
  try {
    const payload = {
      name: $("pName").value.trim(),
      baseUrl: $("pUrl").value.trim(),
      authToken: $("pToken").value,
      insecureTls: $("pInsecure").checked,
    };
    const res = await api("/api/proxies", { method: "POST", body: JSON.stringify(payload) });
    closeModal("proxyModal");
    $("pName").value = "";
    $("pUrl").value = "";
    $("pToken").value = "";
    await refreshAll();
    showToast(`Proxy "${res.name}" əlavə edildi (${res.status}).`, res.status === "Online" ? "ok" : "err");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("reTargetId").addEventListener("change", loadEsxiTargetResources);
$("reHost")?.addEventListener("change", renderRestoreDatastores);
$("restoreEsxiForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnRunRestoreEsxi");
  const statusEl = $("reStatus");
  btn.disabled = true;
  try {
    const payload = {
      repositoryId: $("reRepoId").value,
      backupId: $("reBackupId").value,
      targetId: $("reTargetId").value,
      hostName: $("reHost")?.value || null,
      vmName: $("reVmName").value.trim(),
      datastoreName: $("reDatastore").value,
      networkName: $("reNetwork").value || null,
      numCpus: parseInt($("reCpus").value, 10) || 2,
      memoryMb: parseInt($("reMem").value, 10) || 4096,
      powerOn: $("rePowerOn").checked,
    };
    await api("/api/restore-esxi/start", { method: "POST", body: JSON.stringify(payload) });
    closeModal("restoreEsxiModal");
    switchTab("jobs");
    await refreshAll();
    showToast(`Restore tapşırığı başladıldı: "${payload.vmName}"`, "ok");
  } catch (err) {
    statusEl.classList.remove("hidden");
    statusEl.style.whiteSpace = "pre-wrap";
    statusEl.style.color = "var(--err-text)";
    statusEl.textContent = `Restore xətası: ${err.message}`;
    showToast(err.message.split("\n")[0], "err");
  } finally {
    btn.disabled = false;
  }
});
$("btnAddRepo").addEventListener("click", openRepoModalWithDisks);
$("btnAddIscsi")?.addEventListener("click", () => {
  $("iscsiForm").reset();
  $("iscsiPort").value = "3260";
  $("iscsiChapWrap").classList.add("hidden");
  $("iscsiStatus").classList.add("hidden");
  $("iscsiModal").classList.remove("hidden");
  $("iscsiPortal").focus();
});
$("iscsiChapChk")?.addEventListener("change", (e) => $("iscsiChapWrap").classList.toggle("hidden", !e.target.checked));
$("iscsiForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnIscsiConnect");
  const stEl = $("iscsiStatus");
  btn.disabled = true;
  stEl.classList.add("hidden");
  const chap = $("iscsiChapChk").checked;
  const payload = {
    portal: $("iscsiPortal").value.trim(),
    port: Number($("iscsiPort").value) || 3260,
    targetIqn: $("iscsiTarget").value.trim() || null,
    chapUser: chap ? $("iscsiChapUser").value.trim() : null,
    chapSecret: chap ? $("iscsiChapSecret").value : null,
  };
  try {
    showToast("iSCSI portal axtarılır və qoşulur...");
    state.iscsiSessions = await api("/api/san/iscsi", { method: "POST", body: JSON.stringify(payload) });
    closeModal("iscsiModal");
    state.sanOverview = await api("/api/san/rescan", { method: "POST" });
    renderSanStorage();
    showToast(`iSCSI qoşuldu. ${(state.sanOverview.luns || []).length} LUN görünür.`, "ok");
  } catch (err) {
    stEl.textContent = err.message;
    stEl.classList.remove("hidden");
    showToast(err.message, "err");
  } finally {
    $("iscsiChapSecret").value = "";
    btn.disabled = false;
  }
});
window.disconnectIscsi = async (target) => {
  if (!confirm(`iSCSI target ayrılsın?
${target}

Bu targetdəki LUN-lar üzərində mount edilmiş repo varsa, əvvəlcə onu ayırın.`)) return;
  try {
    await api(`/api/san/iscsi?target=${encodeURIComponent(target)}`, { method: "DELETE" });
    await refreshAll();
    showToast("iSCSI target ayrıldı.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};
$("btnRescanSan")?.addEventListener("click", async () => {
  const btn = $("btnRescanSan");
  btn.disabled = true;
  try {
    showToast("FC HBA / SCSI / Multipath skan edilir...");
    state.sanOverview = await api("/api/san/rescan", { method: "POST" });
    renderSanStorage();
    showToast(`Rescan tamamlandı: ${(state.sanOverview.luns || []).length} LUN tapıldı.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("sanMountForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveSanMount");
  const stEl = $("sanMountStatus");
  btn.disabled = true;
  stEl.classList.add("hidden");
  try {
    const payload = {
      name: $("sanName").value.trim(),
      devicePath: $("sanDevPath").value,
      fsType: $("sanFsType").value,
      formatIfNeeded: $("sanFormatChk").checked,
    };
    const lun = (state.sanOverview.luns || []).find((l) => l.devicePath === payload.devicePath);
    if (payload.formatIfNeeded && lun && !lun.fsType) {
      const typed = prompt(
        `DİQQƏT: ${payload.devicePath} (${formatBytes(lun.sizeBytes)}) formatlanacaq və üzərindəki bütün data silinəcək.

` +
        `Təsdiq üçün cihaz yolunu olduğu kimi yazın:
${payload.devicePath}`
      );
      if (typed === null) return;
      payload.confirmDevicePath = typed.trim();
    }
    const res = await api("/api/san/mount", { method: "POST", body: JSON.stringify(payload) });
    closeModal("sanMountModal");
    await refreshAll();
    showToast(`SAN "${res.name}" mount edildi (${res.mountPath})!`, "ok");
  } catch (err) {
    stEl.textContent = err.message;
    stEl.classList.remove("hidden");
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("btnAddRepoTab")?.addEventListener("click", openRepoModalWithDisks);
let _nasReturnContext = null;
window.openNasModal = (returnContext = null) => {
  _nasReturnContext = returnContext;
  $("nasStatus").classList.add("hidden");
  $("nasStatus").textContent = "";
  syncNasProtocolFields();
  $("nasModal").classList.remove("hidden");
};
function syncNasProtocolFields() {
  const isNfs = $("nasProtocol").value === "nfs";
  $("nasSmbCreds").classList.toggle("hidden", isNfs);
  $("nasShareLabel").textContent = isNfs ? "NFS Export Yolu (məs. /volume1/backups)" : "Paylaşım Adı (Share, məs. Backups)";
  $("nasSharePath").placeholder = isNfs ? "/volume1/backups" : "Backups";
}
$("nasProtocol")?.addEventListener("change", syncNasProtocolFields);
$("btnAddNasRepo")?.addEventListener("click", () => openNasModal(null));
$("btnAddNasList")?.addEventListener("click", () => openNasModal(null));
$("btnAddNasCloud")?.addEventListener("click", () => openNasModal(null));
$("btnNasInsideRepo")?.addEventListener("click", () => openNasModal("repo"));
$("btnNasInsideCloud")?.addEventListener("click", () => openNasModal("cloud"));
$("nasForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveNas");
  const stEl = $("nasStatus");
  btn.disabled = true;
  stEl.classList.add("hidden");
  try {
    const payload = {
      name: $("nasName").value.trim(),
      protocol: $("nasProtocol").value,
      host: $("nasHost").value.trim(),
      sharePath: $("nasSharePath").value.trim(),
      username: $("nasUser").value.trim() || null,
      password: $("nasPass").value || null,
      domain: $("nasDomain").value.trim() || null,
    };
    const created = await api("/api/nas-mounts", { method: "POST", body: JSON.stringify(payload) });
    closeModal("nasModal");
    $("nasPass").value = "";
    await refreshAll();
    if (_nasReturnContext === "repo") {
      if (!$("rName").value.trim()) $("rName").value = `Repo-${created.name}`;
      $("rPath").value = created.suggestedRepoPath;
      await openRepoModalWithDisks();
    } else if (_nasReturnContext === "cloud") {
      if (!$("cName").value.trim()) $("cName").value = `Copy-${created.name}`;
      $("cProvider").value = "local-copy";
      $("cDestPath").value = `${created.mountPath.replace(/[\\/]+$/, "")}/dxvault-copy`;
      populateCloudNasChips();
      updateCloudProviderFields();
    }
    showToast(`NAS "${created.name}" qoşuldu (${created.mountPath})!`, "ok");
  } catch (err) {
    stEl.textContent = err.message;
    stEl.classList.remove("hidden");
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

async function populateCloudNasChips() {
  const wrap = $("cloudNasChips");
  if (!wrap) return;
  const nasItems = (state.nasMounts || []).filter((n) => n.status === "Mounted");
  let disks = [];
  try { disks = await api("/api/storage/disks"); } catch {}
  const chips = [
    ...nasItems.map((n) => {
      const copyPath = `${n.mountPath.replace(/[\\/]+$/, "")}/dxvault-copy`;
      return `<button type="button" class="disk-chip" onclick="selectCloudCopyDest('Copy-${esc(n.name)}', '${esc(copyPath)}')"><strong>NAS: ${esc(n.name)}</strong> • ${formatBytes(n.freeBytes)} boş</button>`;
    }),
    ...disks
      .filter((d) => !nasItems.some((n) => n.mountPath.replace(/\/+$/, "") === d.name.replace(/\/+$/, "")))
      .map((d) => {
        const copyPath = d.suggestedRepoPath.replace(/dxvault-repo$/i, "dxvault-copy").replace(/DXVaultRepo$/, "DXVaultCopy");
        return `<button type="button" class="disk-chip" onclick="selectCloudCopyDest('Copy-${esc(d.name.replace(/[^A-Za-z0-9]/g, "") || "Disk")}', '${esc(copyPath)}')"><strong>${esc(d.name)}</strong> (${esc(d.label)}) • ${formatBytes(d.freeBytes)} boş</button>`;
      }),
  ];
  wrap.innerHTML = chips.join("") || `<span class="muted">Qoşulmuş NAS yoxdur — aşağıdan qoşun</span>`;
}
window.selectCloudCopyDest = (suggestedName, destPath) => {
  if (!$("cName").value.trim()) $("cName").value = suggestedName;
  $("cDestPath").value = destPath;
};

$("btnAddCloud").addEventListener("click", () => {
  if (state.repos.length === 0) {
    showToast("Əvvəlcə Repository yaradın.", "err");
    openRepoModalWithDisks();
    return;
  }
  populateCloudNasChips();
  updateCloudProviderFields();
  $("cloudModal").classList.remove("hidden");
});
function updateCloudProviderFields() {
  const p = $("cProvider").value;
  $("cFieldsLocal").classList.toggle("hidden", p !== "local-copy");
  $("cFieldsS3").classList.toggle("hidden", p !== "s3");
  $("cFieldsOAuth").classList.toggle("hidden", p !== "gdrive" && p !== "onedrive");
  $("cTenantWrap").classList.toggle("hidden", p !== "onedrive");
  $("cOAuthRedirectUri").textContent = `${location.origin}/api/cloud/oauth/callback`;
  $("cFolderLabel").textContent = p === "onedrive" ? "OneDrive Qovluq Yolu" : "Google Drive Folder ID (və ya root)";
  if (!$("cFolderId").value) $("cFolderId").value = p === "onedrive" ? "DXVaultRepo" : "root";
}
$("cProvider").addEventListener("change", updateCloudProviderFields);
$("btnOAuthConnect").addEventListener("click", async () => {
  const btn = $("btnOAuthConnect");
  btn.disabled = true;
  try {
    const provider = $("cProvider").value;
    const redirectUri = `${location.origin}/api/cloud/oauth/callback`;
    const res = await api("/api/cloud/oauth/start", {
      method: "POST",
      body: JSON.stringify({
        provider,
        clientId: $("cClientId").value.trim(),
        clientSecret: $("cClientSecret").value,
        tenantId: provider === "onedrive" ? $("cTenantId").value.trim() : null,
        redirectUri,
      }),
    });
    window.open(res.authUrl, "dxvault_oauth", "width=540,height=680");
    showToast("Açılan pəncərədə icazə verin; token avtomatik doldurulacaq.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
window.addEventListener("message", (ev) => {
  if (ev.origin !== location.origin || ev.data?.type !== "dxvault-oauth") return;
  if (ev.data.error) {
    showToast(`OAuth xətası: ${ev.data.error}`, "err");
    return;
  }
  if (ev.data.refreshToken) {
    $("cRefreshToken").value = ev.data.refreshToken;
    showToast("OAuth2 Refresh Token uğurla alındı! İndi Yadda saxla sıxın.", "ok");
  }
});
$("cloudForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveCloud");
  btn.disabled = true;
  try {
    const prov = $("cProvider").value;
    const payload = {
      name: $("cName").value.trim(),
      repositoryId: $("cRepoId").value,
      provider: prov,
      destPath: prov === "local-copy" ? $("cDestPath").value.trim() : null,
      endpoint: prov === "s3" ? $("cEndpoint").value.trim() : null,
      region: prov === "s3" ? $("cRegion").value.trim() : null,
      bucket: prov === "s3" ? $("cBucket").value.trim() : null,
      prefix: prov === "s3" ? $("cPrefix").value.trim() : null,
      accessKey: prov === "s3" ? $("cAccessKey").value.trim() : null,
      secretKey: prov === "s3" ? $("cSecretKey").value : null,
      objectLockMode: prov === "s3" ? ($("cObjectLockMode").value || null) : null,
      objectLockDays: prov === "s3" && $("cObjectLockMode").value ? (parseInt($("cObjectLockDays").value, 10) || 14) : 0,
      clientId: (prov === "gdrive" || prov === "onedrive") ? $("cClientId").value.trim() : null,
      clientSecret: (prov === "gdrive" || prov === "onedrive") ? $("cClientSecret").value : null,
      refreshToken: (prov === "gdrive" || prov === "onedrive") ? $("cRefreshToken").value : null,
      tenantId: prov === "onedrive" ? $("cTenantId").value.trim() : null,
      folderId: (prov === "gdrive" || prov === "onedrive") ? $("cFolderId").value.trim() : null,
    };
    await api("/api/cloud-targets", { method: "POST", body: JSON.stringify(payload) });
    closeModal("cloudModal");
    $("cName").value = "";
    await refreshAll();
    showToast("Bulud / 2-ci Disk hədəfi əlavə edildi.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("cloudPullForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnRunCloudPull");
  btn.disabled = true;
  try {
    showToast("Buluddan repository faylları endirilir...");
    const id = $("cpTargetId").value;
    const res = await api(`/api/cloud-targets/${id}/pull`, {
      method: "POST",
      body: JSON.stringify({ localDir: $("cpLocalDir").value.trim() }),
    });
    closeModal("cloudPullModal");
    showToast(`Endirmə tamamlandı: ${res.stats.files_uploaded} fayl -> ${res.localDir}`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("btnAddSchedule").addEventListener("click", () => openScheduleModal(null));
$("btnAddSchedule2").addEventListener("click", () => openScheduleModal(null));
$("sSourceKind").addEventListener("change", toggleScheduleSourceUI);
$("sAgentScope").addEventListener("change", toggleScheduleSourceUI);
$("sType").addEventListener("change", syncScheduleTimingUI);
if ($("sPeriodicFull")) $("sPeriodicFull").addEventListener("change", syncScheduleTimingUI);
$("sVmKey")?.addEventListener("change", updateScheduleValidationUI);
["sMode", "sIntervalHours", "sKeepLast", "sKeepDaily", "sKeepWeekly", "sKeepMonthly", "sKeepYearly", "sKeepWithin"].forEach((id) => {
  const el = $(id);
  if (el) el.addEventListener("input", updateScheduleValidationUI);
  if (el) el.addEventListener("change", updateScheduleValidationUI);
});

$("scheduleForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveSchedule");
  btn.disabled = true;
  try {
    const editId = $("sEditId").value.trim();
    const existing = editId ? state.schedules.find((s) => s.id === editId) : null;
    const sourceKind = $("sSourceKind").value;
    const isAgent = sourceKind === "agent";
    let targetId = "";
    let vmMoRef = null;
    let mode = $("sMode").value;
    let sourcePath = null;
    let useSnapshot = true;

    if (isAgent) {
      targetId = $("sAgentId").value;
      if (!targetId) throw new Error("Agent seçilməyib.");
      mode = $("sAgentScope").value;
      sourcePath = mode === "path" ? $("sSourcePath").value.trim() : null;
      useSnapshot = $("sUseSnapshot").checked;
    } else {
      const vmVal = $("sVmKey").value;
      if (!vmVal || !vmVal.includes("|")) throw new Error("VM seçilməyib.");
      [targetId, vmMoRef] = vmVal.split("|");
    }
    if (existing && existing.mode === "fileshare") {
      // never let the generic form turn a file share plan into a normal agent plan
      targetId = existing.targetId;
      mode = "fileshare";
      sourcePath = existing.sourcePath;
      vmMoRef = null;
    }

    const intOr = (val, def) => {
      const n = parseInt(val, 10);
      return Number.isNaN(n) ? def : n;
    };
    const payload = {
      name: $("sName").value.trim(),
      sourceKind,
      targetId,
      vmMoRef,
      repositoryId: $("sRepoId").value,
      mode,
      sourcePath,
      useSnapshot,
      autoCloudSync: $("sAutoCloudSync").checked,
      scheduleType: $("sType").value,
      intervalHours: intOr($("sIntervalHours").value, 6),
      rpoSeconds: intOr($("sRpoSeconds")?.value || "60", 60),
      transport: $("sTransport")?.value || "auto",
      runTimeLocal: $("sRunTime").value.trim() || "02:00",
      keepLast: intOr($("sKeepLast").value, 3),
      keepDaily: intOr($("sKeepDaily").value, 0),
      keepWeekly: intOr($("sKeepWeekly").value, 0),
      keepMonthly: intOr($("sKeepMonthly").value, 0),
      keepYearly: intOr($("sKeepYearly").value, 0),
      keepWithinDays: intOr($("sKeepWithin").value, 0),
      periodicFullMode: $("sPeriodicFull")?.value || "",
      periodicFullTimeLocal: $("sPeriodicFullTime")?.value.trim() || "20:00",
      enabled: existing ? existing.enabled : true,
    };
    if (editId) {
      await api(`/api/schedules/${editId}`, { method: "PUT", body: JSON.stringify(payload) });
    } else {
      await api("/api/schedules", { method: "POST", body: JSON.stringify(payload) });
    }
    closeModal("scheduleModal");
    $("sEditId").value = "";
    $("sName").value = "";
    switchTab("schedules");
    await refreshAll();
    showToast(editId ? "Backup planı yeniləndi!" : "Backup planı yaradıldı!", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});
$("btnCloseModal").addEventListener("click", () => closeModal("targetModal"));
$("btnCancelModal").addEventListener("click", () => closeModal("targetModal"));
$("btnCloseVmModal").addEventListener("click", () => closeModal("vmModal"));
$("btnLoadRepoBackups").addEventListener("click", loadRepoBackups);
$("restoreRepoSelect").addEventListener("change", loadRepoBackups);

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

["vmTargetFilter", "vmPowerFilter", "vmCbtFilter"].forEach((id) =>
  $(id).addEventListener("change", refreshVms)
);
$("vmGroupMode").addEventListener("change", renderVms);
$("btnToggleVmGroups").addEventListener("click", () => {
  const mode = $("vmGroupMode").value;
  if (mode === "flat") return;
  const hostMap = buildHostLookup();
  const keys = new Set(
    state.vms.map((vm) => {
      const hostName = hostMap.get(`${vm.targetId}|${vm.hostMoRef}`) || "Host təyin olunmayıb";
      return mode === "host" ? `${vm.targetName} → ${hostName}` : vm.targetName;
    })
  );
  const allCollapsed = [...keys].every((k) => window._collapsedVmGroups.has(k));
  if (allCollapsed) window._collapsedVmGroups.clear();
  else keys.forEach((k) => window._collapsedVmGroups.add(k));
  renderVms();
});
$("vmSearch").addEventListener("input", () => {
  clearTimeout(window._searchT);
  window._searchT = setTimeout(refreshVms, 200);
});

const initialTab = location.hash.replace("#", "") || localStorage.getItem("dxvault_tab") || "overview";
switchTab(initialTab);
window.addEventListener("hashchange", () => {
  const h = location.hash.replace("#", "");
  if (h) switchTab(h);
});

function setChk(id, ok) {
  const el = $(id);
  el.classList.toggle("badge-ok", !!ok);
  el.classList.toggle("badge-muted", !ok);
}

function renderSecurity() {
  const sec = state.security;
  if (!sec) return;
  $("secScoreVal").textContent = `${sec.securityScore} / 100`;
  $("secScoreBar").style.width = `${sec.securityScore}%`;
  $("secImmutableCount").textContent = sec.immutableBackupsCount;
  $("secEntropyCount").textContent = sec.entropyAlertsCount;

  const pill = $("navAlertsCount");
  const alertCnt = sec.entropyAlertsCount > 0 ? sec.entropyAlertsCount : (sec.events?.length || 0);
  pill.textContent = sec.entropyAlertsCount > 0 ? `${sec.entropyAlertsCount}!` : alertCnt;
  pill.classList.toggle("alert", sec.entropyAlertsCount > 0);

  setChk("secChkRepo", sec.encryptedReposCount > 0);
  setChk("secChkAuth", sec.authConfigured);
  setChk("secChk2fa", sec.totpEnabled);
  setChk("secChkCloud", sec.cloudTargetsCount > 0);
  setChk("secChkLock", sec.immutableBackupsCount > 0 || sec.destructiveLockEnabled);

  const badge = $("secAuthStatusBadge");
  if (sec.authConfigured) {
    badge.className = "badge badge-ok";
    badge.textContent = sec.totpEnabled ? "Admin + 2FA Aktiv" : "Admin Aktiv";
    $("secSetupForm").classList.add("hidden");
    $("secAuthConfiguredInfo").classList.remove("hidden");
    $("secAuthActionsWrap").classList.remove("hidden");
    $("suCurTotpWrap").classList.toggle("hidden", !sec.totpEnabled);
    $("suCurTotp").required = !!sec.totpEnabled;
    $("suTotp").checked = !!sec.totpEnabled;
    $("suDestructiveLock").checked = !!sec.destructiveLockEnabled;
    $("secAuthConfiguredInfo").innerHTML = `
      <div>İstifadəçi: <strong>${esc(state.authStatus.username || "admin")}</strong></div>
      <div>2FA (TOTP): <strong>${sec.totpEnabled ? "Aktiv" : "Deaktiv"}</strong></div>
      <div>Destruktiv Əməliyyat Kilidi: <strong>${sec.destructiveLockEnabled ? "Aktiv (silmə üçün təsdiq tələb olunur)" : "Deaktiv"}</strong></div>
    `;
  } else {
    badge.className = "badge badge-warn";
    badge.textContent = "Açıq Konsol (Quraşdırılmayıb)";
    $("secSetupForm").classList.remove("hidden");
    $("secAuthConfiguredInfo").classList.add("hidden");
    $("secAuthActionsWrap").classList.add("hidden");
    $("secUpdateForm").classList.add("hidden");
  }

  const events = sec.events || [];
  $("secEventsEmpty").classList.toggle("hidden", events.length > 0);
  $("secEventsBody").innerHTML = events.map((ev) => {
    const sevCls = ev.severity === "CRITICAL" ? "badge-err" : ev.severity === "WARN" ? "badge-warn" : "badge-ok";
    const ref = [ev.vmName, ev.backupId].filter(Boolean).join(" / ") || "-";
    return `
      <tr>
        <td>${formatTime(ev.createdUtc)}</td>
        <td><span class="badge ${sevCls}">${esc(ev.severity)}</span></td>
        <td><code>${esc(ev.category)}</code></td>
        <td>${esc(ref)}</td>
        <td>${esc(ev.message)}</td>
      </tr>
    `;
  }).join("");
}

async function refreshSecurity() {
  const [sec, mail, users] = await Promise.all([
    api("/api/security/overview"),
    api("/api/alerts/mail"),
    api("/api/users").catch(() => []),
  ]);
  state.security = sec;
  state.mailSettings = mail;
  state.users = users || [];
  renderSecurity();
  renderMailSettings();
  renderUsers();
}

function renderUsers() {
  const role = state.authStatus?.role || "Admin";
  $("rbacRoleLabel").textContent = `Aktiv Rol: ${role}`;
  const isAdmin = role === "Admin";
  $("userAddForm").classList.toggle("hidden", !isAdmin);

  const body = $("usersBody");
  body.innerHTML = (state.users || []).map((u) => {
    const roleCls = u.role === "Admin" ? "badge-ok" : u.role === "Operator" ? "badge-warn" : "badge-muted";
    const delBtn = isAdmin
      ? `<button class="btn btn-danger btn-sm" onclick="deleteAppUser('${esc(u.id)}', '${esc(u.username)}')">Sil</button>`
      : "-";
    return `
      <tr>
        <td><strong>${esc(u.username)}</strong></td>
        <td><span class="badge ${roleCls}">${esc(u.role)}</span></td>
        <td>${u.totpEnabled ? '<span class="badge badge-ok">2FA</span>' : '<span class="badge badge-muted">Yoxdur</span>'}</td>
        <td>${formatTime(u.createdUtc)}</td>
        <td class="right">${delBtn}</td>
      </tr>
    `;
  }).join("");
}

window.deleteAppUser = async (id, name) => {
  if (!confirm(`İstifadəçi "${name}" silinsin?`)) return;
  try {
    await api(`/api/users/${id}`, { method: "DELETE" });
    await refreshSecurity();
    showToast(`İstifadəçi "${name}" silindi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

$("userAddForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnAddUser");
  btn.disabled = true;
  try {
    const res = await api("/api/users", {
      method: "POST",
      body: JSON.stringify({
        username: $("uName").value.trim(),
        password: $("uPass").value,
        role: $("uRole").value,
        enableTotp: $("uTotp").checked,
        destructiveLock: true,
      }),
    });
    $("uName").value = "";
    $("uPass").value = "";
    if (res.totpSecret) {
      $("secTotpQr").innerHTML = res.qrSvg || "";
      $("secTotpSecretOut").textContent = res.totpSecret;
      $("secTotpUriOut").textContent = res.otpAuthUri || "";
      $("secTotpReveal").classList.remove("hidden");
    }
    await refreshSecurity();
    showToast(`İstifadəçi "${res.user.username}" (${res.user.role}) yaradıldı.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("btnExportAuditCsv").addEventListener("click", () => window.open("/api/security/events/export?format=csv", "_blank"));
$("btnExportAuditJson").addEventListener("click", () => window.open("/api/security/events/export?format=json", "_blank"));

function renderMailSettings() {
  const m = state.mailSettings;
  if (!m) return;
  $("mEnabled").checked = !!m.enabled;
  $("mHost").value = m.smtpHost || "";
  $("mPort").value = m.smtpPort || 587;
  $("mSsl").checked = m.useSsl !== false;
  $("mUser").value = m.username || "";
  $("mPass").value = "";
  $("mPwdHint").textContent = m.hasPassword ? "(dəyişməmək üçün boş buraxın)" : "";
  $("mFrom").value = m.fromEmail || "";
  $("mTo").value = m.toEmails || "";
  $("mOnFail").checked = m.notifyOnBackupFail !== false;
  $("mOnSec").checked = m.notifyOnSecurity !== false;

  const badge = $("mStatusBadge");
  badge.className = m.enabled ? "badge badge-ok" : "badge badge-muted";
  badge.textContent = m.enabled ? "Aktiv" : "Deaktiv";

  const st = $("mLastStatus");
  if (m.lastError) {
    st.textContent = `Son xəta: ${m.lastError}`;
    st.style.color = "var(--err-text)";
  } else if (m.lastSentUtc) {
    st.textContent = `Son mail: ${formatTime(m.lastSentUtc)}`;
    st.style.color = "var(--ok-text)";
  } else {
    st.textContent = "";
    st.style.color = "";
  }
}

function readMailFormPayload() {
  return {
    enabled: $("mEnabled").checked,
    smtpHost: $("mHost").value.trim(),
    smtpPort: parseInt($("mPort").value, 10) || 587,
    useSsl: $("mSsl").checked,
    username: $("mUser").value.trim(),
    password: $("mPass").value || null,
    fromEmail: $("mFrom").value.trim(),
    toEmails: $("mTo").value.trim(),
    notifyOnBackupFail: $("mOnFail").checked,
    notifyOnSecurity: $("mOnSec").checked,
  };
}

$("mailSettingsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveMail");
  btn.disabled = true;
  try {
    state.mailSettings = await api("/api/alerts/mail", {
      method: "PUT",
      body: JSON.stringify(readMailFormPayload()),
    });
    renderMailSettings();
    showToast("Mail alert ayarları yadda saxlandı.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("btnTestMail").addEventListener("click", async () => {
  const btn = $("btnTestMail");
  btn.disabled = true;
  try {
    showToast("Test mail göndərilir...");
    const res = await api("/api/alerts/mail/test", {
      method: "POST",
      body: JSON.stringify(readMailFormPayload()),
    });
    await refreshSecurity();
    showToast(res.message || "Test mail göndərildi!", "ok");
  } catch (err) {
    await refreshSecurity().catch(() => {});
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

function showLoginGate() {
  $("lTotpWrap").classList.toggle("hidden", !state.authStatus.totpEnabled);
  $("lTotpCode").required = !!state.authStatus.totpEnabled;
  $("loginError").classList.add("hidden");
  $("loginOverlay").classList.remove("hidden");
}

$("btnRefreshSecurity").addEventListener("click", () => refreshSecurity().catch((e) => showToast(e.message, "err")));
$("btnClearSecEvents").addEventListener("click", async () => {
  if (!confirm("Bütün təhlükəsizlik hadisələri təmizlənsin?")) return;
  try {
    await api("/api/security/events", { method: "DELETE" });
    await refreshSecurity();
    showToast("Təhlükəsizlik jurnalı təmizləndi.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
});

$("secSetupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSetupAuth");
  btn.disabled = true;
  try {
    const res = await api("/api/auth/setup", {
      method: "POST",
      body: JSON.stringify({
        username: $("secUser").value.trim(),
        password: $("secPass").value,
        enableTotp: $("secTotp").checked,
        destructiveLock: $("secDestructiveLock").checked,
      }),
    });
    state.authStatus = res.status;
    $("btnLogout").classList.remove("hidden");
    $("secPass").value = "";
    if (res.totpSecret) {
      $("secTotpQr").innerHTML = res.qrSvg || "";
      $("secTotpSecretOut").textContent = res.totpSecret;
      $("secTotpUriOut").textContent = res.otpAuthUri || "";
      $("secTotpReveal").classList.remove("hidden");
    }
    await refreshSecurity();
    showToast("Konsol təhlükəsizliyi aktiv edildi!", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("btnToggleAuthUpdate").addEventListener("click", () => $("secUpdateForm").classList.toggle("hidden"));
$("btnCancelAuthUpdate").addEventListener("click", () => $("secUpdateForm").classList.add("hidden"));
$("secUpdateForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnSaveAuthUpdate");
  btn.disabled = true;
  try {
    const res = await api("/api/auth/credentials", {
      method: "PUT",
      body: JSON.stringify({
        currentPassword: $("suCurPass").value,
        currentTotpCode: $("suCurTotp").value.trim() || null,
        newPassword: $("suNewPass").value || null,
        enableTotp: $("suTotp").checked,
        rotateTotpSecret: $("suRotateTotp").checked,
        destructiveLock: $("suDestructiveLock").checked,
      }),
    });
    state.authStatus = res.status;
    $("suCurPass").value = "";
    $("suCurTotp").value = "";
    $("suNewPass").value = "";
    $("suRotateTotp").checked = false;
    $("secUpdateForm").classList.add("hidden");
    if (res.totpSecret) {
      $("secTotpQr").innerHTML = res.qrSvg || "";
      $("secTotpSecretOut").textContent = res.totpSecret;
      $("secTotpUriOut").textContent = res.otpAuthUri || "";
      $("secTotpReveal").classList.remove("hidden");
    }
    await refreshSecurity();
    showToast("Admin şifrə və 2FA ayarları yeniləndi!", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnLogin");
  btn.disabled = true;
  $("loginError").classList.add("hidden");
  try {
    const st = await api("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: $("lUser").value.trim(),
        password: $("lPass").value,
        totpCode: $("lTotpCode").value.trim() || null,
      }),
    });
    state.authStatus = st;
    $("loginOverlay").classList.add("hidden");
    $("lPass").value = "";
    $("lTotpCode").value = "";
    $("btnLogout").classList.remove("hidden");
    await refreshAll();
  } catch (err) {
    $("loginError").textContent = err.message;
    $("loginError").classList.remove("hidden");
  } finally {
    btn.disabled = false;
  }
});

$("btnLogout").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  state.authStatus.authenticated = false;
  showLoginGate();
});

async function initConsole() {
  const [st, health] = await Promise.all([
    api("/api/auth/status"),
    api("/api/health").catch(() => ({ platform: "windows" })),
  ]);
  state.serverPlatform = health?.platform || "windows";
  state.authStatus = st;
  $("btnLogout").classList.toggle("hidden", !st.authConfigured);
  if (!st.authConfigured) {
    showSetupGate();
    return;
  }
  if (!st.authenticated) {
    showLoginGate();
    return;
  }
  await refreshAll();
}

function showSetupGate() {
  $("setupCodeWrapIn").classList.toggle("hidden", !state.authStatus?.setupCodeRequired);
  $("setupCodeIn").required = !!state.authStatus?.setupCodeRequired;
  $("setupError").classList.add("hidden");
  $("setupForm").classList.remove("hidden");
  $("setupTotp").classList.add("hidden");
  $("setupOverlay").classList.remove("hidden");
}

$("setupForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = $("setupError");
  err.classList.add("hidden");
  if ($("setupPassIn").value !== $("setupPass2In").value) {
    err.textContent = "Şifrələr eyni deyil.";
    err.classList.remove("hidden");
    return;
  }
  const btn = $("btnSetupSubmit");
  btn.disabled = true;
  try {
    const res = await api("/api/auth/setup", {
      method: "POST",
      body: JSON.stringify({
        username: $("setupUserIn").value.trim(),
        password: $("setupPassIn").value,
        enableTotp: $("setupTotpChk").checked,
        destructiveLock: $("setupLockIn").checked,
        setupCode: $("setupCodeIn").value.trim() || null,
      }),
    });
    state.authStatus = res.status;
    $("setupPassIn").value = "";
    $("setupPass2In").value = "";
    $("btnLogout").classList.remove("hidden");
    if (res.totpSecret) {
      $("setupTotpQr").innerHTML = res.qrSvg || "";
      $("setupTotpSecret").textContent = res.totpSecret;
      $("setupForm").classList.add("hidden");
      $("setupTotp").classList.remove("hidden");
      return;
    }
    $("setupOverlay").classList.add("hidden");
    await refreshAll();
  } catch (ex) {
    err.textContent = ex.message;
    err.classList.remove("hidden");
  } finally {
    btn.disabled = false;
  }
});

$("btnSetupDone").addEventListener("click", async () => {
  $("setupOverlay").classList.add("hidden");
  await refreshAll();
});

function applyTheme(theme) {
  const t = theme === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = t;
  localStorage.setItem("dxvault_theme", t);
  const isLight = t === "light";
  $("themeIconSun").classList.toggle("hidden", isLight);
  $("themeIconMoon").classList.toggle("hidden", !isLight);
  $("themeLabel").textContent = isLight ? "Qaranlıq" : "İşıqlı";
}

$("btnThemeToggle").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  applyTheme(next);
});

applyTheme(document.documentElement.dataset.theme || localStorage.getItem("dxvault_theme") || "dark");

// === FLR, Live Mount & DB PITR Handlers ===
let flrContext = { repoId: "", backupId: "" };

function copyMountText(text, label) {
  if (navigator.clipboard?.writeText) {
    navigator.clipboard.writeText(text).then(() => showToast(`${label} kopyalandı.`, "ok")).catch(() => prompt(label, text));
  } else {
    prompt(label, text);
  }
}
window.copyMountText = copyMountText;

function liveMountCmdHint(m) {
  const nbdUri = m.nbdUrl || "";
  const hp = nbdUri.replace(/^nbd:\/\//, "");
  const [host, port] = hp.split(":");
  const fmt = m.diskFormat || "";
  if (fmt === "stream-vmdk" || fmt === "kvm-qcow2" || fmt === "hyperv-vhdx") {
    const qfmt = fmt === "stream-vmdk" ? "vmdk" : fmt === "kvm-qcow2" ? "qcow2" : "vhdx";
    return `qemu-nbd -r -f ${qfmt} -c /dev/nbd0 "${nbdUri}"`;
  }
  return `sudo modprobe nbd max_part=16 && sudo nbd-client ${host || "127.0.0.1"} ${port || "10809"} /dev/nbd0 -N ""`;
}

function renderLiveMounts() {
  const card = $("liveMountsCard");
  const body = $("liveMountsBody");
  card.classList.toggle("hidden", state.liveMounts.length === 0);
  body.innerHTML = state.liveMounts.map((m) => {
    const fmt = m.diskFormat || "disk";
    const sizeTxt = m.sizeBytes ? ` · ${formatBytes(m.sizeBytes)}` : "";
    if (m.mode === "esxi") {
      const pwrBadge = m.poweredOn
        ? `<span class="badge badge-ok">Powered On</span>`
        : `<span class="badge badge-muted">Registered (Off)</span>`;
      return `
        <tr>
          <td>
            <div class="cell-title">${esc(m.vmName || m.backupId)} ${pwrBadge}</div>
            <div class="cell-sub" style="max-width:none">Backup: <code>${esc(m.backupId)}</code> · ${esc(fmt)}${esc(sizeTxt)}</div>
          </td>
          <td>
            <div class="cell-title"><span class="badge badge-ok">ESXi vPower NFS</span> ${esc(m.hostName || m.targetName || "-")}</div>
            <div class="cell-sub" style="max-width:none">Datastore: <code>${esc(m.datastoreName || "-")}</code> · MoRef: <code>${esc(m.vmMoRef || "-")}</code></div>
          </td>
          <td>
            <code>${esc(m.nbdUrl)}</code>
            <div class="cell-sub" style="max-width:none">Bütün dəyişikliklər müvəqqəti CoW qatına yazılır; Dayandır ESXi-dən tam təmizləyir</div>
          </td>
          <td class="nowrap">${formatTime(m.startedUtc)}</td>
          <td class="right"><button class="btn btn-danger btn-sm" onclick="stopLiveMount('${esc(m.mountId)}')">Dayandır &amp; ESXi-dən Sil</button></td>
        </tr>
      `;
    }

    const fullHttp = `${window.location.origin}${m.httpUrl}`;
    const dlHttp = `${m.httpUrl}?download=1`;
    const scopeBadge = m.exposeLan
      ? `<span class="badge badge-warn">Şəbəkə (0.0.0.0)</span>`
      : `<span class="badge badge-muted">Lokal (127.0.0.1)</span>`;
    const cmd = liveMountCmdHint(m);
    return `
      <tr>
        <td>
          <div class="cell-title"><code>${esc(m.backupId)}</code> · Disk #${m.diskIndex}</div>
          <div class="cell-sub" style="max-width:none"><span class="badge badge-muted">${esc(fmt)}</span>${esc(sizeTxt)}</div>
        </td>
        <td>
          <div class="action-row" style="justify-content:flex-start">
            <a class="btn btn-secondary btn-sm" href="${esc(dlHttp)}" download="${esc(m.fileName || "disk.img")}">Endir (${esc(m.fileName || "disk")})</a>
            <button type="button" class="btn btn-secondary btn-sm" onclick="copyMountText('${esc(fullHttp)}', 'HTTP Range URL')">URL Kopyala</button>
          </div>
          <div class="cell-sub" style="max-width:340px" title="${esc(fullHttp)}">${esc(m.httpUrl)}</div>
        </td>
        <td>
          <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
            <code>${esc(m.nbdUrl)}</code>
            ${scopeBadge}
            <button type="button" class="btn btn-secondary btn-sm" onclick="copyMountText('${esc(cmd)}', 'Mount əmri')">Əmr Kopyala</button>
          </div>
          <div class="cell-sub" style="max-width:440px" title="${esc(cmd)}">${esc(cmd)}</div>
        </td>
        <td class="nowrap">${formatTime(m.startedUtc)}</td>
        <td class="right"><button class="btn btn-danger btn-sm" onclick="stopLiveMount('${esc(m.mountId)}')">Dayandır</button></td>
      </tr>
    `;
  }).join("");
}

let flrSelectedPaths = new Set();

function updateFlrSelectionUi() {
  const count = flrSelectedPaths.size;
  if ($("flrSelCount")) $("flrSelCount").textContent = String(count);
  if ($("btnFlrRestoreAgent")) {
    $("btnFlrRestoreAgent").disabled = count === 0 || state.agents.length === 0;
  }
}

async function loadFlrEntries() {
  const body = $("flrEntriesBody");
  body.innerHTML = `<tr><td colspan="5" class="muted">Yüklənir...</td></tr>`;
  if ($("flrSelectAll")) $("flrSelectAll").checked = false;
  try {
    const diskIndex = $("flrDiskSelect")?.value || "0";
    const prefix = $("flrPrefix").value.trim();
    const q = new URLSearchParams({ diskIndex, limit: "300" });
    if (prefix) q.set("prefix", prefix);
    const res = await api(`/api/repositories/${flrContext.repoId}/backups/${flrContext.backupId}/flr?${q}`);
    const list = res.entries || [];
    $("flrInfo").textContent = `Backup: ${flrContext.backupId} | Disk #${diskIndex} | Format: ${res.source_kind} | Elementlər: ${list.length}`;
    if (list.length === 0) {
      body.innerHTML = `<tr><td colspan="5" class="muted">Fayl və ya bölmə tapılmadı.</td></tr>`;
      return;
    }
    body.innerHTML = list.map((e) => {
      const dlUrl = `/api/repositories/${encodeURIComponent(flrContext.repoId)}/backups/${encodeURIComponent(flrContext.backupId)}/flr/download?diskIndex=${encodeURIComponent(diskIndex)}&path=${encodeURIComponent(e.path)}`;
      const btn = e.is_dir
        ? `<span class="muted">Qovluq (tam seçilə bilər)</span>`
        : `<a class="btn btn-primary btn-sm" href="${dlUrl}" download>Yüklə</a>`;
      const isPart = e.kind === "partition";
      const checked = flrSelectedPaths.has(e.path) ? "checked" : "";
      const chk = isPart
        ? `<input type="checkbox" disabled title="Bölmə daxilindəki fayl/qovluqları seçin" />`
        : `<input type="checkbox" class="flr-chk" data-path="${esc(e.path)}" ${checked} />`;
      return `<tr><td>${chk}</td><td><span class="badge badge-muted">${esc(e.kind)}</span></td><td><code>${esc(e.path)}</code></td><td>${formatBytes(e.size)}</td><td class="right">${btn}</td></tr>`;
    }).join("");
    body.querySelectorAll(".flr-chk").forEach((el) => {
      el.addEventListener("change", () => {
        const p = el.dataset.path;
        if (!p) return;
        if (el.checked) flrSelectedPaths.add(p);
        else flrSelectedPaths.delete(p);
        updateFlrSelectionUi();
      });
    });
    updateFlrSelectionUi();
  } catch (err) {
    body.innerHTML = `<tr><td colspan="5" style="color:var(--err-text);">${esc(err.message)}</td></tr>`;
  }
}

window.openFlrModal = async (backupId, vmName, preselectAgentId = null) => {
  const repoId = $("restoreRepoSelect").value || (state.repos[0]?.id || "");
  flrContext = { repoId, backupId, vmName };
  flrSelectedPaths = new Set();
  $("flrPrefix").value = "";
  $("flrInfo").textContent = `VM: ${vmName} | Backup: ${backupId}`;

  const manifest = state.repoBackups.find((b) => b.backup_id === backupId);
  const disks = manifest?.disks || [];
  $("flrDiskSelect").innerHTML = disks.length > 0
    ? disks.map((d, idx) => `<option value="${idx}">Disk #${idx}: ${esc(d.label || d.file_name || `Volume ${idx}`)}</option>`).join("")
    : `<option value="0">Disk #0</option>`;
  $("flrDiskSelect").onchange = () => {
    flrSelectedPaths = new Set();
    updateFlrSelectionUi();
    loadFlrEntries();
  };

  const agentSel = $("flrAgentId");
  const outInput = $("flrOutDir");
  const agentBox = $("flrAgentRestoreBox");
  if (state.agents.length > 0) {
    agentBox.classList.remove("hidden");
    agentSel.innerHTML = state.agents
      .map((a) => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.baseUrl)})</option>`)
      .join("");
    const preferred = (preselectAgentId && state.agents.find((a) => a.id === preselectAgentId))
      || state.agents.find((a) => a.name === vmName || a.hostname === vmName)
      || state.agents[0];
    if (preferred) agentSel.value = preferred.id;
    const syncOutDir = () => {
      const a = state.agents.find((x) => x.id === agentSel.value) || preferred;
      outInput.value = defaultAgentRestorePath(a, backupId);
    };
    agentSel.onchange = syncOutDir;
    syncOutDir();
  } else {
    agentBox.classList.add("hidden");
  }

  updateFlrSelectionUi();
  $("flrModal").classList.remove("hidden");
  await loadFlrEntries();
};
$("btnFlrSearch").addEventListener("click", loadFlrEntries);
$("flrSelectAll")?.addEventListener("change", (e) => {
  const on = Boolean(e.target.checked);
  $("flrEntriesBody").querySelectorAll(".flr-chk").forEach((el) => {
    el.checked = on;
    const p = el.dataset.path;
    if (!p) return;
    if (on) flrSelectedPaths.add(p);
    else flrSelectedPaths.delete(p);
  });
  updateFlrSelectionUi();
});
$("btnFlrRestoreAgent")?.addEventListener("click", async () => {
  const paths = [...flrSelectedPaths];
  if (paths.length === 0) {
    showToast("Ən azı bir fayl və ya qovluq seçin.", "err");
    return;
  }
  const agentId = $("flrAgentId").value;
  const outDir = $("flrOutDir").value.trim();
  if (!agentId || !outDir) {
    showToast("Hədəf Agent və qovluq yolu vacibdir.", "err");
    return;
  }
  const diskIndex = Number($("flrDiskSelect")?.value || "0");
  const btn = $("btnFlrRestoreAgent");
  btn.disabled = true;
  try {
    await api(`/api/agents/${agentId}/restore/start`, {
      method: "POST",
      body: JSON.stringify({
        repositoryId: flrContext.repoId,
        backupId: flrContext.backupId,
        outDir,
        diskIndex,
        paths,
      }),
    });
    closeModal("flrModal");
    switchTab("jobs");
    await refreshAll();
    scheduleJobPollIfRunning();
    showToast(`${paths.length} seçilmiş element Agent-ə restore edilir!`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    updateFlrSelectionUi();
  }
});

async function loadLiveMountTargetResources() {
  const targetId = $("lmTargetId")?.value;
  if (!targetId) return;
  $("lmHost").innerHTML = `<option value="">Yüklənir...</option>`;
  $("lmNetwork").innerHTML = `<option value="">Yüklənir...</option>`;
  try {
    const res = await api(`/api/targets/${targetId}/resources`);
    const hosts = res.hosts || [];
    $("lmHost").innerHTML = hosts.length > 0
      ? (hosts.length > 1 ? `<option value="">Avtomatik (ilk qoşulu host)</option>` : "") +
        hosts.map((h) => `<option value="${esc(h)}">${esc(h)}</option>`).join("")
      : `<option value="">Avtomatik</option>`;
    const nets = res.networks || [];
    $("lmNetwork").innerHTML = `<option value="">(Şəbəkə əlavə etmə)</option>` +
      nets.map((n) => `<option value="${esc(n)}">${esc(n)}</option>`).join("");
  } catch (err) {
    $("lmHost").innerHTML = `<option value="">Xəta</option>`;
    showToast(err.message, "err");
  }
}

function syncLiveMountUiState() {
  const mode = $("lmMode")?.value || "esxi";
  const fmt = $("liveMountModal").dataset.diskFormat || "disk";
  const selId = $("lmBackupId").value;
  const vmName = $("lmVmName").value;
  $("lmEsxiWrap")?.classList.toggle("hidden", mode !== "esxi");
  $("lmNbdWrap")?.classList.toggle("hidden", mode !== "nbd");
  $("btnStartLiveMount").textContent = mode === "esxi" ? "ESXi-də Instant Mount Başlat" : "NBD / HTTP Mount Başlat";

  const isArchive = fmt === "agent-tar" || fmt === "agent-system" || fmt === "proxmox-lxc" || fmt.startsWith("db-");
  const isRaw = fmt === "raw-cbt" || fmt === "raw-ssh" || fmt === "agent-raw" || fmt === "aws-ebs-raw";
  const warnEl = $("lmWarnBox");
  const flrBtn = $("btnLmSwitchFlr");
  const startBtn = $("btnStartLiveMount");

  if (isArchive) {
    warnEl.textContent = `Bu backup (${fmt}) blok disk deyil, fayl/arxiv formatındadır. Faylları çıxarmaq üçün 'Fayllar (FLR)' istifadə edin.`;
    warnEl.classList.remove("hidden");
    flrBtn.classList.remove("hidden");
    flrBtn.onclick = () => { closeModal("liveMountModal"); openFlrModal(selId, vmName); };
    startBtn.disabled = true;
  } else if (mode === "esxi" && !isRaw) {
    warnEl.textContent = `Qeyd: ESXi Instant vPower NFS Mount yalnız 'raw-cbt' / 'raw-ssh' blok backup-ları dəstəkləyir (seçilmiş backup: ${fmt}). Bu backup üçün 'ESXi-yə Restore' istifadə edin.`;
    warnEl.classList.remove("hidden");
    flrBtn.classList.add("hidden");
    startBtn.disabled = true;
  } else if (mode === "esxi" && $("lmTargetId").options.length === 0) {
    warnEl.textContent = "ESXi Instant Mount üçün əvvəlcə VMware vCenter / ESXi target əlavə edin.";
    warnEl.classList.remove("hidden");
    flrBtn.classList.add("hidden");
    startBtn.disabled = true;
  } else {
    warnEl.classList.add("hidden");
    flrBtn.classList.add("hidden");
    startBtn.disabled = false;
  }
}

$("lmMode")?.addEventListener("change", syncLiveMountUiState);
$("lmTargetId")?.addEventListener("change", loadLiveMountTargetResources);

window.startLiveMount = async (backupId) => {
  const repositoryId = $("restoreRepoSelect").value;
  const b = state.repoBackups.find((x) => x.backup_id === backupId);
  const vmName = b?.vm_name || backupId;
  $("lmRepoId").value = repositoryId;
  $("lmVmName").value = vmName;
  $("lmVmNameInput").value = `${vmName}-live`;

  const vmwareTargets = state.targets.filter((t) => !["ProxmoxVE", "AzureRM", "AWS-EC2", "KVM-Libvirt", "Hyper-V"].includes(t.apiType));
  $("lmTargetId").innerHTML = vmwareTargets.map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.endpoint)})</option>`).join("");
  $("lmMode").value = vmwareTargets.length > 0 ? "esxi" : "nbd";

  const applySelection = (selId) => {
    const man = state.repoBackups.find((x) => x.backup_id === selId) || b;
    $("lmBackupId").value = selId;
    const fmt = man?.disk_format || "disk";
    $("liveMountModal").dataset.diskFormat = fmt;
    $("lmInfo").textContent = `VM: ${vmName} · Format: ${fmt}`;
    const disks = man?.disks || [];
    $("lmDiskIndex").innerHTML = disks.length > 0
      ? disks.map((d, idx) => `<option value="${idx}">Disk #${idx} — ${esc(d.label || d.file_name || "Disk")} (${formatBytes(d.capacity_bytes || d.stream_bytes)})</option>`).join("")
      : `<option value="0">Disk #0</option>`;
    syncLiveMountUiState();
  };

  populateRestorePointSelect($("lmBackupSelect"), backupId, vmName, applySelection);
  applySelection($("lmBackupSelect").value || backupId);
  $("lmStatus")?.classList.add("hidden");
  $("liveMountModal").classList.remove("hidden");
  if (vmwareTargets.length > 0) {
    await loadLiveMountTargetResources();
  }
};

$("liveMountForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnStartLiveMount");
  const mode = $("lmMode").value || "esxi";
  const stEl = $("lmStatus");
  stEl?.classList.add("hidden");
  btn.disabled = true;
  try {
    showToast(mode === "esxi"
      ? "vPower NFS hazırlanır və ESXi-yə mount edilir..."
      : "Instant Live Mount açılır (NBD + HTTP Range)...");
    const m = await api("/api/live-mounts/start", {
      method: "POST",
      body: JSON.stringify({
        mode,
        repositoryId: $("lmRepoId").value,
        backupId: $("lmBackupId").value,
        diskIndex: parseInt($("lmDiskIndex").value, 10) || 0,
        exposeLan: $("lmExposeLan").checked,
        targetId: $("lmTargetId").value || null,
        hostName: $("lmHost").value || null,
        vmName: $("lmVmNameInput").value.trim() || null,
        networkName: $("lmNetwork").value || null,
        numCpus: parseInt($("lmCpus").value, 10) || 2,
        memoryMb: parseInt($("lmMem").value, 10) || 4096,
        powerOn: $("lmPowerOn").checked,
        nfsServerIp: $("lmNfsIp").value.trim() || null,
      }),
    });
    state.liveMounts = await api("/api/live-mounts");
    renderLiveMounts();
    closeModal("liveMountModal");
    showToast(m.mode === "esxi"
      ? `ESXi-yə Instant Mount edildi: ${m.vmName} (${m.datastoreName})`
      : `Live Mount hazırdır: ${m.nbdUrl}`, "ok");
  } catch (err) {
    if (stEl) {
      stEl.textContent = `Live Mount xətası: ${err.message}`;
      stEl.classList.remove("hidden");
    }
    showToast(err.message.split("\n")[0], "err");
  } finally {
    btn.disabled = false;
  }
});

window.stopLiveMount = async (mountId) => {
  try {
    showToast("Live Mount dayandırılır və ESXi-dən təmizlənir...");
    await api(`/api/live-mounts/${mountId}/stop`, { method: "POST" });
    state.liveMounts = await api("/api/live-mounts");
    renderLiveMounts();
    showToast("Live Mount dayandırıldı və təmizləndi.", "ok");
  } catch (err) {
    showToast(err.message, "err");
  }
};

window.openPitrModal = (idx) => {
  const a = state.agents[idx];
  if (!a) return;
  $("pitrAgentId").value = a.id;
  $("pitrModalTitle").textContent = `DB PITR: ${a.name}`;
  $("pitrTargetTime").value = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  $("pitrResultPre").classList.add("hidden");
  $("pitrModal").classList.remove("hidden");
};

$("pitrArchiveForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnPitrArchive");
  btn.disabled = true;
  try {
    const res = await api(`/api/agents/${$("pitrAgentId").value}/pitr/archive`, {
      method: "POST",
      body: JSON.stringify({
        engine: $("pitrEngine").value,
        logDir: $("pitrLogDir").value.trim(),
        repositoryId: $("pitrRepoId").value,
      }),
    });
    $("pitrResultPre").textContent = JSON.stringify(res, null, 2);
    $("pitrResultPre").classList.remove("hidden");
    showToast(`PITR: ${res.segments_archived || 0} log seqmenti arxivləndi.`, "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

$("pitrRestoreForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("btnPitrRestore");
  btn.disabled = true;
  try {
    const res = await api(`/api/agents/${$("pitrAgentId").value}/pitr/restore`, {
      method: "POST",
      body: JSON.stringify({
        engine: $("pitrEngine").value,
        targetTimeUtc: $("pitrTargetTime").value.trim(),
        repositoryId: $("pitrRepoId").value,
        outDir: $("pitrOutDir").value.trim(),
        includeBase: $("pitrIncludeBase").checked,
      }),
    });
    $("pitrResultPre").textContent = JSON.stringify(res, null, 2);
    $("pitrResultPre").classList.remove("hidden");
    showToast("DB PITR bərpası tamamlandı!", "ok");
  } catch (err) {
    showToast(err.message, "err");
  } finally {
    btn.disabled = false;
  }
});

initConsole().catch((e) => showToast(e.message, "err"));
