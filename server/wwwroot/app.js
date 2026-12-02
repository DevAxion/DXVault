const state = {
  targets: [],
  hosts: [],
  vms: [],
  activeTab: "targets",
};

const $ = (id) => document.getElementById(id);

function formatBytes(bytes) {
  if (!bytes || bytes <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / Math.pow(1024, i)).toFixed(2)} ${units[i]}`;
}

function formatTime(iso) {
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
  showToast._t = setTimeout(() => el.classList.add("hidden"), 5000);
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data;
}

async function refreshAll() {
  const [summary, targets, hosts] = await Promise.all([
    api("/api/summary"),
    api("/api/targets"),
    api("/api/hosts"),
  ]);
  state.targets = targets;
  state.hosts = hosts;

  renderSummary(summary);
  renderTargets();
  renderHosts();
  populateTargetFilter();
  await refreshVms();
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
      : t.apiReadOnly
      ? `<span class="badge badge-warn">Read-Only (SSH)</span>`
      : `<span class="badge badge-ok">VADP + CBT</span>`;

    const kind = t.apiType === "VirtualCenter" ? "vCenter" : t.apiType === "HostAgent" ? "ESXi" : "Auto";

    return `
      <tr>
        <td>
          <strong>${esc(t.name)}</strong>
          ${t.lastError ? `<div class="muted" style="color:#fca5a5;font-size:12px;">${esc(t.lastError)}</div>` : ""}
        </td>
        <td><code>${esc(t.endpoint)}</code><div class="muted" style="font-size:12px;">${esc(t.username)}</div></td>
        <td><strong>${kind}</strong> ${esc(t.apiVersion)}<div class="muted" style="font-size:12px;">${esc(t.productName)}</div></td>
        <td>${apiBadge}</td>
        <td>${t.hostCount} host / ${t.vmCount} VM</td>
        <td>${statusBadge}</td>
        <td>${formatTime(t.lastSyncedUtc)}</td>
        <td class="right">
          <button class="btn btn-secondary btn-sm" onclick="syncTarget('${t.id}')">Sync</button>
          <button class="btn btn-secondary btn-sm" onclick="openEditTarget('${t.id}')">Düzəliş</button>
          <button class="btn btn-danger btn-sm" onclick="deleteTarget('${t.id}', '${esc(t.name)}')">Sil</button>
        </td>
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

function renderVms() {
  const body = $("vmsBody");
  $("vmsEmpty").classList.toggle("hidden", state.vms.length > 0);
  body.innerHTML = state.vms.map((vm, idx) => {
    const pwr = vm.powerState === "poweredOn" ? "badge-ok" : "badge-muted";
    const cbt = vm.cbtEnabled
      ? `<span class="badge badge-ok">true</span>`
      : `<span class="badge badge-muted">false</span>`;
    const snap = vm.hasSnapshot
      ? `<span class="badge badge-warn">Var</span>`
      : `<span class="badge badge-muted">Yox</span>`;

    return `
      <tr class="clickable" onclick="openVmDetails(${idx})">
        <td>
          <strong>${esc(vm.name)}</strong>
          <div class="muted" style="font-size:12px;">${esc(vm.guestOs || vm.moRef)}</div>
        </td>
        <td>${esc(vm.targetName)}</td>
        <td><span class="badge ${pwr}">${esc(vm.powerState)}</span></td>
        <td>${cbt}</td>
        <td>${snap}</td>
        <td>${vm.disks.length}</td>
        <td>${formatBytes(vm.totalDiskBytes)}</td>
        <td>${formatBytes(vm.committedBytes)}</td>
      </tr>
    `;
  }).join("");
}

function populateTargetFilter() {
  const sel = $("vmTargetFilter");
  const cur = sel.value;
  sel.innerHTML = `<option value="">Bütün vCenter / ESXi-lər</option>` +
    state.targets.map((t) => `<option value="${t.id}">${esc(t.name)} (${esc(t.endpoint)})</option>`).join("");
  sel.value = cur;
}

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
  $("modalTitle").textContent = "Yeni vCenter / ESXi Əlavə Et";
  $("fId").value = "";
  $("fName").value = "";
  $("fEndpoint").value = "";
  $("fUsername").value = "root";
  $("fPassword").value = "";
  $("fPassword").required = true;
  $("pwdHint").textContent = "";
  $("fInsecure").checked = true;
  $("targetModal").classList.remove("hidden");
}

window.openEditTarget = (id) => {
  const t = state.targets.find((x) => x.id === id);
  if (!t) return;
  $("modalTitle").textContent = `Düzəliş: ${t.name}`;
  $("fId").value = t.id;
  $("fName").value = t.name;
  $("fEndpoint").value = t.endpoint;
  $("fUsername").value = t.username;
  $("fPassword").value = "";
  $("fPassword").required = false;
  $("pwdHint").textContent = "(dəyişməmək üçün boş buraxın)";
  $("fInsecure").checked = t.insecureTls;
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
  if (!confirm(`"${name}" silinsin? (Keşlənmiş host və VM inventory-si də silinəcək)`)) return;
  try {
    await api(`/api/targets/${id}`, { method: "DELETE" });
    await refreshAll();
    showToast(`"${name}" silindi.`, "ok");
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
    };

    let target;
    if (id) {
      target = await api(`/api/targets/${id}`, { method: "PUT", body: JSON.stringify(payload) });
    } else {
      target = await api("/api/targets", { method: "POST", body: JSON.stringify(payload) });
    }

    $("targetModal").classList.add("hidden");
    showToast(`${target.name} yadda saxlandı, əlaqə test edilir...`);
    await window.syncTarget(target.id);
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

$("btnAddTarget").addEventListener("click", openAddTarget);
$("btnCloseModal").addEventListener("click", () => $("targetModal").classList.add("hidden"));
$("btnCancelModal").addEventListener("click", () => $("targetModal").classList.add("hidden"));
$("btnCloseVmModal").addEventListener("click", () => $("vmModal").classList.add("hidden"));

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.dataset.tab;
    $(`tab-${tab}`).classList.add("active");
  });
});

["vmTargetFilter", "vmPowerFilter", "vmCbtFilter"].forEach((id) =>
  $(id).addEventListener("change", refreshVms)
);
$("vmSearch").addEventListener("input", () => {
  clearTimeout(window._searchT);
  window._searchT = setTimeout(refreshVms, 200);
});

refreshAll().catch((e) => showToast(e.message, "err"));
