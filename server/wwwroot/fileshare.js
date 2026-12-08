/* DXVault — File Share backup & restore (Veeam-style: Entire share / Rollback / Files and folders). */
(() => {
  const fs = {
    shares: [],
    points: {}, // shareId -> restore points (newest first)
    files: null, // Files & folders browser state
    restore: null, // restore modal context
    rollback: null,
  };
  window._fs = fs;

  const fmtCount = (n) => Number(n || 0).toLocaleString("az-AZ");
  const nsToIso = (ns) => (ns ? new Date(Number(ns) / 1e6).toISOString() : null);
  const changedOf = (st) => (st ? (st.new_files || 0) + (st.changed_files || 0) + (st.deleted_files || 0) : 0);
  const shareById = (id) => fs.shares.find((s) => s.id === id);
  const onlineAgents = () => (state.agents || []).filter((a) => a.status === "Online");

  function lastJob(share) {
    return (state.jobs || [])
      .filter((j) => j.vmMoRef === share.manifestKey) // restore jobs are stored with vm_moref "restore"
      .sort((a, b) => (b.startedUtc || "").localeCompare(a.startedUtc || ""))[0];
  }

  function jobBadge(j) {
    if (!j) return `<span class="badge badge-muted">Backup yoxdur</span>`;
    if (j.status === "Succeeded") return `<span class="badge badge-ok">Uğurlu</span>`;
    if (j.status === "Running" || j.status === "Paused" || j.status === "Cancelling")
      return `<span class="badge badge-warn">${esc(j.status === "Running" ? `Gedir ${Math.round(j.progressPercent || 0)}%` : j.status)}</span>`;
    return `<span class="badge badge-err" title="${esc(j.errorMessage || "")}">${esc(j.status === "Cancelled" ? "Ləğv edilib" : "Uğursuz")}</span>`;
  }

  // ---------- inventory ----------

  window.fsRefresh = async function () {
    try {
      fs.shares = await api("/api/fileshares");
    } catch {
      fs.shares = [];
    }
    $("navFsCount").textContent = fs.shares.length;
    renderShares();
    await Promise.all(
      fs.shares.map(async (s) => {
        try {
          fs.points[s.id] = await api(`/api/fileshares/${s.id}/restore-points`);
        } catch {
          fs.points[s.id] = fs.points[s.id] || [];
        }
      })
    );
    renderShares();
  };

  function renderShares() {
    const body = $("fsBody");
    $("fsEmpty").classList.toggle("hidden", fs.shares.length > 0);
    body.innerHTML = fs.shares
      .map((s) => {
        const nas = isNas(s.agentId) ? nasById(s.agentId) : null;
        const agent = nas ? { status: nas.status === "Mounted" ? "Online" : "Offline" } : (state.agents || []).find((a) => a.id === s.agentId);
        const online = agent?.status === "Online";
        const pts = fs.points[s.id];
        const last = pts?.[0];
        const st = last?.stats;
        const j = lastJob(s);
        const errs = st?.errors ? ` <span class="badge badge-warn">${fmtCount(st.errors)} fayl oxunmadı</span>` : "";
        const masks = [s.include && `daxil: ${s.include.replaceAll("\n", "; ")}`, s.exclude && `çıxar: ${s.exclude.replaceAll("\n", "; ")}`]
          .filter(Boolean)
          .join(" · ");
        return `<tr>
          <td><b>${esc(s.path)}</b><div class="small muted">${esc(s.name)}${masks ? " · " + esc(masks) : ""}</div></td>
          <td>${esc(s.agentName)} ${agent ? `<span class="badge ${online ? "badge-ok" : "badge-err"}">${nas ? (online ? "mounted" : "mount yoxdur") : online ? "onlayn" : "oflayn"}</span>` : ""}</td>
          <td class="mono">${st ? `${formatBytes(st.total_bytes)} · ${fmtCount(st.files)}` : pts ? "—" : "…"}</td>
          <td>${last ? formatTime(last.createdUtc) : j ? formatTime(j.startedUtc) : "—"}${pts?.length ? `<div class="small muted">${pts.length} restore nöqtəsi</div>` : ""}</td>
          <td class="mono">${st ? `${fmtCount(changedOf(st))} fayl · ${formatBytes(st.read_bytes)}` : "—"}</td>
          <td>${jobBadge(j)}${errs}</td>
          <td class="right nowrap">
            <button class="btn btn-secondary btn-sm" onclick="fsBackupNow('${s.id}')">Backup indi</button>
            <button class="btn btn-secondary btn-sm" onclick="fsOpenPlan('${s.id}')">Plan</button>
            <button class="btn btn-primary btn-sm" onclick="fsOpenMenu(event, '${s.id}')">Restore ▾</button>
          </td>
        </tr>`;
      })
      .join("");
  }

  window.fsOpenMenu = (ev, id) => {
    ev.stopPropagation();
    const m = $("fsMenu");
    const has = (fs.points[id] || []).length > 0;
    const dis = has ? "" : ` style="opacity:.45;pointer-events:none"`;
    m.innerHTML = `
      <div class="mi"${dis} onclick="fsOpenShareRestore('${id}')">⬆<span><b>Entire file share…</b><small>Bütün paylaşımı seçilmiş tarixə bərpa et</small></span></div>
      <div class="mi"${dis} onclick="fsOpenRollback('${id}')">⟲<span><b>Rollback to a point in time…</b><small>Yalnız o tarixdən sonra dəyişənləri geri qaytar</small></span></div>
      <div class="mi"${dis} onclick="fsOpenFiles('${id}')">🗀<span><b>Files and folders…</b><small>Gəz, seç, geri yaz və ya ZIP yüklə</small></span></div>
      <hr>
      <div class="mi" onclick="fsOpenEdit('${id}')">✎<span><b>Redaktə et</b><small>Maskalar, VSS, ACL</small></span></div>
      <div class="mi danger"${dis} onclick="fsDeleteBackups('${id}')">✕<span><b>Delete from disk</b><small>Bu paylaşımın bütün backup-larını sil (2FA təsdiqi)</small></span></div>
      <div class="mi danger" onclick="fsDeleteShare('${id}')">✕<span><b>Paylaşımı siyahıdan çıxar</b><small>Backup-lar repository-də qalır</small></span></div>`;
    m.classList.remove("hidden");
    const r = ev.currentTarget.getBoundingClientRect();
    const w = 320;
    m.style.left = `${Math.max(8, Math.min(window.innerWidth - w - 8, r.right - w))}px`;
    m.style.top = `${Math.min(window.innerHeight - m.offsetHeight - 8, r.bottom + 4)}px`;
  };
  document.addEventListener("click", () => $("fsMenu")?.classList.add("hidden"));

  function pickRepoFor(share) {
    const sched = (state.schedules || []).find((x) => x.sourcePath === share.id && x.mode === "fileshare");
    return sched?.repositoryId || fs.points[share.id]?.[0]?.repositoryId || state.repos?.[0]?.id;
  }

  window.fsBackupNow = async (id) => {
    const s = shareById(id);
    const repoId = pickRepoFor(s);
    if (!repoId) return showToast("Əvvəlcə repository yaradın.", "err");
    try {
      await api(`/api/fileshares/${id}/backup`, { method: "POST", body: JSON.stringify({ repositoryId: repoId }) });
      const repo = state.repos.find((r) => r.id === repoId);
      showToast(`Backup başladı (${s.name} → ${repo?.name || "repo"}). Yalnız dəyişən fayllar oxunacaq.`);
      await refreshAll();
    } catch (e) {
      showToast(e.message, "err");
    }
  };

  // ---------- add / edit ----------

  // Agentless sources: managed NAS (SMB/NFS) mounts, addressed as "nas:<mountId>".
  const isNas = (id) => String(id || "").startsWith("nas:");
  const nasById = (id) => (state.nasMounts || []).find((n) => "nas:" + n.id === id);
  const nasLabel = (n) => (n.protocol === "nfs" ? `${n.host}:${n.sharePath}` : "\\\\" + n.host + "\\" + String(n.sharePath || "").replaceAll("/", "\\"));

  function fillAgentSelect(sel, selected) {
    const agents = (state.agents || [])
      .map((a) => `<option value="${a.id}" ${a.id === selected ? "selected" : ""}>${esc(a.name)}${a.hostname ? " — " + esc(a.hostname) : ""} · ${a.status === "Online" ? "onlayn" : "oflayn"}</option>`)
      .join("");
    const nas = (state.nasMounts || [])
      .map((n) => `<option value="nas:${n.id}" ${"nas:" + n.id === selected ? "selected" : ""}>${esc(n.name)} — ${esc(nasLabel(n))} · ${n.status === "Mounted" ? "mounted" : esc(n.status)}</option>`)
      .join("");
    sel.innerHTML =
      (agents ? `<optgroup label="Agent ilə (VSS, ACL)">${agents}</optgroup>` : "") +
      `<optgroup label="Agentsiz — SMB/NFS (Repository-lər → NAS mount)">${
        nas || `<option value="" disabled>NAS mount yoxdur — əvvəlcə 'Repository-lər' bölməsində SMB/NFS paylaşımını mount edin</option>`
      }</optgroup>`;
  }

  function syncSourceKind() {
    const smb = isNas($("fsAgent").value);
    $("fsVss").disabled = smb;
    if (smb) $("fsVss").checked = false;
    $("fsManualPath").placeholder = smb ? "alt qovluq, məs. milla (boş = bütün paylaşım)" : "və ya əl ilə: D:\\Shares\\Finance";
    $("fsSmbNote").classList.toggle("hidden", !smb);
  }
  $("fsAgent").addEventListener("change", syncSourceKind);

  function openAdd(share) {
    fs.editId = share?.id || null;
    $("fsAddTitle").textContent = share ? "File Share redaktə" : "File Share əlavə et";
    $("btnFsSave").textContent = share ? "Yadda saxla" : "Əlavə et";
    fillAgentSelect($("fsAgent"), share?.agentId || onlineAgents()[0]?.id);
    $("fsName").value = share?.name || "";
    $("fsManualPath").value = share?.path || "";
    $("fsInclude").value = share?.include?.replaceAll("\n", "; ") || "";
    $("fsExclude").value = share ? share.exclude?.replaceAll("\n", "; ") || "" : "~$*; *.tmp; Thumbs.db; *.lock";
    $("fsVss").checked = share ? share.useVss : true;
    syncSourceKind();
    $("fsAcl").checked = share ? share.backupAcl : true;
    $("fsShareList").innerHTML = `<div class="muted small">${share ? "Yolu aşağıda dəyişə bilərsiniz." : 'Agent seçib "Paylaşımları tap" sıxın və ya yolu aşağıda yazın.'}</div>`;
    $("btnFsDiscover").classList.toggle("hidden", !!share);
    $("fsAddModal").classList.remove("hidden");
  }
  window.fsOpenEdit = (id) => openAdd(shareById(id));
  $("btnAddFileShare").addEventListener("click", () => {
    if (!(state.agents || []).length && !(state.nasMounts || []).length)
      return showToast("Əvvəlcə fayl serverinə agent qoşun və ya 'Repository-lər' bölməsində SMB/NFS NAS mount əlavə edin.", "err");
    openAdd(null);
  });

  $("btnFsDiscover").addEventListener("click", async () => {
    const agentId = $("fsAgent").value;
    const box = $("fsShareList");
    box.innerHTML = `<div class="muted small">Axtarılır…</div>`;
    try {
      const res = await api(`/api/agents/${agentId}/shares`);
      fs.discoverHost = res.hostname || "";
      const existing = new Set(fs.shares.filter((s) => s.agentId === agentId).map((s) => s.path.toLowerCase()));
      const list = res.shares || [];
      box.innerHTML = list.length
        ? list
            .map((sh) => {
              const added = existing.has((sh.path || "").toLowerCase());
              return `<label class="checkbox"><input type="checkbox" class="fs-disc" value="${esc(sh.path)}" data-name="${esc(sh.name)}" ${added ? "disabled" : ""} />
                <span>🗀 ${esc(sh.path)}<span class="meta">\\\\${esc(res.hostname || "")}\\${esc(sh.name)}${sh.description ? " · " + esc(sh.description) : ""}${added ? " · artıq əlavə olunub" : ""}</span></span></label>`;
            })
            .join("")
        : `<div class="muted small">Bu serverdə SMB paylaşımı tapılmadı (və ya agent Linux-dadır). Yolu aşağıda əl ilə yazın.</div>`;
    } catch (e) {
      box.innerHTML = `<div class="muted small" style="color:var(--err)">${esc(e.message)}</div>`;
    }
  });

  $("fsAddForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const agentId = $("fsAgent").value;
    const agent = state.agents.find((a) => a.id === agentId);
    const base = {
      agentId,
      include: $("fsInclude").value,
      exclude: $("fsExclude").value,
      useVss: $("fsVss").checked,
      backupAcl: $("fsAcl").checked,
    };
    const picked = [...document.querySelectorAll(".fs-disc:checked")].map((c) => ({ path: c.value, share: c.dataset.name }));
    const manual = $("fsManualPath").value.trim();
    if (manual && !picked.some((p) => p.path.toLowerCase() === manual.toLowerCase())) picked.push({ path: manual, share: "" });
    const smb = isNas(agentId);
    if (!picked.length && smb) picked.push({ path: "", share: "" }); // whole SMB share
    if (!picked.length) return showToast("Ən azı bir qovluq seçin və ya yol yazın.", "err");
    const nas = smb ? nasById(agentId) : null;
    const host = nas?.name || fs.discoverHost || agent?.hostname || agent?.name || "FS";
    const nameFor = (p) =>
      picked.length === 1 && $("fsName").value.trim()
        ? $("fsName").value.trim()
        : smb && !p.path
          ? host
          : `${host}-${p.share || p.path.split(/[\\/]/).filter(Boolean).pop() || "share"}`;
    try {
      if (fs.editId) {
        await api(`/api/fileshares/${fs.editId}`, { method: "PUT", body: JSON.stringify({ ...base, name: nameFor(picked[0]), path: picked[0].path }) });
      } else {
        for (const p of picked) await api("/api/fileshares", { method: "POST", body: JSON.stringify({ ...base, name: nameFor(p), path: p.path }) });
      }
      closeModal("fsAddModal");
      showToast(fs.editId ? "Yadda saxlanıldı." : `${picked.length} paylaşım əlavə olundu. İndi "Plan" ilə cədvəl qurun.`);
      await window.fsRefresh();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  window.fsDeleteShare = async (id) => {
    const s = shareById(id);
    if (!confirm(`'${s.name}' siyahıdan çıxarılsın? Mövcud backup-lar repository-də qalır.`)) return;
    try {
      await api(`/api/fileshares/${id}`, { method: "DELETE" });
      showToast("Paylaşım çıxarıldı.");
      await window.fsRefresh();
    } catch (e) {
      showToast(e.message, "err");
    }
  };

  window.fsDeleteBackups = async (id) => {
    const s = shareById(id);
    const pts = fs.points[id] || [];
    if (!pts.length || !confirm(`'${s.name}' üçün ${pts.length} restore nöqtəsinin HAMISI diskdən silinsin? Bu geri qaytarılmır.`)) return;
    let code = "";
    if (state.authStatus?.destructiveLockEnabled) {
      try {
        code = await askDestructiveConfirm(`${s.name}: ${pts.length} backup silinəcək.`);
      } catch {
        return;
      }
    }
    let ok = 0;
    const errors = [];
    for (const p of pts) {
      try {
        await api(`/api/repositories/${p.repositoryId}/backups/${encodeURIComponent(p.backupId)}`, {
          method: "DELETE",
          headers: code ? { "X-DXVault-Confirm": code } : {},
          _retried: true,
        });
        ok++;
      } catch (e) {
        errors.push(e.message);
      }
    }
    showToast(`${ok} backup silindi${errors.length ? `, ${errors.length} alınmadı: ${errors[0]}` : ""}.`, errors.length ? "err" : "ok");
    await window.fsRefresh();
  };

  // ---------- plan ----------

  window.fsOpenPlan = (id) => {
    const s = shareById(id);
    fs.planId = id;
    $("fsPlanShares").innerHTML = `<span class="fs-chip">${esc(s.agentName)}: ${esc(s.path)}</span>`;
    $("fsPlanRepo").innerHTML = (state.repos || []).map((r) => `<option value="${r.id}">${esc(r.name)}</option>`).join("");
    $("fsPlanRepo").value = pickRepoFor(s) || "";
    $("fsPlanModal").classList.remove("hidden");
  };
  $("fsPlanType").addEventListener("change", () => {
    const iv = $("fsPlanType").value === "interval";
    $("fsPlanIntWrap").classList.toggle("hidden", !iv);
    $("fsPlanTimeWrap").classList.toggle("hidden", iv);
  });
  $("fsPlanForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const s = shareById(fs.planId);
    const body = {
      name: `File Share: ${s.name}`,
      targetId: s.agentId,
      vmMoRef: null,
      repositoryId: $("fsPlanRepo").value,
      mode: "fileshare",
      scheduleType: $("fsPlanType").value,
      intervalHours: Number($("fsPlanInterval").value) || 24,
      runTimeLocal: $("fsPlanTime").value || "01:00",
      keepLast: Number($("fsKeepLast").value) || 1,
      keepDaily: Number($("fsKeepDaily").value) || 0,
      keepWeekly: Number($("fsKeepWeekly").value) || 0,
      keepMonthly: Number($("fsKeepMonthly").value) || 0,
      keepYearly: Number($("fsKeepYearly").value) || 0,
      keepWithinDays: Number($("fsKeepWithin").value) || 0,
      enabled: true,
      sourceKind: "agent",
      sourcePath: s.id,
      useSnapshot: s.useVss,
    };
    try {
      await api("/api/schedules", { method: "POST", body: JSON.stringify(body) });
      closeModal("fsPlanModal");
      showToast("Plan yaradıldı — 'Planlar & Retention' bölməsində görünür.");
      await refreshAll();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  // ---------- timeline helper ----------

  function timeline(el, points, selectedId, onPick) {
    el.innerHTML = points
      .map((p) => {
        const st = p.stats;
        const ch = changedOf(st);
        const total = st?.files || 0;
        const alert = p.entropyAlert || (total > 50 && ch / total > 0.2);
        const sub = st ? `${alert ? "⚠ " : ""}${fmtCount(ch)} dəyişib` : "";
        return `<div class="fs-tp ${p.backupId === selectedId ? "on" : ""} ${alert ? "alert" : ""}" data-id="${esc(p.backupId)}" title="${esc(p.repositoryName)}${p.locked ? " · immutable" : ""}">
          <b>${esc(formatTime(p.createdUtc))}</b><small>${esc(sub)}${p.locked ? " · 🔒" : ""}</small></div>`;
      })
      .join("");
    el.querySelectorAll(".fs-tp").forEach((d) =>
      d.addEventListener("click", () => {
        el.querySelectorAll(".fs-tp").forEach((x) => x.classList.toggle("on", x === d));
        onPick(points.find((p) => p.backupId === d.dataset.id));
      })
    );
  }

  // ---------- Files and folders ----------

  window.fsOpenFiles = async (id) => {
    const s = shareById(id);
    const points = fs.points[id] || [];
    fs.files = { share: s, points, point: points[0], dir: "", entries: [], sel: new Map(), search: "" };
    $("fsFilesTitle").textContent = `Files and folders — ${s.name} (${s.path})`;
    $("fsSearch").value = "";
    $("fsVersions").classList.add("hidden");
    timeline($("fsFilesTimeline"), points, points[0]?.backupId, (p) => {
      fs.files.point = p;
      fs.files.sel.clear();
      loadDir(fs.files.dir);
    });
    $("fsFilesModal").classList.remove("hidden");
    await loadDir("");
  };

  async function loadDir(dir, search) {
    const f = fs.files;
    f.dir = dir;
    f.search = search || "";
    $("fsFilesBody").innerHTML = `<tr><td colspan="5" class="muted">Yüklənir…</td></tr>`;
    renderCrumbs();
    try {
      const q = new URLSearchParams({ repositoryId: f.point.repositoryId, backupId: f.point.backupId });
      if (search) q.set("search", search);
      else if (dir) q.set("dir", dir);
      const res = await api(`/api/fileshares/${f.share.id}/browse?${q}`);
      f.entries = res.entries || [];
    } catch (e) {
      f.entries = [];
      $("fsFilesBody").innerHTML = `<tr><td colspan="5" style="color:var(--err)">${esc(e.message)}</td></tr>`;
      return;
    }
    renderFiles();
  }

  function renderCrumbs() {
    const f = fs.files;
    if (f.search) {
      $("fsCrumbs").innerHTML = `Axtarış: <b>${esc(f.search)}</b> · <a onclick="fsNav('')">təmizlə</a>`;
      return;
    }
    const parts = f.dir ? f.dir.split("/") : [];
    let acc = "";
    $("fsCrumbs").innerHTML =
      `<a onclick="fsNav('')">🗀 ${esc(f.share.name)}</a>` +
      parts
        .map((p) => {
          acc = acc ? `${acc}/${p}` : p;
          return ` / <a data-p="${esc(acc)}" onclick="fsNav(this.dataset.p)">${esc(p)}</a>`;
        })
        .join("");
  }
  window.fsNav = (dir) => {
    $("fsSearch").value = "";
    $("fsVersions").classList.add("hidden");
    loadDir(dir);
  };

  function renderFiles() {
    const f = fs.files;
    const rows = f.entries.map((e, i) => {
      const checked = f.sel.has(e.path) ? "checked" : "";
      const name = e.dir
        ? `<a data-i="${i}" class="fs-open">🗀 ${esc(f.search ? e.path : e.name)}</a>`
        : `🗎 ${esc(f.search ? e.path : e.name)}`;
      return `<tr>
        <td><input type="checkbox" class="fs-sel" data-i="${i}" ${checked} /></td>
        <td class="name">${name}</td>
        <td class="right mono">${e.dir ? (e.files ? `${formatBytes(e.size)} · ${fmtCount(e.files)} fayl` : "—") : formatBytes(e.size)}</td>
        <td>${e.mtime_ns ? esc(formatTime(nsToIso(e.mtime_ns))) : "—"}</td>
        <td>${e.dir ? `<span class="badge badge-muted">qovluq</span>` : `<a class="ver" data-i="${i}">versiyalar ▾</a>`}</td>
      </tr>`;
    });
    $("fsFilesBody").innerHTML = rows.join("") || `<tr><td colspan="5" class="muted">Boşdur.</td></tr>`;
    $("fsFilesBody").querySelectorAll(".fs-open").forEach((a) => a.addEventListener("click", () => fsNav(f.entries[a.dataset.i].path)));
    $("fsFilesBody").querySelectorAll(".fs-sel").forEach((c) =>
      c.addEventListener("change", () => {
        const e = f.entries[c.dataset.i];
        if (c.checked) f.sel.set(e.path, e);
        else f.sel.delete(e.path);
        updateSel();
      })
    );
    $("fsFilesBody").querySelectorAll(".ver").forEach((a) => a.addEventListener("click", () => showVersions(f.entries[a.dataset.i])));
    $("fsSelAll").checked = f.entries.length > 0 && f.entries.every((e) => f.sel.has(e.path));
    updateSel();
  }

  $("fsSelAll").addEventListener("change", () => {
    const f = fs.files;
    f.entries.forEach((e) => ($("fsSelAll").checked ? f.sel.set(e.path, e) : f.sel.delete(e.path)));
    renderFiles();
  });

  let searchT;
  $("fsSearch").addEventListener("input", () => {
    clearTimeout(searchT);
    searchT = setTimeout(() => {
      const q = $("fsSearch").value.trim();
      loadDir(q ? "" : fs.files.dir, q);
    }, 350);
  });

  function updateSel() {
    const f = fs.files;
    const n = f.sel.size;
    const bytes = [...f.sel.values()].reduce((a, e) => a + (e.size || 0), 0);
    $("fsSelInfo").textContent = n ? `${n} element seçilib · ${formatBytes(bytes)}` : "Heç nə seçilməyib";
    ["btnFsZip", "btnFsOther", "btnFsOrig"].forEach((b) => ($(b).disabled = n === 0));
  }

  function zipUrl(shareId, repositoryId, backupId, paths) {
    const q = new URLSearchParams({ repositoryId, backupId });
    paths.forEach((p) => q.append("p", p));
    return `/api/fileshares/${shareId}/zip?${q}`;
  }

  $("btnFsZip").addEventListener("click", () => {
    const f = fs.files;
    window.location.href = zipUrl(f.share.id, f.point.repositoryId, f.point.backupId, [...f.sel.keys()]);
  });
  $("btnFsOrig").addEventListener("click", () => openRestore({ mode: "files", share: fs.files.share, point: fs.files.point, paths: [...fs.files.sel.keys()], dest: "orig" }));
  $("btnFsOther").addEventListener("click", () => openRestore({ mode: "files", share: fs.files.share, point: fs.files.point, paths: [...fs.files.sel.keys()], dest: "folder" }));

  async function showVersions(e) {
    const f = fs.files;
    const box = $("fsVersions");
    box.classList.remove("hidden");
    box.innerHTML = `<div class="muted small">${esc(e.path)} — versiyalar yüklənir…</div>`;
    try {
      const q = new URLSearchParams({ repositoryId: f.point.repositoryId, path: e.path });
      const res = await api(`/api/fileshares/${f.share.id}/versions?${q}`);
      const vers = res.versions || [];
      const label = { new: "yaranıb", changed: "dəyişib", deleted: "silinib" };
      box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center"><b>${esc(e.path)}</b><a class="ver" onclick="document.getElementById('fsVersions').classList.add('hidden')">bağla ✕</a></div>
        <table><thead><tr><th>Restore nöqtəsi</th><th>Vəziyyət</th><th class="right">Ölçü</th><th>Fayl tarixi</th><th></th></tr></thead><tbody>
        ${vers
          .map(
            (v) => `<tr><td>${esc(formatTime(v.created_utc))}</td>
              <td><span class="badge ${v.state === "deleted" ? "badge-err" : v.state === "changed" ? "badge-warn" : "badge-muted"}">${label[v.state] || v.state}</span></td>
              <td class="right mono">${v.state === "deleted" ? "—" : formatBytes(v.size)}</td>
              <td>${v.mtime_ns ? esc(formatTime(nsToIso(v.mtime_ns))) : "—"}</td>
              <td class="right nowrap">${
                v.state === "deleted"
                  ? ""
                  : `<a class="ver" href="${zipUrl(f.share.id, f.point.repositoryId, v.backup_id, [e.path])}">⬇ ZIP</a> &nbsp;
                     <a class="ver" data-b="${esc(v.backup_id)}">bu versiyanı restore</a>`
              }</td></tr>`
          )
          .join("")}</tbody></table>
        <div class="muted small">Hər backup-da faylın hash-i müqayisə olunur; yalnız fərqli olan nöqtələr göstərilir.</div>`;
      box.querySelectorAll("a[data-b]").forEach((a) =>
        a.addEventListener("click", () => {
          const point = f.points.find((p) => p.backupId === a.dataset.b) || { ...f.point, backupId: a.dataset.b };
          openRestore({ mode: "files", share: f.share, point, paths: [e.path], dest: "orig" });
        })
      );
    } catch (err) {
      box.innerHTML = `<div style="color:var(--err)">${esc(err.message)}</div>`;
    }
  }

  // ---------- restore modal (files / entire share) ----------

  function openRestore(ctx) {
    fs.restore = ctx;
    const s = ctx.share;
    const isShare = ctx.mode === "share";
    $("fsRestoreTitle").textContent = isShare
      ? `Entire file share — ${s.name}`
      : `${ctx.dest === "orig" ? "Orijinal yerə" : "Başqa yerə"} restore — ${ctx.paths.length} element`;
    const pts = fs.points[s.id] || [];
    $("fsRPoint").innerHTML = pts
      .map((p) => `<option value="${esc(p.backupId)}">${esc(formatTime(p.createdUtc))}${p.stats ? ` (${formatBytes(p.stats.total_bytes)} · ${fmtCount(p.stats.files)} fayl)` : ""} — ${esc(p.repositoryName)}</option>`)
      .join("");
    $("fsRPoint").value = ctx.point?.backupId || pts[0]?.backupId || "";
    $("fsRPoint").disabled = !isShare;
    const destSel = $("fsRDest");
    destSel.value = ctx.dest || "orig";
    destSel.querySelector('option[value="orig"]').textContent = `Orijinal yerə — ${s.agentName}: ${s.path}`;
    fillAgentSelect($("fsRAgent"), s.agentId);
    $("fsRRoot").value = "";
    syncDest();
    setConflict("keepboth");
    const d = new Date();
    const stamp = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, "0")}${String(d.getDate()).padStart(2, "0")}`;
    $("fsKeepBothHint").textContent = `ad_RESTORED-${stamp}-ssddss.ext`;
    $("fsRSummary").textContent = isShare
      ? "Gediş 'Backup & Bərpa' bölməsində izlənir. NTFS icazələri və atributlar da bərpa olunur."
      : `Seçilmiş: ${ctx.paths.slice(0, 5).join(", ")}${ctx.paths.length > 5 ? ` və daha ${ctx.paths.length - 5}` : ""}`;
    $("fsRestoreModal").classList.remove("hidden");
  }
  window.fsOpenShareRestore = (id) => openRestore({ mode: "share", share: shareById(id), point: fs.points[id]?.[0], paths: [], dest: "orig" });

  function syncDest() {
    const v = $("fsRDest").value;
    $("fsRAgentWrap").classList.toggle("hidden", v !== "agent");
    $("fsRRootWrap").classList.toggle("hidden", v === "orig");
  }
  $("fsRDest").addEventListener("change", syncDest);

  function setConflict(v) {
    document.querySelectorAll("#fsRConflict .fs-card").forEach((c) => c.classList.toggle("on", c.dataset.v === v));
  }
  document.querySelectorAll("#fsRConflict .fs-card").forEach((c) => c.addEventListener("click", () => setConflict(c.dataset.v)));

  $("fsRestoreForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const ctx = fs.restore;
    const pts = fs.points[ctx.share.id] || [];
    const point = ctx.mode === "share" ? pts.find((p) => p.backupId === $("fsRPoint").value) : ctx.point;
    const dest = $("fsRDest").value;
    const root = $("fsRRoot").value.trim();
    if (dest !== "orig" && !root) return showToast("Hədəf qovluğu yazın.", "err");
    const body = {
      repositoryId: point.repositoryId,
      backupId: point.backupId,
      mode: ctx.mode,
      paths: ctx.mode === "files" ? ctx.paths : null,
      targetAgentId: dest === "agent" ? $("fsRAgent").value : null,
      root: dest === "orig" ? null : root,
      conflict: document.querySelector("#fsRConflict .fs-card.on")?.dataset.v || "keepboth",
    };
    try {
      await api(`/api/fileshares/${ctx.share.id}/restore`, { method: "POST", body: JSON.stringify(body) });
      closeModal("fsRestoreModal");
      showToast("Restore başladı — gedişi 'Backup & Bərpa' bölməsində izləyin.");
      await refreshAll();
    } catch (err) {
      showToast(err.message, "err");
    }
  });

  // ---------- rollback ----------

  window.fsOpenRollback = (id) => {
    const s = shareById(id);
    const pts = fs.points[id] || [];
    fs.rollback = { share: s, point: null, preview: null };
    $("fsRbTitle").textContent = `Rollback to a point in time — ${s.name} (${s.path})`;
    $("fsRbStats").innerHTML = `<div class="muted small">Restore nöqtəsi seçin — canlı paylaşımla fərqlər hesablanacaq (heç nə dəyişmir).</div>`;
    $("fsRbNewList").classList.add("hidden");
    $("fsRbDeleteNew").checked = false;
    $("btnFsRbGo").disabled = true;
    timeline($("fsRbTimeline"), pts, null, previewRollback);
    $("fsRollbackModal").classList.remove("hidden");
  };

  async function previewRollback(point) {
    const rb = fs.rollback;
    rb.point = point;
    rb.preview = null;
    $("btnFsRbGo").disabled = true;
    $("fsRbStats").innerHTML = `<div class="muted small">Fərqlər hesablanır (agent canlı qovluğu skan edir)…</div>`;
    try {
      const res = await api(`/api/fileshares/${rb.share.id}/restore`, {
        method: "POST",
        body: JSON.stringify({ repositoryId: point.repositoryId, backupId: point.backupId, mode: "rollback", conflict: "overwrite", deleteNew: true, dryRun: true }),
      });
      if (rb.point !== point) return;
      rb.preview = res;
      $("fsRbStats").innerHTML = `
        <div class="fs-stat"><b style="color:var(--warn)">${fmtCount(res.restore_files)}</b><small>dəyişmiş / silinmiş fayl geri qaytarılacaq (${formatBytes(res.restore_bytes)})</small></div>
        <div class="fs-stat"><b>${fmtCount(res.new_count)}</b><small>yeni fayl (o vaxtdan sonra yaranıb)</small></div>
        <div class="fs-stat"><b>${fmtCount(res.unchanged_files)}</b><small>dəyişməyib — toxunulmayacaq</small></div>
        <div class="fs-stat"><b>${esc(formatTime(point.createdUtc))}</b><small>restore nöqtəsi · ${esc(point.repositoryName)}</small></div>`;
      const nf = res.new_files || [];
      $("fsRbNewList").innerHTML = nf.length
        ? `<div class="muted small">Yeni fayllar${res.new_count > nf.length ? ` (ilk ${nf.length})` : ""}:</div>${nf.slice(0, 200).map(esc).join("<br>")}`
        : `<div class="muted small">Yeni fayl yoxdur.</div>`;
      $("fsRbNewList").classList.remove("hidden");
      $("btnFsRbGo").disabled = res.restore_files === 0 && res.new_count === 0;
      if ($("btnFsRbGo").disabled) $("fsRbStats").insertAdjacentHTML("beforeend", `<div class="muted small" style="grid-column:1/-1">Paylaşım artıq bu vəziyyətdədir — rollback lazım deyil.</div>`);
    } catch (e) {
      if (rb.point === point) $("fsRbStats").innerHTML = `<div style="color:var(--err)">${esc(e.message)}</div>`;
    }
  }

  $("fsRollbackForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const rb = fs.rollback;
    if (!rb.point || !rb.preview) return;
    const del = $("fsRbDeleteNew").checked;
    const msg = `${rb.share.name}: ${rb.preview.restore_files} fayl ${formatTime(rb.point.createdUtc)} vəziyyətinə qaytarılacaq${del ? `, ${rb.preview.new_count} yeni fayl karantin qovluğuna köçürüləcək` : ""}. Davam edilsin?`;
    if (!confirm(msg)) return;
    try {
      await api(`/api/fileshares/${rb.share.id}/restore`, {
        method: "POST",
        body: JSON.stringify({ repositoryId: rb.point.repositoryId, backupId: rb.point.backupId, mode: "rollback", conflict: "overwrite", deleteNew: del }),
      });
      closeModal("fsRollbackModal");
      showToast("Rollback başladı — gedişi 'Backup & Bərpa' bölməsində izləyin.");
      await refreshAll();
    } catch (err) {
      showToast(err.message, "err");
    }
  });
})();
