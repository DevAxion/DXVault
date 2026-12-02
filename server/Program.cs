using System.Text.Json;
using DXVault.Server.Models;
using DXVault.Server.Services;
using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

var dataRel = builder.Configuration["DXVault:DataDirectory"] ?? "data";
var dataDir = Path.IsPathRooted(dataRel)
    ? dataRel
    : Path.Combine(builder.Environment.ContentRootPath, dataRel);
var keysDir = Path.Combine(dataDir, "keys");
Directory.CreateDirectory(keysDir);

builder.Services.AddDataProtection()
    .SetApplicationName("DXVault")
    .PersistKeysToFileSystem(new DirectoryInfo(keysDir));

builder.Services.AddSingleton<VaultDatabase>();
builder.Services.AddSingleton<LocalCliProxyRunner>();
builder.Services.AddSingleton<RemoteProxyClient>();
builder.Services.AddSingleton<IProxyRunner, RoutingProxyRunner>();
builder.Services.AddSingleton<InventorySyncService>();
builder.Services.AddSingleton<BackupExecutionService>();
builder.Services.AddSingleton<GuestAgentService>();
builder.Services.AddSingleton<ScheduleBackgroundService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<ScheduleBackgroundService>());

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

var api = app.MapGroup("/api");

api.MapGet("/health", () => Results.Ok(new { status = "ok", service = "dxvault-server" }));

api.MapGet("/summary", (VaultDatabase db) => Results.Ok(db.GetSummary()));

api.MapGet("/targets", (VaultDatabase db) => Results.Ok(db.ListTargets()));

api.MapPost("/targets", (TargetCreateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Endpoint) || string.IsNullOrWhiteSpace(req.Username))
    {
        return Results.BadRequest(new { error = "Name, Endpoint and Username are required." });
    }
    var created = db.CreateTarget(req);
    return Results.Created($"/api/targets/{created.Id}", created);
});

api.MapPut("/targets/{id}", (string id, TargetUpdateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Endpoint) || string.IsNullOrWhiteSpace(req.Username))
    {
        return Results.BadRequest(new { error = "Name, Endpoint and Username are required." });
    }
    var updated = db.UpdateTarget(id, req);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

api.MapDelete("/targets/{id}", (string id, VaultDatabase db) =>
    db.DeleteTarget(id) ? Results.NoContent() : Results.NotFound());

api.MapPost("/targets/{id}/sync", async (string id, InventorySyncService sync, CancellationToken ct) =>
{
    var result = await sync.SyncTargetAsync(id, ct);
    return result is null ? Results.NotFound() : Results.Ok(result);
});

api.MapPost("/targets/sync-all", async (InventorySyncService sync, CancellationToken ct) =>
{
    var results = await sync.SyncAllAsync(ct);
    return Results.Ok(results);
});

api.MapGet("/targets/{id}/resources", async (string id, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetTargetSecret(id);
    if (secret is null) return Results.NotFound(new { error = "Target tapılmadı." });
    try
    {
        var res = await proxy.FetchTargetResourcesAsync(secret, ct);
        return Results.Ok(res);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/restore-esxi", async (RestoreToEsxiRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) ||
        string.IsNullOrWhiteSpace(req.TargetId) || string.IsNullOrWhiteSpace(req.VmName) ||
        string.IsNullOrWhiteSpace(req.DatastoreName))
    {
        return Results.BadRequest(new { error = "Repository, BackupId, Target, VM adı və Datastore vacibdir." });
    }

    var repo = db.GetRepositorySecret(req.RepositoryId);
    if (repo is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    var target = db.GetTargetSecret(req.TargetId);
    if (target is null) return Results.NotFound(new { error = "Target tapılmadı." });

    try
    {
        var res = await proxy.RestoreToEsxiAsync(target, repo.Path, repo.PlainPassphrase, req, ct);
        return Results.Ok(res);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/hosts", (string? targetId, VaultDatabase db) => Results.Ok(db.ListHosts(targetId)));

api.MapGet("/vms", (string? targetId, string? search, string? powerState, bool? cbtOnly, VaultDatabase db) =>
    Results.Ok(db.ListVms(targetId, search, powerState, cbtOnly)));

// === Repositories, Backups & Restore ===

api.MapGet("/repositories", (VaultDatabase db) => Results.Ok(db.ListRepositories()));

api.MapPost("/repositories", async (RepositoryCreateRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.Path) || string.IsNullOrWhiteSpace(req.Passphrase))
    {
        return Results.BadRequest(new { error = "Ad, qovluq yolu və şifrə vacibdir." });
    }

    var fullPath = Path.GetFullPath(req.Path.Trim());
    var repoJson = Path.Combine(fullPath, "repo.json");
    try
    {
        if (File.Exists(repoJson))
        {
            // Verify passphrase against existing repository before registering.
            await proxy.ListBackupsAsync(fullPath, req.Passphrase, ct);
        }
        else
        {
            await proxy.InitRepositoryAsync(fullPath, req.Passphrase, ct);
        }
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }

    var created = db.CreateRepository(req.Name, fullPath, req.Passphrase);
    return Results.Created($"/api/repositories/{created.Id}", created);
});

api.MapDelete("/repositories/{id}", (string id, VaultDatabase db) =>
    db.DeleteRepository(id) ? Results.NoContent() : Results.NotFound());

api.MapGet("/repositories/{id}/backups", async (string id, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var list = await proxy.ListBackupsAsync(secret.Path, secret.PlainPassphrase, ct);
        return Results.Ok(list);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapGet("/jobs", (VaultDatabase db) => Results.Ok(db.ListBackupJobs()));

api.MapPost("/jobs/{id}/pause", async (string id, BackupExecutionService svc, GuestAgentService agentSvc) =>
{
    var job = await svc.PauseJobAsync(id) ?? await agentSvc.ControlJobAsync(id, "pause");
    return job is null ? Results.NotFound(new { error = "Aktiv job tapılmadı." }) : Results.Ok(job);
});

api.MapPost("/jobs/{id}/resume", async (string id, BackupExecutionService svc, GuestAgentService agentSvc) =>
{
    var job = await svc.ResumeJobAsync(id) ?? await agentSvc.ControlJobAsync(id, "resume");
    return job is null ? Results.NotFound(new { error = "Aktiv job tapılmadı." }) : Results.Ok(job);
});

api.MapPost("/jobs/{id}/cancel", async (string id, BackupExecutionService svc, GuestAgentService agentSvc) =>
{
    var job = await svc.CancelJobAsync(id) ?? await agentSvc.ControlJobAsync(id, "cancel");
    return job is null ? Results.NotFound(new { error = "Aktiv job tapılmadı." }) : Results.Ok(job);
});

api.MapDelete("/jobs/{id}", (string id, VaultDatabase db) =>
    db.DeleteBackupJob(id) ? Results.NoContent() : Results.BadRequest(new { error = "Aktiv job silinə bilməz və ya tapılmadı." }));

api.MapDelete("/jobs", (VaultDatabase db) =>
    Results.Ok(new { deleted = db.ClearFinishedBackupJobs() }));

api.MapDelete("/repositories/{id}/backups/{backupId}", async (string id, string backupId, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    try
    {
        await proxy.DeleteBackupAsync(secret.Path, secret.PlainPassphrase, backupId, ct);
        return Results.NoContent();
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/repositories/{id}/gc", async (string id, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetRepositorySecret(id);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });
    try
    {
        var stats = await proxy.RunGCAsync(secret.Path, secret.PlainPassphrase, ct);
        return Results.Ok(stats);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

// === Schedules & GFS Retention ===

api.MapGet("/schedules", (VaultDatabase db) => Results.Ok(db.ListSchedules()));

api.MapPost("/schedules", (ScheduleCreateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.TargetId) ||
        string.IsNullOrWhiteSpace(req.VmMoRef) || string.IsNullOrWhiteSpace(req.RepositoryId))
    {
        return Results.BadRequest(new { error = "Ad, VM və Repository vacibdir." });
    }
    try
    {
        var created = db.CreateSchedule(req);
        return Results.Created($"/api/schedules/{created.Id}", created);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPut("/schedules/{id}/toggle", (string id, VaultDatabase db) =>
{
    var updated = db.ToggleSchedule(id);
    return updated is null ? Results.NotFound() : Results.Ok(updated);
});

api.MapPost("/schedules/{id}/run-now", async (string id, VaultDatabase db, ScheduleBackgroundService schedSvc, CancellationToken ct) =>
{
    var sched = db.GetScheduleById(id);
    if (sched is null) return Results.NotFound();
    try
    {
        var job = await schedSvc.TriggerScheduleAsync(sched, DateTime.UtcNow, ct);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/schedules/{id}", (string id, VaultDatabase db) =>
    db.DeleteSchedule(id) ? Results.NoContent() : Results.NotFound());

// === Remote Proxy Daemons ===

api.MapGet("/proxies", (VaultDatabase db) => Results.Ok(db.ListProxyServers()));

api.MapPost("/proxies", async (ProxyServerCreateRequest req, VaultDatabase db, RemoteProxyClient remote, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.BaseUrl) || string.IsNullOrWhiteSpace(req.AuthToken))
    {
        return Results.BadRequest(new { error = "Ad, URL və Token vacibdir." });
    }
    var created = db.CreateProxyServer(req);
    var secret = db.GetProxySecret(created.Id)!;
    try
    {
        var health = await remote.CheckHealthAsync(secret, ct);
        db.SaveProxyHealth(created.Id, health);
    }
    catch (Exception ex)
    {
        db.SaveProxyError(created.Id, ex.Message);
    }
    return Results.Created($"/api/proxies/{created.Id}", db.GetProxyById(created.Id));
});

api.MapPost("/proxies/{id}/test", async (string id, VaultDatabase db, RemoteProxyClient remote, CancellationToken ct) =>
{
    var secret = db.GetProxySecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var health = await remote.CheckHealthAsync(secret, ct);
        db.SaveProxyHealth(id, health);
    }
    catch (Exception ex)
    {
        db.SaveProxyError(id, ex.Message);
    }
    return Results.Ok(db.GetProxyById(id));
});

api.MapDelete("/proxies/{id}", (string id, VaultDatabase db) =>
    db.DeleteProxyServer(id) ? Results.NoContent() : Results.NotFound());

// === In-Guest Agents ===

api.MapGet("/agents", (VaultDatabase db) => Results.Ok(db.ListGuestAgents()));

api.MapPost("/agents", async (GuestAgentCreateRequest req, VaultDatabase db, GuestAgentService agentSvc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.BaseUrl) || string.IsNullOrWhiteSpace(req.AuthToken))
        return Results.BadRequest(new { error = "Ad, URL və Token vacibdir." });

    var created = db.CreateGuestAgent(req);
    var secret = db.GetGuestAgentSecret(created.Id)!;
    try
    {
        var health = await agentSvc.CheckHealthAsync(secret, ct);
        db.SaveGuestAgentHealth(created.Id, health);
    }
    catch (Exception ex)
    {
        db.SaveGuestAgentError(created.Id, ex.Message);
    }
    return Results.Created($"/api/agents/{created.Id}", db.GetGuestAgentById(created.Id));
});

api.MapPost("/agents/{id}/test", async (string id, VaultDatabase db, GuestAgentService agentSvc, CancellationToken ct) =>
{
    var secret = db.GetGuestAgentSecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var health = await agentSvc.CheckHealthAsync(secret, ct);
        db.SaveGuestAgentHealth(id, health);
    }
    catch (Exception ex)
    {
        db.SaveGuestAgentError(id, ex.Message);
    }
    return Results.Ok(db.GetGuestAgentById(id));
});

api.MapDelete("/agents/{id}", (string id, VaultDatabase db) =>
    db.DeleteGuestAgent(id) ? Results.NoContent() : Results.NotFound());

api.MapPost("/agents/{id}/backup", async (string id, AgentBackupStartRequest req, GuestAgentService agentSvc, CancellationToken ct) =>
{
    var isSystem = req.Scope is "system" or "system-raw";
    if ((!isSystem && string.IsNullOrWhiteSpace(req.SourcePath)) || string.IsNullOrWhiteSpace(req.RepositoryId))
        return Results.BadRequest(new { error = "RepositoryId (və qovluq seçilibsə SourcePath) vacibdir." });
    try
    {
        var job = await agentSvc.StartBackupAsync(id, req, ct);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/agents/{id}/restore", async (string id, AgentRestoreRequest req, GuestAgentService agentSvc, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) || string.IsNullOrWhiteSpace(req.OutDir))
        return Results.BadRequest(new { error = "RepositoryId, BackupId və OutDir vacibdir." });
    try
    {
        var outDir = await agentSvc.RestoreToAgentAsync(id, req, ct);
        return Results.Ok(new { status = "ok", outDir });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

// === Working Disks & Cloud Offload ===

api.MapGet("/storage/disks", () =>
{
    var list = new List<StorageDiskDto>();
    foreach (var d in DriveInfo.GetDrives())
    {
        try
        {
            if (!d.IsReady || d.DriveType is not (DriveType.Fixed or DriveType.Network))
                continue;
            var suggested = Path.Combine(d.RootDirectory.FullName, "DXVaultRepo");
            list.Add(new StorageDiskDto(
                Name: d.Name,
                Label: string.IsNullOrWhiteSpace(d.VolumeLabel) ? d.DriveType.ToString() : d.VolumeLabel,
                Format: d.DriveFormat,
                DriveType: d.DriveType.ToString(),
                TotalBytes: d.TotalSize,
                FreeBytes: d.AvailableFreeSpace,
                SuggestedRepoPath: suggested));
        }
        catch { /* skip inaccessible drive */ }
    }
    return Results.Ok(list);
});

api.MapGet("/cloud-targets", (VaultDatabase db) => Results.Ok(db.ListCloudTargets()));

api.MapPost("/cloud-targets", (CloudTargetCreateRequest req, VaultDatabase db) =>
{
    if (string.IsNullOrWhiteSpace(req.Name) || string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.Provider))
        return Results.BadRequest(new { error = "Ad, Repository və Provider vacibdir." });

    var prov = req.Provider.Trim().ToLowerInvariant();
    var summary = prov switch
    {
        "local-copy" => req.DestPath?.Trim() ?? "",
        "s3" => $"{req.Endpoint} / {req.Bucket}/{req.Prefix}".Trim('/'),
        "gdrive" => $"Google Drive (folder={req.FolderId ?? "root"})",
        "onedrive" => $"OneDrive ({req.FolderId ?? "DXVaultRepo"})",
        _ => prov
    };

    var cfgJson = JsonSerializer.Serialize(new
    {
        provider = prov,
        dest_path = req.DestPath?.Trim(),
        endpoint = req.Endpoint?.Trim(),
        region = req.Region?.Trim(),
        bucket = req.Bucket?.Trim(),
        prefix = req.Prefix?.Trim(),
        access_key = req.AccessKey?.Trim(),
        secret_key = req.SecretKey,
        client_id = req.ClientId?.Trim(),
        client_secret = req.ClientSecret,
        refresh_token = req.RefreshToken,
        tenant_id = req.TenantId?.Trim(),
        folder_id = req.FolderId?.Trim()
    });

    try
    {
        var created = db.CreateCloudTarget(req, summary, cfgJson);
        return Results.Created($"/api/cloud-targets/{created.Id}", created);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/cloud-targets/{id}/sync", async (string id, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    var secret = db.GetCloudTargetSecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var stats = await proxy.SyncCloudAsync(secret.RepositoryPath, secret.ConfigJson, ct);
        db.SaveCloudSyncSuccess(id, stats);
        return Results.Ok(db.GetCloudTargetById(id));
    }
    catch (Exception ex)
    {
        db.SaveCloudSyncError(id, ex.Message);
        return Results.BadRequest(new { error = ex.Message, target = db.GetCloudTargetById(id) });
    }
});

api.MapPost("/cloud-targets/{id}/pull", async (string id, CloudPullRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.LocalDir))
        return Results.BadRequest(new { error = "LocalDir vacibdir." });
    var secret = db.GetCloudTargetSecret(id);
    if (secret is null) return Results.NotFound();
    try
    {
        var fullDir = Path.GetFullPath(req.LocalDir.Trim());
        var stats = await proxy.PullCloudAsync(fullDir, secret.ConfigJson, ct);
        return Results.Ok(new { localDir = fullDir, stats });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapDelete("/cloud-targets/{id}", (string id, VaultDatabase db) =>
    db.DeleteCloudTarget(id) ? Results.NoContent() : Results.NotFound());

api.MapPost("/backups/start", (StartBackupRequest req, BackupExecutionService svc) =>
{
    if (string.IsNullOrWhiteSpace(req.TargetId) || string.IsNullOrWhiteSpace(req.VmMoRef) || string.IsNullOrWhiteSpace(req.RepositoryId))
    {
        return Results.BadRequest(new { error = "TargetId, VmMoRef və RepositoryId vacibdir." });
    }
    try
    {
        var job = svc.StartBackup(req);
        return Results.Accepted($"/api/jobs/{job.Id}", job);
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

api.MapPost("/restore", async (RestoreRequest req, VaultDatabase db, IProxyRunner proxy, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId) || string.IsNullOrWhiteSpace(req.OutDir))
    {
        return Results.BadRequest(new { error = "RepositoryId, BackupId və OutDir vacibdir." });
    }
    var secret = db.GetRepositorySecret(req.RepositoryId);
    if (secret is null) return Results.NotFound(new { error = "Repository tapılmadı." });

    try
    {
        var fullOut = Path.GetFullPath(req.OutDir.Trim());
        var output = await proxy.RestoreBackupAsync(secret.Path, secret.PlainPassphrase, req.BackupId, fullOut, ct);
        return Results.Ok(new { message = output, outDir = fullOut });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { error = ex.Message });
    }
});

app.Run();
