using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>
/// Veeam-style file share protection: share discovery on agents, restore points, catalog browsing,
/// per-file version history, and the three restore modes (files &amp; folders, rollback, entire share) plus ZIP download.
/// Backups themselves run through <see cref="GuestAgentService.StartBackupAsync"/> with scope "fileshare".
/// </summary>
public sealed class FileShareService(
    VaultDatabase db,
    IProxyRunner proxy,
    LocalCliProxyRunner local,
    ILogger<FileShareService> logger)
{
    public static readonly string[] Modes = ["files", "rollback", "share"];
    public static readonly string[] Conflicts = ["overwrite", "keepboth", "ifolder", "skip"];

    private readonly ConcurrentDictionary<string, CancellationTokenSource> _running = new();

    public async Task<JsonElement> ListAgentSharesAsync(string agentId, CancellationToken ct)
    {
        var agent = db.GetGuestAgentSecret(agentId) ?? throw new KeyNotFoundException("Agent tapılmadı.");
        var json = await local.RunFileShareJsonAsync("fileshare-shares", [], agent, null, TimeSpan.FromSeconds(70), ct);
        return JsonDocument.Parse(json).RootElement.Clone();
    }

    /// <summary>Restore points of a share across all repositories (or one), newest first.</summary>
    public async Task<List<object>> ListRestorePointsAsync(FileShareDto share, string? repositoryId, CancellationToken ct)
    {
        var repos = db.ListRepositories().Where(r => repositoryId is null || r.Id == repositoryId).ToList();
        var points = new List<(DateTime When, object Dto)>();
        foreach (var r in repos)
        {
            var secret = db.GetRepositorySecret(r.Id);
            if (secret is null) continue;
            List<ProxyBackupManifest> list;
            try { list = await proxy.ListBackupsAsync(secret.Path, secret.PlainPassphrase, ct); }
            catch (Exception ex)
            {
                logger.LogWarning("Restore points of {Share} in {Repo} unavailable: {Error}", share.Name, r.Name, ex.Message);
                continue;
            }
            foreach (var m in list.Where(m => m.VmMoRef == share.ManifestKey && m.DiskFormat == "fileshare"))
            {
                DateTime.TryParse(m.CreatedUtc, null, System.Globalization.DateTimeStyles.RoundtripKind, out var when);
                points.Add((when, new
                {
                    backupId = m.BackupId,
                    createdUtc = m.CreatedUtc,
                    repositoryId = r.Id,
                    repositoryName = r.Name,
                    locked = !string.IsNullOrEmpty(m.LockedUntilUtc),
                    entropyAlert = m.EntropyAlert,
                    stats = m.FileShare,
                }));
            }
        }
        return points.OrderByDescending(p => p.When).Select(p => p.Dto).ToList();
    }

    public async Task<JsonElement> BrowseAsync(string repositoryId, string backupId, string? dir, string? search, CancellationToken ct)
    {
        var repo = db.GetRepositorySecret(repositoryId) ?? throw new KeyNotFoundException("Repository tapılmadı.");
        var args = new List<string> { "--repo", repo.Path, "--backup", backupId };
        if (!string.IsNullOrWhiteSpace(dir)) { args.Add("--dir"); args.Add(dir); }
        if (!string.IsNullOrWhiteSpace(search)) { args.Add("--search"); args.Add(search); }
        var json = await local.RunFileShareJsonAsync("fileshare-browse", args, null, repo.PlainPassphrase, TimeSpan.FromMinutes(2), ct);
        return JsonDocument.Parse(json).RootElement.Clone();
    }

    public async Task<JsonElement> VersionsAsync(FileShareDto share, string repositoryId, string path, CancellationToken ct)
    {
        var repo = db.GetRepositorySecret(repositoryId) ?? throw new KeyNotFoundException("Repository tapılmadı.");
        var json = await local.RunFileShareJsonAsync("fileshare-versions",
            ["--repo", repo.Path, "--share-key", share.Id, "--path", path], null, repo.PlainPassphrase, TimeSpan.FromMinutes(3), ct);
        return JsonDocument.Parse(json).RootElement.Clone();
    }

    /// <summary>True when the restore can overwrite or move live data (needs the destructive-action confirmation).</summary>
    public static bool IsDestructive(FileShareRestoreRequest req) =>
        !req.DryRun && (req.Mode == "rollback" || req.DeleteNew || req.Conflict == "overwrite");

    public static string? Validate(FileShareRestoreRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.RepositoryId) || string.IsNullOrWhiteSpace(req.BackupId))
            return "RepositoryId və BackupId vacibdir.";
        if (!Modes.Contains(req.Mode)) return "Mode: files, rollback və ya share olmalıdır.";
        if (!Conflicts.Contains(req.Conflict)) return "Conflict: overwrite, keepboth, ifolder və ya skip olmalıdır.";
        if (req.Mode == "files" && req.Paths is not { Count: > 0 }) return "Ən azı bir fayl və ya qovluq seçin.";
        if (req.Mode == "rollback" && (!string.IsNullOrWhiteSpace(req.Root) || !string.IsNullOrWhiteSpace(req.TargetAgentId)))
            return "Rollback yalnız orijinal yerə edilir.";
        if (req.DeleteNew && req.Mode != "rollback") return "'Yeni faylları sil' yalnız rollback üçündür.";
        return null;
    }

    private List<string> RestoreArgs(FileShareDto share, FileShareRestoreRequest req, RepositorySecretRecord repo)
    {
        var args = new List<string>
        {
            "--repo", repo.Path, "--backup", req.BackupId, "--mode", req.Mode,
            "--conflict", req.Conflict, "--root", string.IsNullOrWhiteSpace(req.Root) ? share.Path : req.Root.Trim(),
        };
        if (req.DeleteNew) args.Add("--delete-new");
        if (req.DryRun) args.Add("--dry-run");
        return args;
    }

    private (GuestAgentSecretRecord Agent, RepositorySecretRecord Repo) Resolve(FileShareDto share, FileShareRestoreRequest req)
    {
        var agentId = string.IsNullOrWhiteSpace(req.TargetAgentId) ? share.AgentId : req.TargetAgentId;
        var agent = db.GetGuestAgentSecret(agentId) ?? throw new KeyNotFoundException("Hədəf agent tapılmadı.");
        var repo = db.GetRepositorySecret(req.RepositoryId) ?? throw new KeyNotFoundException("Repository tapılmadı.");
        return (agent, repo);
    }

    /// <summary>Dry run: what a restore/rollback would change, without touching the share.</summary>
    public async Task<JsonElement> PreviewAsync(FileShareDto share, FileShareRestoreRequest req, CancellationToken ct)
    {
        var (agent, repo) = Resolve(share, req with { DryRun = true });
        var json = await local.RunFileShareJsonAsync("fileshare-restore", RestoreArgs(share, req with { DryRun = true }, repo),
            agent, repo.PlainPassphrase, TimeSpan.FromMinutes(10), ct, req.Paths);
        return JsonDocument.Parse(json).RootElement.Clone();
    }

    /// <summary>Starts the restore as a job (visible in Jobs), returns it immediately.</summary>
    public BackupJobDto StartRestore(FileShareDto share, FileShareRestoreRequest req, string? user)
    {
        var (agent, repo) = Resolve(share, req);
        var modeLabel = req.Mode switch { "rollback" => "Rollback", "share" => "Bütün share", _ => $"{req.Paths?.Count ?? 0} element" };
        var target = string.IsNullOrWhiteSpace(req.Root) ? share.Path : req.Root!.Trim();
        var job = db.CreateRestoreJob(
            targetId: $"agent:{agent.Id}",
            targetName: agent.LocalRoot is null ? $"Agent: {agent.Name}" : agent.Name,
            vmName: $"{share.Name}: {modeLabel} → {target}",
            repoId: repo.Id,
            repoName: repo.Name,
            backupId: req.BackupId);
        var cts = new CancellationTokenSource();
        _running[job.Id] = cts;

        db.RecordSecurityEvent(req.Mode == "rollback" || req.DeleteNew ? "WARN" : "INFO", "FILESHARE_RESTORE",
            $"{user ?? "admin"}: {share.Name} → {modeLabel}, hədəf {agent.Name}:{target}, konflikt={req.Conflict}{(req.DeleteNew ? ", yeni fayllar karantinə" : "")} (backup {req.BackupId}).",
            share.Name, req.BackupId);

        _ = Task.Run(async () =>
        {
            try
            {
                var json = await local.RunFileShareJsonAsync("fileshare-restore", RestoreArgs(share, req, repo),
                    agent, repo.PlainPassphrase, TimeSpan.FromHours(10), cts.Token, req.Paths);
                using var doc = JsonDocument.Parse(json);
                var (summary, bytes) = Summarize(doc.RootElement);
                db.CompleteRestoreJobSuccess(job.Id, new DirectRestoreResult(agent.Name, req.BackupId, target, 1, false), bytes, summary);
            }
            catch (ProxyCommandException ex)
            {
                db.CompleteBackupJobError(job.Id, ex.Message, ex.LogOutput);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "File share restore {Job} failed", job.Id);
                db.CompleteBackupJobError(job.Id, ex.Message);
            }
            finally
            {
                _running.TryRemove(job.Id, out _);
                cts.Dispose();
            }
        });
        return job;
    }

    public static (string Summary, long Bytes) Summarize(JsonElement root)
    {
        var sb = new StringBuilder();
        long bytes = root.TryGetProperty("restore_bytes", out var rb) ? rb.GetInt64() : 0;
        if (root.TryGetProperty("report", out var rep) && rep.ValueKind == JsonValueKind.Object)
        {
            sb.AppendLine($"Yazıldı: {Int(rep, "written")}, ad dəyişdirilib (_RESTORED): {Int(rep, "renamed")}, ötürüldü: {Int(rep, "skipped")}, qovluq: {Int(rep, "dirs")}");
            if (rep.TryGetProperty("bytes", out var b)) bytes = b.GetInt64();
            if (rep.TryGetProperty("errors", out var errs) && errs.ValueKind == JsonValueKind.Array)
                foreach (var e in errs.EnumerateArray().Take(20)) sb.AppendLine("XƏTA: " + e.GetString());
        }
        if (root.TryGetProperty("unchanged_files", out var un) && un.GetInt32() > 0)
            sb.AppendLine($"Dəyişməyən (toxunulmadı): {un.GetInt32()}");
        if (root.TryGetProperty("prune", out var pr) && pr.ValueKind == JsonValueKind.Object)
        {
            sb.AppendLine($"Yeni fayllar karantinə köçürüldü: {Int(pr, "moved")} → {(pr.TryGetProperty("moved_to", out var mt) ? mt.GetString() : "")}");
            if (pr.TryGetProperty("errors", out var errs) && errs.ValueKind == JsonValueKind.Array)
                foreach (var e in errs.EnumerateArray().Take(20)) sb.AppendLine("XƏTA: " + e.GetString());
        }
        return (sb.ToString().Trim(), bytes);

        static int Int(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetInt32() : 0;
    }

    public Task StreamZipAsync(string repositoryId, string backupId, IReadOnlyList<string> paths, Stream destination, CancellationToken ct)
    {
        var repo = db.GetRepositorySecret(repositoryId) ?? throw new KeyNotFoundException("Repository tapılmadı.");
        return local.StreamFileShareZipAsync(repo.Path, repo.PlainPassphrase, backupId, paths, destination, ct);
    }
}
