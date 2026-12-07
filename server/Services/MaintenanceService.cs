using System.Collections.Concurrent;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>
/// Background housekeeping:
///  * repository disk-fill alerts (80% warning, 90% critical; once per level per day),
///  * daily consistent backup of the control-plane database + data-protection keys,
///  * repository integrity verification jobs,
///  * orphan DXVault snapshot cleanup after failed / cancelled VM backups (VMware + Azure).
/// </summary>
public sealed class MaintenanceService(
    VaultDatabase db,
    IProxyRunner proxy,
    RepositoryLockService repoLocks,
    IConfiguration config,
    IHostEnvironment env,
    ILogger<MaintenanceService> logger) : BackgroundService
{
    public const double WarnPercent = 80;
    public const double CriticalPercent = 90;
    private const int DbBackupsToKeep = 7;

    private readonly ConcurrentDictionary<string, (string Level, DateOnly Day)> _diskAlerts = new();
    private readonly ConcurrentDictionary<string, RepoVerifyStatusDto> _verify = new();
    private DateOnly _lastDbBackup;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken); } catch (OperationCanceledException) { return; }
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await CheckRepositoryDisksAsync(); }
            catch (Exception ex) { logger.LogWarning(ex, "Repository disk check failed"); }

            try { BackupControlPlaneIfDue(); }
            catch (Exception ex) { logger.LogWarning(ex, "Control-plane DB backup failed"); }

            try { await Task.Delay(TimeSpan.FromMinutes(15), stoppingToken); } catch (OperationCanceledException) { return; }
        }
    }

    // ---------- Disk fill alerts ----------

    public static string? FillLevel(double percent) =>
        percent >= CriticalPercent ? "CRITICAL" : percent >= WarnPercent ? "WARN" : null;

    public async Task CheckRepositoryDisksAsync()
    {
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        foreach (var repo in db.ListRepositories())
        {
            var space = await VolumeSpace.ProbeAsync(repo.Path, TimeSpan.FromSeconds(5));
            if (space is not { Total: > 0 } s) continue;
            var pct = (s.Total - s.Free) * 100.0 / s.Total;
            var level = FillLevel(pct);
            if (level is null)
            {
                _diskAlerts.TryRemove(repo.Id, out _);
                continue;
            }
            if (_diskAlerts.TryGetValue(repo.Id, out var prev) && prev.Day == today && (prev.Level == level || prev.Level == "CRITICAL"))
                continue; // already alerted today at this (or a higher) level

            _diskAlerts[repo.Id] = (level, today);
            var free = FormatBytes(s.Free);
            var msg = level == "CRITICAL"
                ? $"Repository '{repo.Name}' diski {pct:0}% doludur (yalnız {free} boş). Yeni backup-lar uğursuz ola bilər — köhnə backup-ları silin, GC işlədin və ya disk əlavə edin. Yol: {repo.Path}"
                : $"Repository '{repo.Name}' diski {pct:0}% doludur ({free} boş). Retention-u yoxlayın və ya tutumu artırın. Yol: {repo.Path}";
            db.RecordSecurityEvent(level, "REPO_DISK_FULL", msg); // WARN/CRITICAL events are e-mailed by EmailAlertService
            logger.LogWarning("Repository {Repo} disk at {Pct:0}%", repo.Name, pct);
        }
    }

    // ---------- Control-plane database backup ----------

    public string DbBackupDirectory
    {
        get
        {
            var dataRel = config["DXVault:DataDirectory"] ?? "data";
            var dataDir = Path.IsPathRooted(dataRel) ? dataRel : Path.Combine(env.ContentRootPath, dataRel);
            return Path.Combine(dataDir, "db-backups");
        }
    }

    private void BackupControlPlaneIfDue()
    {
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        if (_lastDbBackup == today) return;
        BackupControlPlaneNow();
        _lastDbBackup = today;
    }

    /// <summary>Writes db-backups/yyyyMMdd/{dxvault.db, keys/}. Both are needed: credentials in the DB are encrypted with the keys.</summary>
    public string BackupControlPlaneNow()
    {
        var root = DbBackupDirectory;
        CreatePrivateDirectory(root);
        var dir = Path.Combine(root, DateTime.UtcNow.ToString("yyyyMMdd"));
        CreatePrivateDirectory(dir);

        db.BackupTo(Path.Combine(dir, "dxvault.db"));

        var keysSrc = Path.Combine(Path.GetDirectoryName(root)!, "keys");
        if (Directory.Exists(keysSrc))
        {
            var keysDst = Path.Combine(dir, "keys");
            CreatePrivateDirectory(keysDst);
            foreach (var f in Directory.GetFiles(keysSrc, "*.xml"))
                File.Copy(f, Path.Combine(keysDst, Path.GetFileName(f)), overwrite: true);
        }

        foreach (var old in Directory.GetDirectories(root).OrderByDescending(d => d, StringComparer.Ordinal).Skip(DbBackupsToKeep))
        {
            try { Directory.Delete(old, recursive: true); } catch { /* ignore */ }
        }
        logger.LogInformation("Control-plane backup written to {Dir}", dir);
        return dir;
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(path);
        else Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    // ---------- Repository verification ----------

    public IReadOnlyCollection<RepoVerifyStatusDto> ListVerifyStatus() => _verify.Values.ToList();

    public RepoVerifyStatusDto StartVerify(string repositoryId, bool quick)
    {
        var repo = db.GetRepositorySecret(repositoryId) ?? throw new KeyNotFoundException("Repository tapılmadı.");
        if (_verify.TryGetValue(repositoryId, out var cur) && cur.State == "running")
            throw new InvalidOperationException("Bu repository üçün yoxlama artıq gedir.");

        var status = new RepoVerifyStatusDto(repositoryId, "running", quick, DateTime.UtcNow.ToString("O"), null, null, null);
        _verify[repositoryId] = status;

        _ = Task.Run(async () =>
        {
            try
            {
                // Same lock as backups/GC so packs do not change underneath the check.
                await using var repoLock = await repoLocks.AcquireAsync(repo.Path, CancellationToken.None);
                var res = await proxy.VerifyRepositoryAsync(repo.Path, repo.PlainPassphrase, quick, CancellationToken.None);
                _verify[repositoryId] = status with { State = "done", FinishedUtc = DateTime.UtcNow.ToString("O"), Result = res };
                if (res.Ok)
                {
                    db.RecordSecurityEvent("INFO", "REPO_VERIFY_OK",
                        $"Repository '{repo.Name}' yoxlandı ({(quick ? "sürətli" : "tam")}): {res.Manifests} backup, {res.ChunksChecked} chunk, problem yoxdur.");
                }
                else
                {
                    var first = res.Errors is { Count: > 0 } ? "\nİlk xəta: " + res.Errors[0] : "";
                    db.RecordSecurityEvent("CRITICAL", "REPO_VERIFY_FAILED",
                        $"Repository '{repo.Name}' yoxlaması PROBLEM tapdı: itkin chunk={res.MissingChunks}, zədəli chunk={res.CorruptChunks}, qırıq zəncir={res.BrokenChains}, oxunmayan manifest={res.ManifestErrors}.{first}");
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Repository verify failed for {Repo}", repo.Name);
                _verify[repositoryId] = status with { State = "error", FinishedUtc = DateTime.UtcNow.ToString("O"), Error = ex.Message };
            }
        });
        return status;
    }

    // ---------- Orphan snapshot cleanup ----------

    private static readonly HashSet<string> NonVsphereTypes = new(StringComparer.OrdinalIgnoreCase)
        { "proxmox", "aws", "kvm", "hyperv", "ssh" };

    public static bool SupportsSnapshotCleanup(TargetSecretRecord target, string? mode) =>
        !NonVsphereTypes.Contains(target.TargetType ?? "") && !string.Equals(mode, "ssh", StringComparison.OrdinalIgnoreCase);

    /// <summary>Removes leftover dxvault-* snapshots on the VM. Returns the proxy's action log.</summary>
    public async Task<List<string>> CleanupOrphanSnapshotsAsync(TargetSecretRecord target, string vmMoRef, string vmName, CancellationToken ct)
    {
        var actions = await proxy.CleanupVmSnapshotsAsync(target, vmMoRef, ct);
        var removed = actions.Where(a => a.StartsWith("Removed snapshot", StringComparison.Ordinal)).ToList();
        var failed = actions.Where(a => a.Contains("failed", StringComparison.OrdinalIgnoreCase)).ToList();
        if (removed.Count > 0)
            db.RecordSecurityEvent("INFO", "SNAPSHOT_CLEANUP", $"{vmName}: {removed.Count} yetim DXVault snapshot silindi.\n{string.Join("\n", removed)}", vmName);
        if (failed.Count > 0)
            db.RecordSecurityEvent("WARN", "SNAPSHOT_CLEANUP_FAILED", $"{vmName}: snapshot təmizliyi tam alınmadı — vSphere-də əl ilə yoxlayın.\n{string.Join("\n", failed)}", vmName);
        return actions;
    }

    private static string FormatBytes(long b)
    {
        string[] u = ["B", "KB", "MB", "GB", "TB", "PB"];
        double v = b; var i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return $"{v:0.#} {u[i]}";
    }
}
