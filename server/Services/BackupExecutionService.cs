using System.Collections.Concurrent;
using System.Text;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class BackupExecutionService
{
    private sealed class ActiveJobState
    {
        public string TargetId { get; init; } = "";
        public string VmMoRef { get; init; } = "";
        public IProxyJobHandle? Handle { get; set; }
        public CancellationTokenSource? Cts { get; init; }
        public volatile bool CancelRequested;
    }

    private readonly VaultDatabase _db;
    private readonly IProxyRunner _proxy;
    private readonly EmailAlertService _alerts;
    private readonly RepositoryLockService _repoLocks;
    private readonly MaintenanceService _maintenance;
    private readonly ILogger<BackupExecutionService> _logger;
    private readonly ConcurrentDictionary<string, ActiveJobState> _active = new();

    public BackupExecutionService(
        VaultDatabase db,
        IProxyRunner proxy,
        EmailAlertService alerts,
        RepositoryLockService repoLocks,
        MaintenanceService maintenance,
        ILogger<BackupExecutionService> logger)
    {
        _maintenance = maintenance;
        _db = db;
        _proxy = proxy;
        _alerts = alerts;
        _repoLocks = repoLocks;
        _logger = logger;
    }

    /// <summary>True while a backup for this VM is running (its snapshot must not be touched).</summary>
    public bool IsVmBusy(string targetId, string vmMoRef) =>
        _active.Values.Any(s => s.TargetId == targetId && s.VmMoRef == vmMoRef);

    public BackupJobDto StartBackup(StartBackupRequest req)
    {
        var target = _db.GetTargetSecret(req.TargetId)
            ?? throw new InvalidOperationException("Target tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");
        var vm = _db.GetVmByTargetAndMoRef(req.TargetId, req.VmMoRef)
            ?? throw new InvalidOperationException("VM tapılmadı. Əvvəlcə target-i sinxronlaşdırın.");

        if (_active.Values.Any(s => s.TargetId == target.Id && s.VmMoRef == vm.MoRef)
            || _db.GetActiveBackupJob(target.Id, vm.MoRef) is not null)
        {
            throw new InvalidOperationException($"{vm.Name} üçün artıq aktiv backup gedir.");
        }

        var mode = req.Mode?.ToLowerInvariant() switch
        {
            "full" => "full",
            "cbt-full" => "cbt-full",
            "ssh" => "ssh",
            "auto" => "auto",
            _ => "cbt"
        };
        var transport = req.Transport?.ToLowerInvariant() switch
        {
            "san" => "san",
            "hotadd" => "hotadd",
            "nbdssl" => "nbdssl",
            "nbd" => "nbd",
            _ => "auto"
        };
        var job = _db.CreateBackupJob(target.Id, target.Name, vm.MoRef, vm.Name, repo.Id, repo.Name, mode);
        var state = new ActiveJobState { TargetId = target.Id, VmMoRef = vm.MoRef };
        _active[job.Id] = state;

        _ = Task.Run(async () =>
        {
            var succeeded = false;
            try
            {
                _logger.LogInformation("Starting backup job {JobId} for VM {VmName} -> {RepoName} (transport={Transport})",
                    job.Id, vm.Name, repo.Name, transport);

                await using var repoLock = await _repoLocks.AcquireAsync(repo.Path, CancellationToken.None);
                var result = await _proxy.RunBackupControlledAsync(
                    target,
                    vm.MoRef,
                    repo.Path,
                    repo.PlainPassphrase,
                    req.Quiesce,
                    mode,
                    prog => _db.UpdateBackupJobProgress(job.Id, prog.BytesProcessed, prog.TotalBytes, prog.Percent, prog.SpeedMbS),
                    handle =>
                    {
                        state.Handle = handle;
                        if (state.CancelRequested) _ = handle.SendCommandAsync("cancel");
                    },
                    CancellationToken.None,
                    transport);

                _db.CompleteBackupJobSuccess(job.Id, result);
                succeeded = true;
                _logger.LogInformation("Backup job {JobId} succeeded: backupId={BackupId}",
                    job.Id, result.Stats.BackupId);

                if (result.Stats.EntropyAlert)
                {
                    await HandleRansomwareAlertAsync(repo, vm.MoRef, vm.Name, result);
                }
            }
            catch (ProxyCommandException ex) when (state.CancelRequested)
            {
                _db.CompleteBackupJobCancelled(job.Id, ex.LogOutput);
                _logger.LogInformation("Backup job {JobId} cancelled cleanly.", job.Id);
            }
            catch (ProxyCommandException ex)
            {
                _logger.LogWarning("Backup job {JobId} failed: {Message}", job.Id, ex.Message);
                _db.CompleteBackupJobError(job.Id, ex.Message, ex.LogOutput);
                _alerts.NotifyBackupFailed(vm.Name, target.Name, repo.Name, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Backup job {JobId} failed", job.Id);
                if (state.CancelRequested)
                    _db.CompleteBackupJobCancelled(job.Id);
                else
                {
                    _db.CompleteBackupJobError(job.Id, ex.Message);
                    _alerts.NotifyBackupFailed(vm.Name, target.Name, repo.Name, ex.Message);
                }
            }
            finally
            {
                _active.TryRemove(job.Id, out _);
                if (!succeeded && MaintenanceService.SupportsSnapshotCleanup(target, mode) && !IsVmBusy(target.Id, vm.MoRef))
                {
                    // A killed/cancelled proxy can leave its dxvault-* snapshot behind; remove it.
                    try
                    {
                        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(12));
                        await _maintenance.CleanupOrphanSnapshotsAsync(target, vm.MoRef, vm.Name, cts.Token);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Orphan snapshot cleanup failed for {VmName}", vm.Name);
                        _db.RecordSecurityEvent("WARN", "SNAPSHOT_CLEANUP_FAILED",
                            $"{vm.Name}: uğursuz backup-dan sonra snapshot təmizliyi alınmadı ({ex.Message}). vSphere-də dxvault-* snapshot-u yoxlayın.", vm.Name);
                    }
                }
            }
        });

        return job;
    }

    public BackupJobDto StartRestoreToEsxi(RestoreToEsxiRequest req)
    {
        var target = _db.GetTargetSecret(req.TargetId)
            ?? throw new InvalidOperationException("Target tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        var job = _db.CreateRestoreJob(target.Id, target.Name, req.VmName.Trim(), repo.Id, repo.Name, req.BackupId);
        var cts = new CancellationTokenSource();
        var state = new ActiveJobState { TargetId = target.Id, VmMoRef = "restore", Cts = cts };
        _active[job.Id] = state;

        _ = Task.Run(async () =>
        {
            var logs = new StringBuilder();
            long lastBytes = 0;
            try
            {
                _logger.LogInformation("Starting direct restore job {JobId}: {BackupId} -> {TargetName}/{HostName}/{VmName}",
                    job.Id, req.BackupId, target.Name, string.IsNullOrWhiteSpace(req.HostName) ? "auto" : req.HostName, req.VmName);

                var res = await _proxy.RestoreToEsxiAsync(
                    target,
                    repo.Path,
                    repo.PlainPassphrase,
                    req,
                    cts.Token,
                    prog =>
                    {
                        if (prog.TotalBytes > 0) lastBytes = prog.TotalBytes;
                        else if (prog.BytesProcessed > lastBytes) lastBytes = prog.BytesProcessed;
                        _db.UpdateBackupJobProgress(job.Id, prog.BytesProcessed, prog.TotalBytes, prog.Percent, prog.SpeedMbS);
                    },
                    line => logs.AppendLine(line));

                _db.CompleteRestoreJobSuccess(job.Id, res, lastBytes, logs.ToString().Trim());
                _logger.LogInformation("Direct restore job {JobId} succeeded: vm={VmName} moref={MoRef}",
                    job.Id, res.VmName, res.VmMoRef);
            }
            catch (ProxyCommandException ex) when (state.CancelRequested)
            {
                _db.CompleteBackupJobCancelled(job.Id, ex.LogOutput);
            }
            catch (OperationCanceledException) when (state.CancelRequested)
            {
                _db.CompleteBackupJobCancelled(job.Id, logs.ToString().Trim());
            }
            catch (ProxyCommandException ex)
            {
                _logger.LogWarning("Direct restore job {JobId} failed: {Message}", job.Id, ex.Message);
                _db.CompleteBackupJobError(job.Id, ex.Message, ex.LogOutput);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Direct restore job {JobId} failed", job.Id);
                _db.CompleteBackupJobError(job.Id, ex.Message, logs.ToString().Trim());
            }
            finally
            {
                _active.TryRemove(job.Id, out _);
                cts.Dispose();
            }
        });

        return job;
    }

    public async Task<BackupJobDto?> PauseJobAsync(string jobId)
    {
        if (!_active.TryGetValue(jobId, out var state) || state.Handle is null)
            return null;

        await state.Handle.SendCommandAsync("pause");
        _db.UpdateBackupJobStatus(jobId, "Paused");
        return _db.GetBackupJob(jobId);
    }

    public async Task<BackupJobDto?> ResumeJobAsync(string jobId)
    {
        if (!_active.TryGetValue(jobId, out var state) || state.Handle is null)
            return null;

        await state.Handle.SendCommandAsync("resume");
        _db.UpdateBackupJobStatus(jobId, "Running");
        return _db.GetBackupJob(jobId);
    }

    public async Task<BackupJobDto?> CancelJobAsync(string jobId)
    {
        if (!_active.TryGetValue(jobId, out var state))
        {
            // Handle orphaned jobs left in DB from an interrupted server session.
            var existing = _db.GetBackupJob(jobId);
            if (existing is not null && existing.Status is "Running" or "Paused" or "Cancelling")
            {
                _db.CompleteBackupJobCancelled(jobId, existing.LogOutput);
                return _db.GetBackupJob(jobId);
            }
            return null;
        }

        state.CancelRequested = true;
        _db.UpdateBackupJobStatus(jobId, "Cancelling");

        if (state.Handle is not null)
        {
            await state.Handle.SendCommandAsync("cancel");
            // Give proxy 20s to remove ESXi snapshot gracefully before force-killing.
            _ = Task.Run(async () =>
            {
                await Task.Delay(TimeSpan.FromSeconds(20));
                if (_active.ContainsKey(jobId))
                {
                    state.Handle?.ForceKill();
                }
            });
        }
        else
        {
            state.Cts?.Cancel();
        }

        return _db.GetBackupJob(jobId);
    }

    private async Task HandleRansomwareAlertAsync(RepositorySecretRecord repo, string vmMoRef, string vmName, ProxyBackupResult res)
    {
        var msg = res.Stats.AnomalyReason ?? "Yüksək entropiya aşkarlandı — mümkün ransomware aktivliyi!";
        _db.RecordSecurityEvent("CRITICAL", "RANSOMWARE_ENTROPY", msg, vmName, res.Stats.BackupId);

        // Auto-freeze previous healthy backups of this VM for 14 days so retention cannot purge them.
        try
        {
            var all = await _proxy.ListBackupsAsync(repo.Path, repo.PlainPassphrase, CancellationToken.None);
            var healthy = all
                .Where(b => b.VmMoRef == vmMoRef && b.BackupId != res.Stats.BackupId && !b.EntropyAlert)
                .OrderByDescending(b => b.CreatedUtc)
                .Take(3)
                .ToList();

            foreach (var prev in healthy)
            {
                await _proxy.LockBackupAsync(repo.Path, repo.PlainPassphrase, prev.BackupId, 14, CancellationToken.None);
            }
            if (healthy.Count > 0)
            {
                _db.RecordSecurityEvent(
                    "INFO",
                    "AUTO_FREEZE",
                    $"Ransomware şübhəsi səbəbilə {healthy.Count} əvvəlki sağlam backup 14 gün müddətinə kilidləndi (Immutable).",
                    vmName,
                    healthy[0].BackupId);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to auto-freeze prior backups for {VmName}", vmName);
        }
    }
}
