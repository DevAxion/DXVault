using System.Collections.Concurrent;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class ScheduleBackgroundService : BackgroundService
{
    private readonly VaultDatabase _db;
    private readonly BackupExecutionService _backups;
    private readonly GuestAgentService _agents;
    private readonly IProxyRunner _proxy;
    private readonly RepositoryLockService _repoLocks;
    private readonly ILogger<ScheduleBackgroundService> _logger;
    private readonly ConcurrentDictionary<string, byte> _inFlightSchedules = new();

    public ScheduleBackgroundService(
        VaultDatabase db,
        BackupExecutionService backups,
        GuestAgentService agents,
        IProxyRunner proxy,
        RepositoryLockService repoLocks,
        ILogger<ScheduleBackgroundService> logger)
    {
        _db = db;
        _backups = backups;
        _agents = agents;
        _proxy = proxy;
        _repoLocks = repoLocks;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var now = DateTime.UtcNow;
                var due = _db.GetDueSchedules(now);
                foreach (var sched in due)
                {
                    if (_inFlightSchedules.ContainsKey(sched.Id))
                        continue;
                    // The previous run (scheduled or started by hand) has not finished:
                    // do not start a second one. The plan stays due and runs as soon as it ends.
                    if (PreviousRunStillActive(sched))
                        continue;
                    await TriggerScheduleAsync(sched, now, stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Scheduler tick error");
            }

            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }

    public async Task<BackupJobDto> TriggerScheduleAsync(ScheduleDto sched, DateTime utcNow, CancellationToken ct)
    {
        if (!_inFlightSchedules.TryAdd(sched.Id, 0))
        {
            throw new InvalidOperationException($"Plan '{sched.Name}' üçün əvvəlki backup hələ davam edir.");
        }

        try
        {
            _db.MarkScheduleExecuted(sched, utcNow);
            var isAgent = string.Equals(sched.SourceKind, "agent", StringComparison.OrdinalIgnoreCase);
            // Azure VM backups are always standalone fulls (azure-vhd): synthetic/active periodic full does not apply.
            var periodicDue = !(!isAgent && IsAzureTarget(sched.TargetId)) && VaultDatabase.ShouldTriggerPeriodicFull(sched, utcNow);
            var effectiveMode = (!isAgent && periodicDue && sched.PeriodicFullMode is "daily_active" or "weekly_active")
                ? (string.Equals(sched.Mode, "full", StringComparison.OrdinalIgnoreCase) ? "full" : "cbt-full")
                : sched.Mode;

            BackupJobDto job = isAgent
                ? await _agents.StartBackupAsync(sched.TargetId, new AgentBackupStartRequest(
                    Scope: sched.Mode,
                    SourcePath: sched.SourcePath,
                    RepositoryId: sched.RepositoryId,
                    UseSnapshot: sched.UseSnapshot
                ), ct)
                : _backups.StartBackup(new StartBackupRequest(
                    TargetId: sched.TargetId,
                    VmMoRef: sched.VmMoRef,
                    RepositoryId: sched.RepositoryId,
                    Quiesce: sched.Quiesce,
                    Mode: effectiveMode,
                    Transport: sched.Transport
                ));

            // Watch job completion in background, then create optional Synthetic Full, apply GFS retention + GC + optional Auto Cloud Sync.
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        await Task.Delay(TimeSpan.FromSeconds(3));
                        var current = _db.GetBackupJob(job.Id);
                        if (current is null) return;
                        if (current.Status is "Succeeded")
                        {
                            if (periodicDue && sched.PeriodicFullMode is "daily_active" or "weekly_active")
                            {
                                _db.MarkScheduleFullExecuted(sched.Id, DateTime.UtcNow);
                            }
                            else if (periodicDue
                                && sched.PeriodicFullMode is "daily_synthetic" or "weekly_synthetic"
                                && !string.IsNullOrWhiteSpace(current.BackupId))
                            {
                                await RunScheduleSyntheticFullAsync(sched, current.BackupId, CancellationToken.None);
                            }

                            await ApplyScheduleRetentionAsync(sched, current.VmMoRef, CancellationToken.None);
                            if (sched.AutoCloudSync)
                            {
                                await RunScheduleCloudSyncAsync(sched, CancellationToken.None);
                            }
                            return;
                        }
                        if (current.Status is "Failed" or "Cancelled" or "Interrupted")
                        {
                            return;
                        }
                    }
                }
                finally
                {
                    _inFlightSchedules.TryRemove(sched.Id, out _);
                    // Refresh next run after CDP job completes so fast RPO interval starts cleanly from finish.
                    if (string.Equals(sched.ScheduleType, "cdp", StringComparison.OrdinalIgnoreCase))
                        _db.MarkScheduleExecuted(sched, DateTime.UtcNow);
                }
            });

            return job;
        }
        catch
        {
            _inFlightSchedules.TryRemove(sched.Id, out _);
            throw;
        }
    }

    private readonly ConcurrentDictionary<string, string> _skipLogged = new();

    private bool PreviousRunStillActive(ScheduleDto sched)
    {
        var isAgent = string.Equals(sched.SourceKind, "agent", StringComparison.OrdinalIgnoreCase);
        string targetId, key;
        if (isAgent)
        {
            targetId = $"agent:{sched.TargetId}";
            key = sched.Mode switch
            {
                "fileshare" => sched.VmMoRef,
                "system" or "system-raw" => sched.Mode,
                _ => sched.SourcePath ?? "",
            };
        }
        else
        {
            targetId = sched.TargetId;
            key = sched.VmMoRef;
        }
        var active = _db.GetActiveBackupJob(targetId, key);
        if (active is null)
        {
            _skipLogged.TryRemove(sched.Id, out _);
            return false;
        }
        if (_skipLogged.TryAdd(sched.Id, active.Id))
        {
            _logger.LogInformation(
                "Schedule {Name}: previous job {JobId} is still {Status}; next run waits until it finishes.",
                sched.Name, active.Id, active.Status);
        }
        return true;
    }

    private bool IsAzureTarget(string targetId) =>
        string.Equals(_db.GetTargetSecret(targetId)?.TargetType, "azure", StringComparison.OrdinalIgnoreCase);

    private async Task RunScheduleSyntheticFullAsync(ScheduleDto sched, string sourceBackupId, CancellationToken ct)
    {
        var repo = _db.GetRepositorySecret(sched.RepositoryId);
        if (repo is null) return;

        try
        {
            await using var repoLock = await _repoLocks.AcquireAsync(repo.Path, ct);
            var res = await _proxy.SynthesizeFullAsync(repo.Path, repo.PlainPassphrase, sourceBackupId, ct);
            _db.MarkScheduleFullExecuted(sched.Id, DateTime.UtcNow);
            _logger.LogInformation(
                "Synthetic Full created for schedule {Name} ({VmName}): source={Source}, synth={SynthId}, unique={Unique}B",
                sched.Name,
                sched.VmName,
                sourceBackupId,
                res.Manifest.BackupId,
                res.Stats.UniqueChunks);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Synthetic Full creation failed for schedule {Name} (source={BackupId})", sched.Name, sourceBackupId);
        }
    }

    public async Task<ProxyRetentionResult?> ApplyScheduleRetentionAsync(ScheduleDto sched, string? vmMoRefOverride, CancellationToken ct)
    {
        var repo = _db.GetRepositorySecret(sched.RepositoryId);
        if (repo is null) return null;

        await using var repoLock = await _repoLocks.AcquireAsync(repo.Path, ct);
        var res = await _proxy.ApplyRetentionAndGCAsync(
            repo.Path,
            repo.PlainPassphrase,
            string.IsNullOrWhiteSpace(vmMoRefOverride) ? sched.VmMoRef : vmMoRefOverride,
            sched.KeepLast,
            sched.KeepDaily,
            sched.KeepWeekly,
            sched.KeepMonthly,
            ct,
            sched.KeepYearly,
            sched.KeepWithinDays);

        _logger.LogInformation(
            "Retention for schedule {Name} ({VmName}): deleted={Deleted}, reclaimed={Reclaimed}B",
            sched.Name,
            sched.VmName,
            res.DeletedBackupIds?.Count ?? 0,
            res.Gc?.BytesReclaimed ?? 0);

        return res;
    }

    private async Task RunScheduleCloudSyncAsync(ScheduleDto sched, CancellationToken ct)
    {
        var targets = _db.ListCloudTargetsForRepository(sched.RepositoryId);
        foreach (var target in targets)
        {
            try
            {
                var stats = await _proxy.SyncCloudAsync(target.RepositoryPath, target.ConfigJson, ct);
                _db.SaveCloudSyncSuccess(target.Id, stats);
                _logger.LogInformation(
                    "Auto cloud sync for schedule {ScheduleName} -> {CloudTarget} ({Provider}): uploaded={Uploaded}files",
                    sched.Name, target.Name, target.Provider, stats.FilesUploaded);
            }
            catch (Exception ex)
            {
                _db.SaveCloudSyncError(target.Id, ex.Message);
                _logger.LogWarning(ex, "Auto cloud sync failed for {CloudTarget}", target.Name);
            }
        }
    }
}
