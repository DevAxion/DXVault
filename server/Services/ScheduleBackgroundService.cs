using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class ScheduleBackgroundService : BackgroundService
{
    private readonly VaultDatabase _db;
    private readonly BackupExecutionService _backups;
    private readonly IProxyRunner _proxy;
    private readonly ILogger<ScheduleBackgroundService> _logger;

    public ScheduleBackgroundService(
        VaultDatabase db,
        BackupExecutionService backups,
        IProxyRunner proxy,
        ILogger<ScheduleBackgroundService> logger)
    {
        _db = db;
        _backups = backups;
        _proxy = proxy;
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

            await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);
        }
    }

    public async Task<BackupJobDto> TriggerScheduleAsync(ScheduleDto sched, DateTime utcNow, CancellationToken ct)
    {
        _db.MarkScheduleExecuted(sched, utcNow);

        var job = _backups.StartBackup(new StartBackupRequest(
            TargetId: sched.TargetId,
            VmMoRef: sched.VmMoRef,
            RepositoryId: sched.RepositoryId,
            Quiesce: sched.Quiesce,
            Mode: sched.Mode
        ));

        // Watch job completion in background, then apply GFS retention + GC automatically.
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(5), ct);
                var current = _db.GetBackupJob(job.Id);
                if (current is null) return;
                if (current.Status is "Succeeded")
                {
                    await ApplyScheduleRetentionAsync(sched, ct);
                    return;
                }
                if (current.Status is "Failed" or "Cancelled" or "Interrupted")
                {
                    return;
                }
            }
        }, ct);

        return job;
    }

    public async Task<ProxyRetentionResult?> ApplyScheduleRetentionAsync(ScheduleDto sched, CancellationToken ct)
    {
        var repo = _db.GetRepositorySecret(sched.RepositoryId);
        if (repo is null) return null;

        var res = await _proxy.ApplyRetentionAndGCAsync(
            repo.Path,
            repo.PlainPassphrase,
            sched.VmMoRef,
            sched.KeepLast,
            sched.KeepDaily,
            sched.KeepWeekly,
            sched.KeepMonthly,
            ct);

        _logger.LogInformation(
            "Retention for schedule {Name} ({VmName}): deleted={Deleted}, reclaimed={Reclaimed}B",
            sched.Name,
            sched.VmName,
            res.DeletedBackupIds?.Count ?? 0,
            res.Gc?.BytesReclaimed ?? 0);

        return res;
    }
}
