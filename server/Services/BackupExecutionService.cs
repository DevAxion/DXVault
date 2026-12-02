using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class BackupExecutionService
{
    private readonly VaultDatabase _db;
    private readonly IProxyRunner _proxy;
    private readonly ILogger<BackupExecutionService> _logger;

    public BackupExecutionService(VaultDatabase db, IProxyRunner proxy, ILogger<BackupExecutionService> logger)
    {
        _db = db;
        _proxy = proxy;
        _logger = logger;
    }

    public BackupJobDto StartBackup(StartBackupRequest req)
    {
        var target = _db.GetTargetSecret(req.TargetId)
            ?? throw new InvalidOperationException("Target tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");
        var vm = _db.GetVmByTargetAndMoRef(req.TargetId, req.VmMoRef)
            ?? throw new InvalidOperationException("VM tapılmadı. Əvvəlcə target-i sinxronlaşdırın.");

        var job = _db.CreateBackupJob(target.Id, target.Name, vm.MoRef, vm.Name, repo.Id, repo.Name);

        _ = Task.Run(async () =>
        {
            try
            {
                _logger.LogInformation("Starting backup job {JobId} for VM {VmName} -> {RepoName}",
                    job.Id, vm.Name, repo.Name);
                var result = await _proxy.RunBackupAsync(
                    target, vm.MoRef, repo.Path, repo.PlainPassphrase, req.Quiesce, CancellationToken.None);
                _db.CompleteBackupJobSuccess(job.Id, result);
                _logger.LogInformation("Backup job {JobId} succeeded: backupId={BackupId}",
                    job.Id, result.Stats.BackupId);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Backup job {JobId} failed", job.Id);
                _db.CompleteBackupJobError(job.Id, ex.Message);
            }
        });

        return job;
    }
}
