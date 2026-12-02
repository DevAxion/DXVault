using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class InventorySyncService
{
    private readonly VaultDatabase _db;
    private readonly IProxyRunner _proxy;
    private readonly ILogger<InventorySyncService> _logger;

    public InventorySyncService(VaultDatabase db, IProxyRunner proxy, ILogger<InventorySyncService> logger)
    {
        _db = db;
        _proxy = proxy;
        _logger = logger;
    }

    public async Task<TargetDto?> SyncTargetAsync(string targetId, CancellationToken ct)
    {
        var secret = _db.GetTargetSecret(targetId);
        if (secret is null) return null;

        try
        {
            var report = await _proxy.FetchInventoryAsync(secret, ct);
            _db.SaveTargetSyncSuccess(targetId, report);
            _logger.LogInformation("Synced target {Name} ({Endpoint}): {HostCount} hosts, {VmCount} VMs",
                secret.Name, secret.Endpoint, report.Hosts?.Count ?? 0, report.Vms?.Count ?? 0);
        }
        catch (Exception ex)
        {
            _db.SaveTargetSyncError(targetId, ex.Message);
            _logger.LogWarning("Sync error for target {Name}: {Message}", secret.Name, ex.Message);
        }

        return _db.GetTargetById(targetId);
    }

    public async Task<List<TargetDto>> SyncAllAsync(CancellationToken ct)
    {
        var targets = _db.ListTargets();
        using var throttler = new SemaphoreSlim(4);

        var tasks = targets.Select(async t =>
        {
            await throttler.WaitAsync(ct);
            try
            {
                await SyncTargetAsync(t.Id, ct);
            }
            finally
            {
                throttler.Release();
            }
        });

        await Task.WhenAll(tasks);
        return _db.ListTargets();
    }
}
