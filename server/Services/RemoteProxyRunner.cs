using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class RemoteProxyClient
{
    public async Task<ProxyHealthResponse> CheckHealthAsync(ProxySecretRecord proxy, CancellationToken ct)
    {
        using var client = CreateHttpClient(proxy, TimeSpan.FromSeconds(15));
        using var res = await client.GetAsync($"{proxy.BaseUrl}/v1/health", ct);
        return await ReadJsonOrThrow<ProxyHealthResponse>(res, ct);
    }

    public async Task<ProxyInventoryReport> FetchInventoryAsync(ProxySecretRecord proxy, TargetSecretRecord target, CancellationToken ct)
    {
        using var client = CreateHttpClient(proxy, TimeSpan.FromSeconds(60));
        var body = JsonContent(new
        {
            endpoint = target.Endpoint,
            username = target.Username,
            password = target.PlainPassword,
            insecure = target.InsecureTls,
            driver = target.TargetType
        });
        using var res = await client.PostAsync($"{proxy.BaseUrl}/v1/inventory", body, ct);
        return await ReadJsonOrThrow<ProxyInventoryReport>(res, ct);
    }

    public async Task<ProxyTargetResources> FetchTargetResourcesAsync(ProxySecretRecord proxy, TargetSecretRecord target, CancellationToken ct)
    {
        using var client = CreateHttpClient(proxy, TimeSpan.FromSeconds(60));
        var body = JsonContent(new
        {
            endpoint = target.Endpoint,
            username = target.Username,
            password = target.PlainPassword,
            insecure = target.InsecureTls,
            driver = target.TargetType
        });
        using var res = await client.PostAsync($"{proxy.BaseUrl}/v1/resources", body, ct);
        return await ReadJsonOrThrow<ProxyTargetResources>(res, ct);
    }

    public async Task<DirectRestoreResult> RestoreToEsxiAsync(
        ProxySecretRecord proxy,
        TargetSecretRecord target,
        string repoPath,
        string repoPassphrase,
        RestoreToEsxiRequest req,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null)
    {
        onLog?.Invoke($"Uzaq proxy ({proxy.Name}) üzərindən restore göndərilir...");
        using var client = CreateHttpClient(proxy, TimeSpan.FromMinutes(180));
        var body = JsonContent(new
        {
            endpoint = target.Endpoint,
            username = target.Username,
            password = target.PlainPassword,
            insecure = target.InsecureTls,
            driver = target.TargetType,
            repo_path = repoPath,
            passphrase = repoPassphrase,
            backup_id = req.BackupId,
            vm_name = req.VmName,
            host_name = req.HostName ?? "",
            datastore_name = req.DatastoreName,
            network_name = req.NetworkName ?? "",
            num_cpus = Math.Max(1, req.NumCpus),
            memory_mb = Math.Max(256, req.MemoryMb),
            power_on = req.PowerOn
        });
        using var res = await client.PostAsync($"{proxy.BaseUrl}/v1/restore-esxi", body, ct);
        return await ReadJsonOrThrow<DirectRestoreResult>(res, ct);
    }

    public async Task<ProxyBackupResult> RunBackupControlledAsync(
        ProxySecretRecord proxy,
        TargetSecretRecord target,
        string vmMoRef,
        string repoPath,
        string repoPassphrase,
        bool quiesce,
        string mode,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct,
        string transport = "auto")
    {
        using var client = CreateHttpClient(proxy, TimeSpan.FromMinutes(185));
        var startBody = JsonContent(new
        {
            endpoint = target.Endpoint,
            username = target.Username,
            password = target.PlainPassword,
            insecure = target.InsecureTls,
            driver = target.TargetType,
            vm_moref = vmMoRef,
            repo_path = repoPath,
            passphrase = repoPassphrase,
            mode,
            transport = string.IsNullOrWhiteSpace(transport) ? "auto" : transport,
            quiesce
        });
        using var startRes = await client.PostAsync($"{proxy.BaseUrl}/v1/backup/start", startBody, ct);
        var started = await ReadJsonOrThrow<DaemonStartResponse>(startRes, ct);

        var handle = new RemoteJobHandle(proxy, started.JobId);
        onStarted(handle);

        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(1000, ct);
            using var pollRes = await client.GetAsync($"{proxy.BaseUrl}/v1/jobs/{started.JobId}", ct);
            var job = await ReadJsonOrThrow<DaemonJobState>(pollRes, ct);

            if (job.Progress is not null)
            {
                onProgress(job.Progress);
            }

            if (job.Status == "Succeeded")
            {
                if (job.Result is null)
                    throw new InvalidOperationException("Remote proxy returned Succeeded without result payload.");
                return job.Result with { LogOutput = job.LogOutput };
            }
            if (job.Status == "Cancelled")
            {
                throw new ProxyCommandException("Cancelled", job.LogOutput ?? "");
            }
            if (job.Status == "Failed")
            {
                throw new ProxyCommandException(job.ErrorMessage ?? "Remote proxy backup failed.", job.LogOutput ?? "");
            }
        }

        throw new OperationCanceledException(ct);
    }

    private static HttpClient CreateHttpClient(ProxySecretRecord proxy, TimeSpan timeout)
    {
        var handler = new HttpClientHandler();
        if (proxy.InsecureTls)
        {
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }
        var client = new HttpClient(handler) { Timeout = timeout };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", proxy.PlainToken);
        return client;
    }

    private static StringContent JsonContent(object payload) =>
        new(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");

    private static async Task<T> ReadJsonOrThrow<T>(HttpResponseMessage res, CancellationToken ct)
    {
        var raw = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode)
        {
            try
            {
                using var doc = JsonDocument.Parse(raw);
                if (doc.RootElement.TryGetProperty("error", out var errEl))
                    throw new InvalidOperationException(errEl.GetString() ?? $"Proxy HTTP {(int)res.StatusCode}");
            }
            catch (JsonException) { /* fallback below */ }
            throw new InvalidOperationException($"Remote proxy HTTP {(int)res.StatusCode}: {raw}");
        }
        return JsonSerializer.Deserialize<T>(raw)
            ?? throw new InvalidOperationException("Empty JSON from remote proxy.");
    }

    private sealed class RemoteJobHandle(ProxySecretRecord proxy, string daemonJobId) : IProxyJobHandle
    {
        public async Task SendCommandAsync(string command)
        {
            var action = command.Trim().ToLowerInvariant();
            if (action is not ("pause" or "resume" or "cancel")) return;
            try
            {
                using var client = CreateHttpClient(proxy, TimeSpan.FromSeconds(15));
                using var _ = await client.PostAsync($"{proxy.BaseUrl}/v1/jobs/{daemonJobId}/{action}", null);
            }
            catch { /* best effort */ }
        }

        public void ForceKill()
        {
            _ = SendCommandAsync("cancel");
        }
    }

    private sealed record DaemonStartResponse([property: JsonPropertyName("job_id")] string JobId);

    private sealed record DaemonJobState(
        [property: JsonPropertyName("status")] string Status,
        [property: JsonPropertyName("progress")] ProxyProgressUpdate? Progress,
        [property: JsonPropertyName("result")] ProxyBackupResult? Result,
        [property: JsonPropertyName("error_message")] string? ErrorMessage,
        [property: JsonPropertyName("log_output")] string? LogOutput
    );
}

public sealed class RoutingProxyRunner(
    VaultDatabase db,
    LocalCliProxyRunner local,
    RemoteProxyClient remote) : IProxyRunner
{
    private ProxySecretRecord? ResolveRemoteProxy(TargetSecretRecord target)
    {
        if (string.IsNullOrWhiteSpace(target.ProxyId) || target.ProxyId == "local")
            return null;
        return db.GetProxySecret(target.ProxyId)
            ?? throw new InvalidOperationException($"Təyin edilmiş Proxy ({target.ProxyId}) tapılmadı.");
    }

    public Task<ProxyInventoryReport> FetchInventoryAsync(TargetSecretRecord target, CancellationToken ct) =>
        ResolveRemoteProxy(target) is { } p
            ? remote.FetchInventoryAsync(p, target, ct)
            : local.FetchInventoryAsync(target, ct);

    public Task<ProxyTargetResources> FetchTargetResourcesAsync(TargetSecretRecord target, CancellationToken ct) =>
        ResolveRemoteProxy(target) is { } p
            ? remote.FetchTargetResourcesAsync(p, target, ct)
            : local.FetchTargetResourcesAsync(target, ct);

    public Task<ProxyBackupResult> RunBackupControlledAsync(
        TargetSecretRecord target,
        string vmMoRef,
        string repoPath,
        string repoPassphrase,
        bool quiesce,
        string mode,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct,
        string transport = "auto") =>
        ResolveRemoteProxy(target) is { } p
            ? remote.RunBackupControlledAsync(p, target, vmMoRef, repoPath, repoPassphrase, quiesce, mode, onProgress, onStarted, ct, transport)
            : local.RunBackupControlledAsync(target, vmMoRef, repoPath, repoPassphrase, quiesce, mode, onProgress, onStarted, ct, transport);

    public Task<ProxyBackupResult> RunAgentBackupControlledAsync(
        GuestAgentSecretRecord agent,
        string scope,
        string sourcePath,
        string repoPath,
        string repoPassphrase,
        bool useSnapshot,
        string? appQuiesce,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct) =>
        local.RunAgentBackupControlledAsync(agent, scope, sourcePath, repoPath, repoPassphrase, useSnapshot, appQuiesce, onProgress, onStarted, ct);

    public Task<string> RestoreToAgentAsync(
        GuestAgentSecretRecord agent,
        string repoPath,
        string repoPassphrase,
        string backupId,
        string outDir,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null,
        int? diskIndex = null,
        IReadOnlyList<string>? selectedPaths = null) =>
        local.RestoreToAgentAsync(agent, repoPath, repoPassphrase, backupId, outDir, ct, onProgress, onLog, diskIndex, selectedPaths);

    public Task<DirectRestoreResult> RestoreToEsxiAsync(
        TargetSecretRecord target,
        string repoPath,
        string repoPassphrase,
        RestoreToEsxiRequest req,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null) =>
        ResolveRemoteProxy(target) is { } p
            ? remote.RestoreToEsxiAsync(p, target, repoPath, repoPassphrase, req, ct, onProgress, onLog)
            : local.RestoreToEsxiAsync(target, repoPath, repoPassphrase, req, ct, onProgress, onLog);

    public Task<CloudSyncStatsDto> SyncCloudAsync(string repoPath, string cloudConfigJson, CancellationToken ct) =>
        local.SyncCloudAsync(repoPath, cloudConfigJson, ct);

    public Task<CloudSyncStatsDto> PullCloudAsync(string localDir, string cloudConfigJson, CancellationToken ct) =>
        local.PullCloudAsync(localDir, cloudConfigJson, ct);

    public Task<ProxyBackupManifest> LockBackupAsync(string repoPath, string passphrase, string backupId, int days, CancellationToken ct) =>
        local.LockBackupAsync(repoPath, passphrase, backupId, days, ct);

    // Repository-local operations stay on local CLI runner.
    public Task InitRepositoryAsync(string repoPath, string passphrase, CancellationToken ct) =>
        local.InitRepositoryAsync(repoPath, passphrase, ct);

    public Task<List<ProxyBackupManifest>> ListBackupsAsync(string repoPath, string passphrase, CancellationToken ct) =>
        local.ListBackupsAsync(repoPath, passphrase, ct);

    public Task<string> RestoreBackupAsync(string repoPath, string repoPassphrase, string backupId, string outDir, CancellationToken ct) =>
        local.RestoreBackupAsync(repoPath, repoPassphrase, backupId, outDir, ct);

    public Task DeleteBackupAsync(string repoPath, string repoPassphrase, string backupId, CancellationToken ct) =>
        local.DeleteBackupAsync(repoPath, repoPassphrase, backupId, ct);

    public Task<ProxyDeleteBatchResult> DeleteBackupsAsync(string repoPath, string repoPassphrase, IReadOnlyList<string> backupIds, CancellationToken ct) =>
        local.DeleteBackupsAsync(repoPath, repoPassphrase, backupIds, ct);

    public Task<ProxyBackupResult> SynthesizeFullAsync(string repoPath, string repoPassphrase, string backupId, CancellationToken ct) =>
        local.SynthesizeFullAsync(repoPath, repoPassphrase, backupId, ct);

    public Task<ProxyRetentionResult> ApplyRetentionAndGCAsync(string repoPath, string repoPassphrase, string? vmMoRef, int keepLast, int keepDaily, int keepWeekly, int keepMonthly, CancellationToken ct, int keepYearly = 0, int keepWithinDays = 0) =>
        local.ApplyRetentionAndGCAsync(repoPath, repoPassphrase, vmMoRef, keepLast, keepDaily, keepWeekly, keepMonthly, ct, keepYearly, keepWithinDays);

    public Task<ProxyGcStats> RunGCAsync(string repoPath, string repoPassphrase, CancellationToken ct) =>
        local.RunGCAsync(repoPath, repoPassphrase, ct);

    public Task<ProxyVerifyResult> VerifyRepositoryAsync(string repoPath, string repoPassphrase, bool quick, CancellationToken ct) =>
        local.VerifyRepositoryAsync(repoPath, repoPassphrase, quick, ct);

    // vSphere API call; runs from the control plane (same host that does inventory sync).
    public Task<List<string>> CleanupVmSnapshotsAsync(TargetSecretRecord target, string vmMoRef, CancellationToken ct) =>
        local.CleanupVmSnapshotsAsync(target, vmMoRef, ct);

    public Task<FlrListResponseDto> InspectFlrEntriesAsync(string repoPath, string passphrase, string backupId, int diskIndex, string? prefix, int limit, CancellationToken ct) =>
        local.InspectFlrEntriesAsync(repoPath, passphrase, backupId, diskIndex, prefix, limit, ct);

    public Task StreamFlrEntryAsync(string repoPath, string passphrase, string backupId, int diskIndex, string entryPath, Stream destination, CancellationToken ct) =>
        local.StreamFlrEntryAsync(repoPath, passphrase, backupId, diskIndex, entryPath, destination, ct);

    public Task<AgentDeployResultDto> DeployAgentOverSshAsync(
        AgentDeployRequest req,
        string agentBinPath,
        string bearerToken,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null) =>
        local.DeployAgentOverSshAsync(req, agentBinPath, bearerToken, ct, onProgress, onLog);
}
