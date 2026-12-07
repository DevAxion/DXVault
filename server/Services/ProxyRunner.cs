using System.Diagnostics;
using System.Text;
using System.Text.Json;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public interface IProxyJobHandle
{
    Task SendCommandAsync(string command);
    void ForceKill();
}

public interface IProxyRunner
{
    Task<ProxyInventoryReport> FetchInventoryAsync(TargetSecretRecord target, CancellationToken ct);
    Task InitRepositoryAsync(string repoPath, string passphrase, CancellationToken ct);
    Task<List<ProxyBackupManifest>> ListBackupsAsync(string repoPath, string passphrase, CancellationToken ct);
    Task<ProxyBackupResult> RunBackupControlledAsync(
        TargetSecretRecord target,
        string vmMoRef,
        string repoPath,
        string repoPassphrase,
        bool quiesce,
        string mode,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct,
        string transport = "auto");
    Task<ProxyBackupResult> RunAgentBackupControlledAsync(
        GuestAgentSecretRecord agent,
        string scope,
        string sourcePath,
        string repoPath,
        string repoPassphrase,
        bool useSnapshot,
        string? appQuiesce,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct);
    Task<string> RestoreBackupAsync(string repoPath, string repoPassphrase, string backupId, string outDir, CancellationToken ct);
    Task<string> RestoreToAgentAsync(
        GuestAgentSecretRecord agent,
        string repoPath,
        string repoPassphrase,
        string backupId,
        string outDir,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null,
        int? diskIndex = null,
        IReadOnlyList<string>? selectedPaths = null);
    Task DeleteBackupAsync(string repoPath, string repoPassphrase, string backupId, CancellationToken ct);
    Task<ProxyDeleteBatchResult> DeleteBackupsAsync(string repoPath, string repoPassphrase, IReadOnlyList<string> backupIds, CancellationToken ct);
    Task<ProxyBackupResult> SynthesizeFullAsync(string repoPath, string repoPassphrase, string backupId, CancellationToken ct);
    Task<ProxyRetentionResult> ApplyRetentionAndGCAsync(string repoPath, string repoPassphrase, string? vmMoRef, int keepLast, int keepDaily, int keepWeekly, int keepMonthly, CancellationToken ct, int keepYearly = 0, int keepWithinDays = 0);
    Task<ProxyGcStats> RunGCAsync(string repoPath, string repoPassphrase, CancellationToken ct);
    Task<ProxyVerifyResult> VerifyRepositoryAsync(string repoPath, string repoPassphrase, bool quick, CancellationToken ct);
    Task<List<string>> CleanupVmSnapshotsAsync(TargetSecretRecord target, string vmMoRef, CancellationToken ct);
    Task<ProxyTargetResources> FetchTargetResourcesAsync(TargetSecretRecord target, CancellationToken ct);
    Task<DirectRestoreResult> RestoreToEsxiAsync(
        TargetSecretRecord target,
        string repoPath,
        string repoPassphrase,
        RestoreToEsxiRequest req,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null);
    Task<CloudSyncStatsDto> SyncCloudAsync(string repoPath, string cloudConfigJson, CancellationToken ct);
    Task<CloudSyncStatsDto> PullCloudAsync(string localDir, string cloudConfigJson, CancellationToken ct);
    Task<ProxyBackupManifest> LockBackupAsync(string repoPath, string passphrase, string backupId, int days, CancellationToken ct);
    Task<FlrListResponseDto> InspectFlrEntriesAsync(string repoPath, string passphrase, string backupId, int diskIndex, string? prefix, int limit, CancellationToken ct);
    Task StreamFlrEntryAsync(string repoPath, string passphrase, string backupId, int diskIndex, string entryPath, Stream destination, CancellationToken ct);
    Task<AgentDeployResultDto> DeployAgentOverSshAsync(
        AgentDeployRequest req,
        string agentBinPath,
        string bearerToken,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null);
}

public sealed partial class LocalCliProxyRunner : IProxyRunner
{
    private readonly string _proxyBinaryPath;
    private readonly int _syncTimeoutSeconds;
    private readonly ILogger<LocalCliProxyRunner> _logger;

    public LocalCliProxyRunner(IConfiguration configuration, IHostEnvironment env, ILogger<LocalCliProxyRunner> logger)
    {
        _logger = logger;
        _syncTimeoutSeconds = int.TryParse(configuration["DXVault:SyncTimeoutSeconds"], out var sec) && sec > 0 ? sec : 45;
        _proxyBinaryPath = PlatformHelper.ResolveProxyPath(configuration["DXVault:ProxyBinaryPath"], env.ContentRootPath);
    }

    public async Task<ProxyInventoryReport> FetchInventoryAsync(TargetSecretRecord target, CancellationToken ct)
    {
        var args = new List<string>
        {
            "inventory",
            "--endpoint", target.Endpoint,
            "--user", target.Username,
            "--driver", target.TargetType,
            "--timeout", $"{_syncTimeoutSeconds}s"
        };
        if (target.InsecureTls) args.Add("--insecure");
        args.Add("--json");

        var env = new Dictionary<string, string> { ["DXVAULT_PASSWORD"] = target.PlainPassword };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromSeconds(_syncTimeoutSeconds + 10), ct);
        return JsonSerializer.Deserialize<ProxyInventoryReport>(stdout)
            ?? throw new InvalidOperationException("Proxy returned empty inventory JSON.");
    }

    public async Task InitRepositoryAsync(string repoPath, string passphrase, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = passphrase };
        var args = new[] { "repo-init", "--repo", repoPath };
        await RunProxyAsync(args, env, TimeSpan.FromSeconds(30), ct);
    }

    public async Task<List<ProxyBackupManifest>> ListBackupsAsync(string repoPath, string passphrase, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = passphrase };
        var args = new[] { "backups", "--repo", repoPath, "--json" };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromSeconds(30), ct);
        if (string.IsNullOrWhiteSpace(stdout) || stdout.Trim() == "null")
        {
            return [];
        }
        return JsonSerializer.Deserialize<List<ProxyBackupManifest>>(stdout) ?? [];
    }

    public async Task<ProxyBackupResult> RunBackupControlledAsync(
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
        if (!File.Exists(_proxyBinaryPath))
        {
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");
        }

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        psi.ArgumentList.Add("backup");
        psi.ArgumentList.Add("--endpoint");
        psi.ArgumentList.Add(target.Endpoint);
        psi.ArgumentList.Add("--user");
        psi.ArgumentList.Add(target.Username);
        psi.ArgumentList.Add("--driver");
        psi.ArgumentList.Add(target.TargetType);
        psi.ArgumentList.Add("--vm");
        psi.ArgumentList.Add(vmMoRef);
        psi.ArgumentList.Add("--repo");
        psi.ArgumentList.Add(repoPath);
        psi.ArgumentList.Add("--mode");
        psi.ArgumentList.Add(string.IsNullOrWhiteSpace(mode) ? "cbt" : mode);
        psi.ArgumentList.Add("--transport");
        psi.ArgumentList.Add(string.IsNullOrWhiteSpace(transport) ? "auto" : transport);
        psi.ArgumentList.Add("--timeout");
        psi.ArgumentList.Add("180m");
        if (target.InsecureTls) psi.ArgumentList.Add("--insecure");
        if (quiesce) psi.ArgumentList.Add("--quiesce");
        psi.ArgumentList.Add("--json");

        psi.Environment["DXVAULT_PASSWORD"] = target.PlainPassword;
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase;

        return await ExecuteControlledBackupAsync(psi, onProgress, onStarted, ct);
    }

    public async Task<ProxyBackupResult> RunAgentBackupControlledAsync(
        GuestAgentSecretRecord agent,
        string scope,
        string sourcePath,
        string repoPath,
        string repoPassphrase,
        bool useSnapshot,
        string? appQuiesce,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in new[]
        {
            "agent-backup",
            "--agent-url", agent.BaseUrl,
            "--repo", repoPath,
            "--scope", scope,
            "--vm-name", agent.Name,
            $"--snapshot={(useSnapshot ? "true" : "false")}",
            "--timeout", "180m"
        })
        {
            psi.ArgumentList.Add(a);
        }
        if (!string.IsNullOrWhiteSpace(sourcePath))
        {
            psi.ArgumentList.Add("--path");
            psi.ArgumentList.Add(sourcePath);
        }
        if (!string.IsNullOrWhiteSpace(appQuiesce))
        {
            psi.ArgumentList.Add("--app-quiesce");
            psi.ArgumentList.Add(appQuiesce);
        }
        if (agent.InsecureTls)
            psi.ArgumentList.Add("--insecure");
        psi.ArgumentList.Add("--json");

        psi.Environment["DXVAULT_AGENT_TOKEN"] = agent.PlainToken;
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase;

        return await ExecuteControlledBackupAsync(psi, onProgress, onStarted, ct);
    }

    public async Task<string> RestoreToAgentAsync(
        GuestAgentSecretRecord agent,
        string repoPath,
        string repoPassphrase,
        string backupId,
        string outDir,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null,
        int? diskIndex = null,
        IReadOnlyList<string>? selectedPaths = null)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in new[]
        {
            "agent-restore",
            "--agent-url", agent.BaseUrl,
            "--repo", repoPath,
            "--backup-id", backupId,
            "--out", outDir,
            "--timeout", "180m"
        })
        {
            psi.ArgumentList.Add(a);
        }
        if (diskIndex.HasValue && diskIndex.Value >= 0)
        {
            psi.ArgumentList.Add("--disk-index");
            psi.ArgumentList.Add(diskIndex.Value.ToString());
        }
        if (agent.InsecureTls)
            psi.ArgumentList.Add("--insecure");
        psi.ArgumentList.Add("--json");

        psi.Environment["DXVAULT_AGENT_TOKEN"] = agent.PlainToken;
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase;
        if (selectedPaths is { Count: > 0 })
            psi.Environment["DXVAULT_RESTORE_PATHS_JSON"] = JsonSerializer.Serialize(selectedPaths);

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
            throw new InvalidOperationException("Failed to start dxvault-proxy agent-restore process.");

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(TimeSpan.FromMinutes(185));

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(linkedCts.Token);
        var logBuilder = new StringBuilder();
        var stderrTask = ReadProgressAndLogsAsync(proc.StandardError, onProgress, onLog, logBuilder, linkedCts.Token);

        try
        {
            await proc.WaitForExitAsync(linkedCts.Token);
            await stderrTask;
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            if (ct.IsCancellationRequested) throw;
            throw new TimeoutException("dxvault-proxy agent-restore timed out after 185m.");
        }

        var stdout = await stdoutTask;
        var logs = logBuilder.ToString().Trim();
        if (proc.ExitCode != 0)
        {
            var errMsg = ExtractConciseError(logs, proc.ExitCode);
            _logger.LogWarning("Proxy agent-restore failed: {Error}\n{Logs}", errMsg, logs);
            throw new ProxyCommandException(errMsg, logs);
        }

        try
        {
            using var doc = JsonDocument.Parse(stdout);
            if (doc.RootElement.TryGetProperty("out_dir", out var od) && !string.IsNullOrWhiteSpace(od.GetString()))
                return od.GetString()!;
        }
        catch { /* fall back to requested outDir */ }
        return outDir;
    }

    private async Task<ProxyBackupResult> ExecuteControlledBackupAsync(
        ProcessStartInfo psi,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct)
    {
        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
        {
            throw new InvalidOperationException("Failed to start dxvault-proxy process.");
        }

        var handle = new ProcessJobHandle(proc);
        onStarted(handle);

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var logBuilder = new StringBuilder();
        var stderrTask = ReadProgressAndLogsAsync(proc.StandardError, onProgress, null, logBuilder, ct);

        await proc.WaitForExitAsync(ct);
        await stderrTask;
        var stdout = await stdoutTask;
        var logs = logBuilder.ToString().Trim();

        if (proc.ExitCode != 0)
        {
            var errMsg = ExtractConciseError(logs, proc.ExitCode);
            throw new ProxyCommandException(errMsg, logs);
        }

        var parsed = JsonSerializer.Deserialize<ProxyBackupResult>(stdout)
            ?? throw new InvalidOperationException("Proxy returned empty backup JSON.");
        return parsed with { LogOutput = logs };
    }

    public async Task<string> RestoreBackupAsync(string repoPath, string repoPassphrase, string backupId, string outDir, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new[] { "restore", "--repo", repoPath, "--backup-id", backupId, "--out", outDir };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(180), ct);
        return stdout.Trim();
    }

    public async Task DeleteBackupAsync(string repoPath, string repoPassphrase, string backupId, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new[] { "delete-backup", "--repo", repoPath, "--backup-id", backupId, "--gc=true", "--json" };
        await RunProxyAsync(args, env, TimeSpan.FromMinutes(10), ct);
    }

    public async Task<ProxyDeleteBatchResult> DeleteBackupsAsync(string repoPath, string repoPassphrase, IReadOnlyList<string> backupIds, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new[] { "delete-backup", "--repo", repoPath, "--backup-ids", string.Join(",", backupIds), "--gc=true", "--json" };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(30), ct);
        return JsonSerializer.Deserialize<ProxyDeleteBatchResult>(stdout) ?? new ProxyDeleteBatchResult(null, null, null);
    }

    public async Task<ProxyBackupResult> SynthesizeFullAsync(string repoPath, string repoPassphrase, string backupId, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new[] { "synth-full", "--repo", repoPath, "--backup-id", backupId, "--json" };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(60), ct);
        return JsonSerializer.Deserialize<ProxyBackupResult>(stdout)
            ?? throw new InvalidOperationException("Failed to parse synth-full JSON response.");
    }

    public async Task<ProxyRetentionResult> ApplyRetentionAndGCAsync(
        string repoPath,
        string repoPassphrase,
        string? vmMoRef,
        int keepLast,
        int keepDaily,
        int keepWeekly,
        int keepMonthly,
        CancellationToken ct,
        int keepYearly = 0,
        int keepWithinDays = 0)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new List<string>
        {
            "retention",
            "--repo", repoPath,
            "--keep-last", keepLast.ToString(),
            "--keep-daily", keepDaily.ToString(),
            "--keep-weekly", keepWeekly.ToString(),
            "--keep-monthly", keepMonthly.ToString(),
            "--keep-yearly", Math.Max(0, keepYearly).ToString(),
            "--keep-within-days", Math.Max(0, keepWithinDays).ToString(),
            "--gc=true",
            "--json"
        };
        if (!string.IsNullOrWhiteSpace(vmMoRef))
        {
            args.Add("--vm");
            args.Add(vmMoRef);
        }
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(15), ct);
        return JsonSerializer.Deserialize<ProxyRetentionResult>(stdout)
            ?? new ProxyRetentionResult([], [], [], null);
    }

    public async Task<ProxyGcStats> RunGCAsync(string repoPath, string repoPassphrase, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new[] { "gc", "--repo", repoPath, "--json" };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(15), ct);
        return JsonSerializer.Deserialize<ProxyGcStats>(stdout)
            ?? new ProxyGcStats(0, 0, 0, 0, 0, 0);
    }

    public async Task<ProxyVerifyResult> VerifyRepositoryAsync(string repoPath, string repoPassphrase, bool quick, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new List<string> { "verify", "--repo", repoPath, "--json" };
        if (quick) args.Add("--quick");
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromHours(24), ct);
        return JsonSerializer.Deserialize<ProxyVerifyResult>(stdout)
            ?? throw new InvalidOperationException("verify: boş cavab");
    }

    public async Task<List<string>> CleanupVmSnapshotsAsync(TargetSecretRecord target, string vmMoRef, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_PASSWORD"] = target.PlainPassword };
        var args = new List<string> { "cleanup-vm", "--endpoint", target.Endpoint, "--user", target.Username, "--vm", vmMoRef, "--timeout", "10m",
            "--driver", string.IsNullOrWhiteSpace(target.TargetType) ? "auto" : target.TargetType };
        if (target.InsecureTls) args.Add("--insecure");
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(11), ct);
        return stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
    }

    public async Task<ProxyTargetResources> FetchTargetResourcesAsync(TargetSecretRecord target, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_PASSWORD"] = target.PlainPassword };
        var args = new List<string>
        {
            "resources",
            "--endpoint", target.Endpoint,
            "--user", target.Username,
            "--driver", target.TargetType,
            "--timeout", $"{_syncTimeoutSeconds}s"
        };
        if (target.InsecureTls) args.Add("--insecure");
        args.Add("--json");

        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromSeconds(_syncTimeoutSeconds + 10), ct);
        return JsonSerializer.Deserialize<ProxyTargetResources>(stdout)
            ?? new ProxyTargetResources([], []);
    }

    public async Task<DirectRestoreResult> RestoreToEsxiAsync(
        TargetSecretRecord target,
        string repoPath,
        string repoPassphrase,
        RestoreToEsxiRequest req,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null)
    {
        if (!File.Exists(_proxyBinaryPath))
        {
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");
        }

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in new[]
        {
            "restore-esxi",
            "--endpoint", target.Endpoint,
            "--user", target.Username,
            "--driver", target.TargetType,
            "--repo", repoPath,
            "--backup-id", req.BackupId,
            "--vm-name", req.VmName,
            "--datastore", req.DatastoreName,
            "--cpus", Math.Max(1, req.NumCpus).ToString(),
            "--memory-mb", Math.Max(256, req.MemoryMb).ToString(),
            "--timeout", "180m"
        })
        {
            psi.ArgumentList.Add(a);
        }
        if (!string.IsNullOrWhiteSpace(req.NetworkName))
        {
            psi.ArgumentList.Add("--network");
            psi.ArgumentList.Add(req.NetworkName);
        }
        if (!string.IsNullOrWhiteSpace(req.HostName))
        {
            psi.ArgumentList.Add("--host");
            psi.ArgumentList.Add(req.HostName);
        }
        if (target.InsecureTls) psi.ArgumentList.Add("--insecure");
        if (req.PowerOn) psi.ArgumentList.Add("--power-on");
        psi.ArgumentList.Add("--json");

        psi.Environment["DXVAULT_PASSWORD"] = target.PlainPassword;
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase;

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
        {
            throw new InvalidOperationException("Failed to start dxvault-proxy process.");
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(TimeSpan.FromMinutes(185));

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(linkedCts.Token);
        var logBuilder = new StringBuilder();
        var stderrTask = ReadProgressAndLogsAsync(proc.StandardError, onProgress, onLog, logBuilder, linkedCts.Token);

        try
        {
            await proc.WaitForExitAsync(linkedCts.Token);
            await stderrTask;
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            if (ct.IsCancellationRequested) throw;
            throw new TimeoutException("dxvault-proxy restore-esxi timed out after 185m.");
        }

        var stdout = await stdoutTask;
        var logs = logBuilder.ToString().Trim();
        if (proc.ExitCode != 0)
        {
            var errMsg = ExtractConciseError(logs, proc.ExitCode);
            _logger.LogWarning("Proxy restore-esxi failed: {Error}\n{Logs}", errMsg, logs);
            throw new ProxyCommandException(errMsg, logs);
        }

        return JsonSerializer.Deserialize<DirectRestoreResult>(stdout)
            ?? throw new InvalidOperationException("Proxy returned empty direct restore JSON.");
    }

    private static async Task ReadProgressAndLogsAsync(
        StreamReader stderr,
        Action<ProxyProgressUpdate>? onProgress,
        Action<string>? onLog,
        StringBuilder logBuilder,
        CancellationToken ct)
    {
        while (await stderr.ReadLineAsync(ct) is { } line)
        {
            if (line.StartsWith("PROGRESS ", StringComparison.Ordinal))
            {
                if (onProgress is null) continue;
                var json = line["PROGRESS ".Length..];
                try
                {
                    var prog = JsonSerializer.Deserialize<ProxyProgressUpdate>(json);
                    if (prog is not null) onProgress(prog);
                }
                catch { /* ignore malformed progress line */ }
            }
            else
            {
                logBuilder.AppendLine(line);
                onLog?.Invoke(line);
            }
        }
    }

    public async Task<CloudSyncStatsDto> SyncCloudAsync(string repoPath, string cloudConfigJson, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_CLOUD_CONFIG"] = cloudConfigJson };
        var args = new[] { "cloud-sync", "--repo", repoPath, "--json" };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(180), ct);
        return JsonSerializer.Deserialize<CloudSyncStatsDto>(stdout)
            ?? new CloudSyncStatsDto(0, 0, 0, 0, 0);
    }

    public async Task<CloudSyncStatsDto> PullCloudAsync(string localDir, string cloudConfigJson, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_CLOUD_CONFIG"] = cloudConfigJson };
        var args = new[] { "cloud-pull", "--repo", localDir, "--json" };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(180), ct);
        return JsonSerializer.Deserialize<CloudSyncStatsDto>(stdout)
            ?? new CloudSyncStatsDto(0, 0, 0, 0, 0);
    }

    public async Task<ProxyBackupManifest> LockBackupAsync(string repoPath, string passphrase, string backupId, int days, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = passphrase };
        var args = new[] { "lock-backup", "--repo", repoPath, "--backup-id", backupId, "--days", Math.Max(1, days).ToString(), "--json" };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromSeconds(30), ct);
        return JsonSerializer.Deserialize<ProxyBackupManifest>(stdout)
            ?? throw new InvalidOperationException("Proxy returned empty lock-backup JSON.");
    }

    public async Task<FlrListResponseDto> InspectFlrEntriesAsync(
        string repoPath, string passphrase, string backupId, int diskIndex, string? prefix, int limit, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = passphrase };
        var args = new List<string>
        {
            "flr-list",
            "--repo", repoPath,
            "--backup-id", backupId,
            "--disk-index", Math.Max(0, diskIndex).ToString(),
            "--limit", Math.Clamp(limit, 1, 2000).ToString(),
            "--json"
        };
        if (!string.IsNullOrWhiteSpace(prefix))
        {
            args.Add("--prefix");
            args.Add(prefix.Trim());
        }
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(2), ct);
        return JsonSerializer.Deserialize<FlrListResponseDto>(stdout)
            ?? new FlrListResponseDto(backupId, diskIndex, "unknown", []);
    }

    public async Task StreamFlrEntryAsync(
        string repoPath, string passphrase, string backupId, int diskIndex, string entryPath, Stream destination, CancellationToken ct)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = passphrase;
        foreach (var a in new[]
        {
            "flr-extract",
            "--repo", repoPath,
            "--backup-id", backupId,
            "--disk-index", Math.Max(0, diskIndex).ToString(),
            "--path", entryPath,
            "--out", "-"
        })
        {
            psi.ArgumentList.Add(a);
        }

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
            throw new InvalidOperationException("Failed to start dxvault-proxy for FLR extract.");

        var errTask = proc.StandardError.ReadToEndAsync(ct);
        await proc.StandardOutput.BaseStream.CopyToAsync(destination, ct);
        await proc.WaitForExitAsync(ct);
        var err = await errTask;
        if (proc.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(err) ? $"flr-extract exited with {proc.ExitCode}" : err.Trim());
    }

    public async Task<AgentDeployResultDto> DeployAgentOverSshAsync(
        AgentDeployRequest req,
        string agentBinPath,
        string bearerToken,
        CancellationToken ct,
        Action<ProxyProgressUpdate>? onProgress = null,
        Action<string>? onLog = null)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");

        var targetOs = req.TargetOs.Trim().ToLowerInvariant() == "windows" ? "windows" : "linux";
        var transport = string.IsNullOrWhiteSpace(req.Transport) ? "auto" : req.Transport.Trim().ToLowerInvariant();
        var defaultRemotePort = targetOs == "windows" && transport == "winrm" ? 5985 : 22;
        var sshPort = req.RemotePort > 0 ? req.RemotePort : defaultRemotePort;
        var agentPort = req.AgentPort > 0 ? req.AgentPort : 8444;

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in new[]
        {
            "deploy-agent",
            "--os", targetOs,
            "--transport", transport,
            "--host", req.Host.Trim(),
            "--ssh-port", sshPort.ToString(),
            "--user", req.Username.Trim(),
            "--agent-bin", agentBinPath,
            "--agent-port", agentPort.ToString(),
            "--json"
        })
        {
            psi.ArgumentList.Add(a);
        }
        if (req.UseTls && targetOs == "linux")
            psi.ArgumentList.Add("--tls");

        psi.Environment["DXVAULT_PASSWORD"] = req.Password ?? "";
        psi.Environment["DXVAULT_AGENT_TOKEN"] = bearerToken;

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
            throw new InvalidOperationException("Failed to start dxvault-proxy deploy-agent process.");

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(TimeSpan.FromMinutes(4));

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(linkedCts.Token);
        var logBuilder = new StringBuilder();
        var stderrTask = ReadProgressAndLogsAsync(proc.StandardError, onProgress, onLog, logBuilder, linkedCts.Token);

        try
        {
            await proc.WaitForExitAsync(linkedCts.Token);
            await stderrTask;
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            if (ct.IsCancellationRequested) throw;
            throw new TimeoutException("dxvault-proxy deploy-agent timed out after 4m.");
        }

        var stdout = await stdoutTask;
        var logs = logBuilder.ToString().Trim();
        if (proc.ExitCode != 0)
        {
            var errMsg = ExtractConciseError(logs, proc.ExitCode);
            _logger.LogWarning("Proxy deploy-agent failed: {Error}\n{Logs}", errMsg, logs);
            throw new ProxyCommandException(errMsg, logs);
        }

        return JsonSerializer.Deserialize<AgentDeployResultDto>(stdout)
            ?? throw new InvalidOperationException("Proxy deploy-agent boş JSON qaytardı.");
    }

    private async Task<(string Stdout, string Stderr)> RunProxyAsync(
        IEnumerable<string> args,
        IReadOnlyDictionary<string, string> envVars,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (!File.Exists(_proxyBinaryPath))
        {
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");
        }

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        foreach (var a in args) psi.ArgumentList.Add(a);
        foreach (var kv in envVars) psi.Environment[kv.Key] = kv.Value;

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
        {
            throw new InvalidOperationException("Failed to start dxvault-proxy process.");
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(timeout);

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(linkedCts.Token);
        var stderrTask = proc.StandardError.ReadToEndAsync(linkedCts.Token);

        try
        {
            await proc.WaitForExitAsync(linkedCts.Token);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            throw new TimeoutException($"dxvault-proxy timed out after {timeout.TotalSeconds:F0}s.");
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;

        if (proc.ExitCode != 0)
        {
            var errMsg = string.IsNullOrWhiteSpace(stderr) ? $"Proxy exited with code {proc.ExitCode}" : stderr.Trim();
            _logger.LogWarning("Proxy command failed: {Error}", errMsg);
            throw new InvalidOperationException(errMsg);
        }

        return (stdout, stderr);
    }

    private static string ExtractConciseError(string logs, int exitCode)
    {
        if (string.IsNullOrWhiteSpace(logs))
            return $"Proxy exited with code {exitCode}";

        var lines = logs.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (var i = lines.Length - 1; i >= 0; i--)
        {
            if (lines[i].StartsWith("error:", StringComparison.OrdinalIgnoreCase))
                return lines[i];
        }
        return lines.Length > 0 ? lines[^1] : $"Proxy exited with code {exitCode}";
    }

    private sealed class ProcessJobHandle(Process proc) : IProxyJobHandle
    {
        private readonly SemaphoreSlim _writeLock = new(1, 1);

        public async Task SendCommandAsync(string command)
        {
            await _writeLock.WaitAsync();
            try
            {
                if (!proc.HasExited)
                {
                    await proc.StandardInput.WriteLineAsync(command);
                    await proc.StandardInput.FlushAsync();
                }
            }
            catch { /* process may have exited */ }
            finally
            {
                _writeLock.Release();
            }
        }

        public void ForceKill()
        {
            try
            {
                if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            }
            catch { /* ignore */ }
        }
    }
}

public sealed class ProxyCommandException(string message, string logOutput) : InvalidOperationException(message)
{
    public string LogOutput { get; } = logOutput;
}
