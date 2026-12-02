using System.Diagnostics;
using System.Text.Json;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public interface IProxyRunner
{
    Task<ProxyInventoryReport> FetchInventoryAsync(TargetSecretRecord target, CancellationToken ct);
    Task InitRepositoryAsync(string repoPath, string passphrase, CancellationToken ct);
    Task<List<ProxyBackupManifest>> ListBackupsAsync(string repoPath, string passphrase, CancellationToken ct);
    Task<ProxyBackupResult> RunBackupAsync(TargetSecretRecord target, string vmMoRef, string repoPath, string repoPassphrase, bool quiesce, CancellationToken ct);
    Task<string> RestoreBackupAsync(string repoPath, string repoPassphrase, string backupId, string outDir, CancellationToken ct);
}

public sealed class LocalCliProxyRunner : IProxyRunner
{
    private readonly string _proxyBinaryPath;
    private readonly int _syncTimeoutSeconds;
    private readonly ILogger<LocalCliProxyRunner> _logger;

    public LocalCliProxyRunner(IConfiguration configuration, IHostEnvironment env, ILogger<LocalCliProxyRunner> logger)
    {
        _logger = logger;
        _syncTimeoutSeconds = int.TryParse(configuration["DXVault:SyncTimeoutSeconds"], out var sec) && sec > 0 ? sec : 45;

        var configured = configuration["DXVault:ProxyBinaryPath"] ?? "../proxy/bin/dxvault-proxy.exe";
        _proxyBinaryPath = ResolveProxyPath(configured, env.ContentRootPath);
    }

    public async Task<ProxyInventoryReport> FetchInventoryAsync(TargetSecretRecord target, CancellationToken ct)
    {
        var args = new List<string>
        {
            "inventory",
            "--endpoint", target.Endpoint,
            "--user", target.Username,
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

    public async Task<ProxyBackupResult> RunBackupAsync(
        TargetSecretRecord target,
        string vmMoRef,
        string repoPath,
        string repoPassphrase,
        bool quiesce,
        CancellationToken ct)
    {
        var args = new List<string>
        {
            "backup",
            "--endpoint", target.Endpoint,
            "--user", target.Username,
            "--vm", vmMoRef,
            "--repo", repoPath,
            "--timeout", "120m",
            "--json"
        };
        if (target.InsecureTls) args.Add("--insecure");
        if (quiesce) args.Add("--quiesce");

        var env = new Dictionary<string, string>
        {
            ["DXVAULT_PASSWORD"] = target.PlainPassword,
            ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase
        };

        var (stdout, stderr) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(125), ct);
        var parsed = JsonSerializer.Deserialize<ProxyBackupResult>(stdout)
            ?? throw new InvalidOperationException("Proxy returned empty backup JSON.");
        return parsed with { LogOutput = stderr.Trim() };
    }

    public async Task<string> RestoreBackupAsync(string repoPath, string repoPassphrase, string backupId, string outDir, CancellationToken ct)
    {
        var env = new Dictionary<string, string> { ["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase };
        var args = new[] { "restore", "--repo", repoPath, "--backup-id", backupId, "--out", outDir };
        var (stdout, _) = await RunProxyAsync(args, env, TimeSpan.FromMinutes(125), ct);
        return stdout.Trim();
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

    private static string ResolveProxyPath(string configured, string contentRoot)
    {
        if (Path.IsPathRooted(configured) && File.Exists(configured)) return configured;

        var fromContentRoot = Path.GetFullPath(Path.Combine(contentRoot, configured));
        if (File.Exists(fromContentRoot)) return fromContentRoot;

        var fromAppBase = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, configured));
        if (File.Exists(fromAppBase)) return fromAppBase;

        return fromContentRoot;
    }
}
