using System.Diagnostics;
using System.Text.Json;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public interface IProxyRunner
{
    Task<ProxyInventoryReport> FetchInventoryAsync(TargetSecretRecord target, CancellationToken ct);
}

public sealed class LocalCliProxyRunner : IProxyRunner
{
    private readonly string _proxyBinaryPath;
    private readonly int _timeoutSeconds;
    private readonly ILogger<LocalCliProxyRunner> _logger;

    public LocalCliProxyRunner(IConfiguration configuration, IHostEnvironment env, ILogger<LocalCliProxyRunner> logger)
    {
        _logger = logger;
        _timeoutSeconds = int.TryParse(configuration["DXVault:SyncTimeoutSeconds"], out var sec) && sec > 0 ? sec : 45;

        var configured = configuration["DXVault:ProxyBinaryPath"] ?? "../proxy/bin/dxvault-proxy.exe";
        _proxyBinaryPath = ResolveProxyPath(configured, env.ContentRootPath);
    }

    public async Task<ProxyInventoryReport> FetchInventoryAsync(TargetSecretRecord target, CancellationToken ct)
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

        psi.ArgumentList.Add("inventory");
        psi.ArgumentList.Add("--endpoint");
        psi.ArgumentList.Add(target.Endpoint);
        psi.ArgumentList.Add("--user");
        psi.ArgumentList.Add(target.Username);
        psi.ArgumentList.Add("--timeout");
        psi.ArgumentList.Add($"{_timeoutSeconds}s");
        if (target.InsecureTls)
        {
            psi.ArgumentList.Add("--insecure");
        }
        psi.ArgumentList.Add("--json");

        // Pass password via environment variable so it never appears in process command-line args.
        psi.Environment["DXVAULT_PASSWORD"] = target.PlainPassword;

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
        {
            throw new InvalidOperationException("Failed to start dxvault-proxy process.");
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(TimeSpan.FromSeconds(_timeoutSeconds + 5));

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(linkedCts.Token);
        var stderrTask = proc.StandardError.ReadToEndAsync(linkedCts.Token);

        try
        {
            await proc.WaitForExitAsync(linkedCts.Token);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            throw new TimeoutException($"Proxy sync timed out after {_timeoutSeconds}s for '{target.Endpoint}'.");
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;

        if (proc.ExitCode != 0)
        {
            var errMsg = string.IsNullOrWhiteSpace(stderr) ? $"Proxy exited with code {proc.ExitCode}" : stderr.Trim();
            _logger.LogWarning("Proxy inventory failed for {Target}: {Error}", target.Endpoint, errMsg);
            throw new InvalidOperationException(errMsg);
        }

        var report = JsonSerializer.Deserialize<ProxyInventoryReport>(stdout);
        return report ?? throw new InvalidOperationException("Proxy returned empty inventory JSON.");
    }

    private static string ResolveProxyPath(string configured, string contentRoot)
    {
        if (Path.IsPathRooted(configured) && File.Exists(configured))
        {
            return configured;
        }

        var fromContentRoot = Path.GetFullPath(Path.Combine(contentRoot, configured));
        if (File.Exists(fromContentRoot))
        {
            return fromContentRoot;
        }

        var fromAppBase = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, configured));
        if (File.Exists(fromAppBase))
        {
            return fromAppBase;
        }

        return fromContentRoot;
    }
}
