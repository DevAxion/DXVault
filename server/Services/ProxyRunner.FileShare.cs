using System.Diagnostics;
using System.Text;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>File-share (NAS-style) backup / browse / restore commands of the Go proxy.</summary>
public sealed partial class LocalCliProxyRunner
{
    private ProcessStartInfo NewProxyPsi(bool stdin = false)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");
        return new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardInput = stdin,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            // Proxy writes UTF-8; without this Windows decodes with the OEM code page and breaks non-ASCII file names.
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
    }

    private static void AddAgent(ProcessStartInfo psi, GuestAgentSecretRecord agent)
    {
        if (!string.IsNullOrWhiteSpace(agent.LocalRoot))
        {
            // Agentless SMB/NFS share: the proxy reads the mounted folder itself, confined to the mount.
            psi.ArgumentList.Add("--local-root");
            psi.ArgumentList.Add(agent.LocalRoot);
            return;
        }
        psi.ArgumentList.Add("--agent-url");
        psi.ArgumentList.Add(agent.BaseUrl);
        if (agent.InsecureTls) psi.ArgumentList.Add("--insecure");
        psi.Environment["DXVAULT_AGENT_TOKEN"] = agent.PlainToken;
    }

    private static void AddArgs(ProcessStartInfo psi, params string[] args)
    {
        foreach (var a in args) psi.ArgumentList.Add(a);
    }

    public Task<ProxyBackupResult> RunFileShareBackupControlledAsync(
        GuestAgentSecretRecord agent,
        FileShareDto share,
        string repoPath,
        string repoPassphrase,
        Action<ProxyProgressUpdate> onProgress,
        Action<IProxyJobHandle> onStarted,
        CancellationToken ct)
    {
        var psi = NewProxyPsi(stdin: true);
        AddArgs(psi, "fileshare-backup");
        AddAgent(psi, agent);
        AddArgs(psi,
            "--repo", repoPath,
            "--path", share.Path,
            "--share-key", share.Id,
            "--name", $"{share.Name} ({share.AgentName})",
            $"--snapshot={(share.UseVss && agent.LocalRoot is null ? "true" : "false")}",
            $"--acl={(share.BackupAcl ? "true" : "false")}",
            "--json");
        if (!string.IsNullOrWhiteSpace(share.Include)) AddArgs(psi, "--include", share.Include.Replace('\n', ','));
        if (!string.IsNullOrWhiteSpace(share.Exclude)) AddArgs(psi, "--exclude", share.Exclude.Replace('\n', ','));
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase;
        return ExecuteControlledBackupAsync(psi, onProgress, onStarted, ct);
    }

    /// <summary>Runs a fileshare-* command and returns its JSON stdout.</summary>
    public async Task<string> RunFileShareJsonAsync(
        string command,
        IEnumerable<string> args,
        GuestAgentSecretRecord? agent,
        string? repoPassphrase,
        TimeSpan timeout,
        CancellationToken ct,
        IReadOnlyList<string>? paths = null)
    {
        var psi = NewProxyPsi();
        if (paths is { Count: > 0 }) psi.Environment["DXVAULT_PATHS_JSON"] = System.Text.Json.JsonSerializer.Serialize(paths);
        psi.ArgumentList.Add(command);
        if (agent is not null) AddAgent(psi, agent);
        foreach (var a in args) psi.ArgumentList.Add(a);
        if (repoPassphrase is not null) psi.Environment["DXVAULT_REPO_PASSPHRASE"] = repoPassphrase;

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start()) throw new InvalidOperationException($"Failed to start dxvault-proxy {command}.");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        var outTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var errTask = proc.StandardError.ReadToEndAsync(cts.Token);
        try
        {
            await proc.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            if (ct.IsCancellationRequested) throw;
            throw new TimeoutException($"dxvault-proxy {command} vaxt limitini keçdi.");
        }
        var stdout = await outTask;
        var stderr = (await errTask).Trim();
        if (proc.ExitCode != 0)
        {
            var msg = ExtractConciseError(stderr, proc.ExitCode);
            _logger.LogWarning("Proxy {Command} failed: {Error}", command, msg);
            throw new ProxyCommandException(msg, stderr);
        }
        return stdout;
    }

    /// <summary>Streams a ZIP of the selected catalog paths into destination.</summary>
    public async Task StreamFileShareZipAsync(string repoPath, string passphrase, string backupId, IReadOnlyList<string> paths, Stream destination, CancellationToken ct)
    {
        var psi = NewProxyPsi();
        AddArgs(psi, "fileshare-zip", "--repo", repoPath, "--backup", backupId, "--out", "-");
        if (paths.Count > 0) psi.Environment["DXVAULT_PATHS_JSON"] = System.Text.Json.JsonSerializer.Serialize(paths);
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = passphrase;
        using var proc = new Process { StartInfo = psi };
        if (!proc.Start()) throw new InvalidOperationException("Failed to start dxvault-proxy fileshare-zip.");
        var errTask = proc.StandardError.ReadToEndAsync(ct);
        try
        {
            await proc.StandardOutput.BaseStream.CopyToAsync(destination, ct);
            await proc.WaitForExitAsync(ct);
        }
        catch
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            throw;
        }
        var err = await errTask;
        if (proc.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(err) ? $"fileshare-zip exited with {proc.ExitCode}" : err.Trim());
    }
}
