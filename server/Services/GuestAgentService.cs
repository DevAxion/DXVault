using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class GuestAgentService
{
    private sealed class ActiveAgentJobState
    {
        public IProxyJobHandle? Handle { get; set; }
        public bool CancelRequested { get; set; }
        public CancellationTokenSource Cts { get; } = new();
    }

    private readonly VaultDatabase _db;
    private readonly EmailAlertService _alerts;
    private readonly IProxyRunner _proxy;
    private readonly LocalCliProxyRunner _local;
    private readonly IHostEnvironment _env;
    private readonly ILogger<GuestAgentService> _logger;
    private readonly ConcurrentDictionary<string, ActiveAgentJobState> _active = new();

    public GuestAgentService(
        VaultDatabase db,
        EmailAlertService alerts,
        IProxyRunner proxy,
        LocalCliProxyRunner local,
        IHostEnvironment env,
        ILogger<GuestAgentService> logger)
    {
        _db = db;
        _alerts = alerts;
        _proxy = proxy;
        _local = local;
        _env = env;
        _logger = logger;
    }

    public async Task<GuestAgentHealth> CheckHealthAsync(GuestAgentSecretRecord agent, CancellationToken ct)
    {
        using var client = CreateClient(agent, TimeSpan.FromSeconds(15));
        using var res = await client.GetAsync($"{agent.BaseUrl}/v1/health", ct);
        return await ReadJsonOrThrow<GuestAgentHealth>(res, ct);
    }

    public async Task<BackupJobDto> StartBackupAsync(string agentId, AgentBackupStartRequest req, CancellationToken ct)
    {
        var agent = _db.GetGuestAgentSecret(agentId)
            ?? throw new InvalidOperationException("In-Guest Agent tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        var scope = req.Scope?.ToLowerInvariant() switch
        {
            "system" => "system",
            "system-raw" => "system-raw",
            "fileshare" => "fileshare",
            _ => "path"
        };
        // File share plans carry the share id in SourcePath.
        FileShareDto? share = null;
        if (scope == "fileshare")
        {
            share = _db.GetFileShare(req.SourcePath ?? "")
                ?? throw new InvalidOperationException("File share tapılmadı.");
            if (!string.Equals(share.AgentId, agent.Id, StringComparison.Ordinal))
                throw new InvalidOperationException("File share başqa agentə aiddir.");
        }
        var labelPath = scope switch
        {
            "system" => "Tam Sistem (Bütün Disklər)",
            "system-raw" => "Tam Sistem (Raw Blok)",
            "fileshare" => share!.Path,
            _ => req.SourcePath ?? ""
        };

        var jobKey = share?.ManifestKey ?? (scope == "path" ? (req.SourcePath ?? "") : scope);
        var running = _db.GetActiveBackupJob($"agent:{agent.Id}", jobKey);
        if (running is not null)
            throw new InvalidOperationException($"{running.VmName} üçün əvvəlki backup hələ bitməyib ({running.Status}). Yenisi başladılmadı.");

        var job = _db.CreateBackupJob(
            targetId: $"agent:{agent.Id}",
            targetName: agent.LocalRoot is null ? $"Agent: {agent.Name}" : agent.Name,
            vmMoRef: jobKey,
            vmName: share is null ? $"{agent.Name} ({labelPath})" : $"{share.Name} ({agent.Name}: {labelPath})",
            repoId: repo.Id,
            repoName: repo.Name,
            backupType: scope == "path" ? "agent-tar" : scope);

        var state = new ActiveAgentJobState();
        _active[job.Id] = state;

        _ = Task.Run(async () =>
        {
            try
            {
                void OnProgress(ProxyProgressUpdate prog) => _db.UpdateBackupJobProgress(
                    job.Id, prog.BytesProcessed, prog.TotalBytes, prog.Percent, prog.SpeedMbS);
                void OnStarted(IProxyJobHandle handle)
                {
                    state.Handle = handle;
                    if (state.CancelRequested)
                        _ = handle.SendCommandAsync("cancel");
                }
                var res = share is not null
                    ? await _local.RunFileShareBackupControlledAsync(agent, share, repo.Path, repo.PlainPassphrase, OnProgress, OnStarted, state.Cts.Token)
                    : await _proxy.RunAgentBackupControlledAsync(
                    agent,
                    scope,
                    req.SourcePath ?? "",
                    repo.Path,
                    repo.PlainPassphrase,
                    req.UseSnapshot,
                    req.AppQuiesce,
                    prog => _db.UpdateBackupJobProgress(
                        job.Id, prog.BytesProcessed, prog.TotalBytes, prog.Percent, prog.SpeedMbS),
                    handle =>
                    {
                        state.Handle = handle;
                        if (state.CancelRequested)
                            _ = handle.SendCommandAsync("cancel");
                    },
                    state.Cts.Token);

                _db.CompleteBackupJobSuccess(job.Id, res);
                if (res.Stats.EntropyAlert)
                {
                    _db.RecordSecurityEvent(
                        "CRITICAL",
                        "RANSOMWARE_ENTROPY",
                        $"Agent backup-da ransomware şübhəsi ({agent.Name}): entropiya={res.Stats.EntropyScore:F2}, sıxılma={res.Stats.CompressRatio:P0}. {res.Stats.AnomalyReason}",
                        job.VmName,
                        res.Manifest.BackupId);
                }
            }
            catch (ProxyCommandException ex) when (state.CancelRequested)
            {
                _db.CompleteBackupJobCancelled(job.Id, ex.LogOutput);
            }
            catch (OperationCanceledException) when (state.CancelRequested)
            {
                _db.CompleteBackupJobCancelled(job.Id);
            }
            catch (ProxyCommandException ex)
            {
                _logger.LogWarning("Agent backup job {JobId} failed: {Message}", job.Id, ex.Message);
                _db.CompleteBackupJobError(job.Id, ex.Message, ex.LogOutput);
                _alerts.NotifyBackupFailed(job.VmName, job.TargetName, job.RepositoryName, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Agent job {JobId} failed", job.Id);
                _db.CompleteBackupJobError(job.Id, ex.Message);
                _alerts.NotifyBackupFailed(job.VmName, job.TargetName, job.RepositoryName, ex.Message);
            }
            finally
            {
                _active.TryRemove(job.Id, out _);
                state.Cts.Dispose();
            }
        });

        return await Task.FromResult(job);
    }

    public async Task<BackupJobDto?> ControlJobAsync(string jobId, string action)
    {
        if (!_active.TryGetValue(jobId, out var state)) return null;
        if (action == "cancel")
        {
            state.CancelRequested = true;
            state.Cts.Cancel();
        }
        if (state.Handle is not null)
            await state.Handle.SendCommandAsync(action);

        var nextStatus = action switch
        {
            "pause" => "Paused",
            "resume" => "Running",
            "cancel" => "Cancelling",
            _ => "Running"
        };
        _db.UpdateBackupJobStatus(jobId, nextStatus);
        return _db.GetBackupJob(jobId);
    }

    public BackupJobDto StartRestoreToAgent(string agentId, AgentRestoreRequest req)
    {
        var agent = _db.GetGuestAgentSecret(agentId)
            ?? throw new InvalidOperationException("In-Guest Agent tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        var selLabel = req.Paths is { Count: > 0 } ? $" ({req.Paths.Count} fayl/qovluq)" : "";
        var job = _db.CreateRestoreJob(
            targetId: $"agent:{agent.Id}",
            targetName: agent.LocalRoot is null ? $"Agent: {agent.Name}" : agent.Name,
            vmName: $"{agent.Name}{selLabel} → {req.OutDir}",
            repoId: repo.Id,
            repoName: repo.Name,
            backupId: req.BackupId);

        var state = new ActiveAgentJobState();
        _active[job.Id] = state;

        _ = Task.Run(async () =>
        {
            var logs = new StringBuilder();
            long lastBytes = 0;
            try
            {
                var restoredOutDir = await _proxy.RestoreToAgentAsync(
                    agent,
                    repo.Path,
                    repo.PlainPassphrase,
                    req.BackupId,
                    req.OutDir,
                    state.Cts.Token,
                    prog =>
                    {
                        if (prog.TotalBytes > 0) lastBytes = prog.TotalBytes;
                        else if (prog.BytesProcessed > lastBytes) lastBytes = prog.BytesProcessed;
                        _db.UpdateBackupJobProgress(
                            job.Id, prog.BytesProcessed, prog.TotalBytes, prog.Percent, prog.SpeedMbS);
                    },
                    line => logs.AppendLine(line),
                    req.DiskIndex,
                    req.Paths);

                logs.AppendLine($"Restored -> {agent.Name} ({restoredOutDir})");
                _db.CompleteRestoreJobSuccess(
                    job.Id,
                    new DirectRestoreResult(agent.Name, req.BackupId, restoredOutDir, 1, false),
                    lastBytes,
                    logs.ToString().Trim());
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
                _logger.LogWarning("Agent restore job {JobId} failed: {Message}", job.Id, ex.Message);
                _db.CompleteBackupJobError(job.Id, ex.Message, ex.LogOutput);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Agent restore job {JobId} failed", job.Id);
                _db.CompleteBackupJobError(job.Id, ex.Message, logs.ToString().Trim());
            }
            finally
            {
                _active.TryRemove(job.Id, out _);
                state.Cts.Dispose();
            }
        });

        return job;
    }

    public async Task<string> RestoreToAgentAsync(string agentId, AgentRestoreRequest req, CancellationToken ct)
    {
        var agent = _db.GetGuestAgentSecret(agentId)
            ?? throw new InvalidOperationException("In-Guest Agent tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        return await _proxy.RestoreToAgentAsync(
            agent, repo.Path, repo.PlainPassphrase, req.BackupId, req.OutDir, ct,
            diskIndex: req.DiskIndex, selectedPaths: req.Paths);
    }

    public async Task<string> ArchiveDbLogsAsync(string agentId, AgentPitrArchiveRequest req, CancellationToken ct)
    {
        var agent = _db.GetGuestAgentSecret(agentId)
            ?? throw new InvalidOperationException("In-Guest Agent tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        var body = JsonContent(new
        {
            engine = req.Engine,
            log_dir = req.LogDir,
            repo_path = repo.Path,
            passphrase = repo.PlainPassphrase
        });
        using var client = CreateClient(agent, TimeSpan.FromMinutes(5));
        using var res = await client.PostAsync($"{agent.BaseUrl}/v1/pitr/archive", body, ct);
        var raw = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode)
            throw new InvalidOperationException($"Agent PITR archive xətası ({(int)res.StatusCode}): {raw}");
        return raw;
    }

    public async Task<string> RestoreDbPitrAsync(string agentId, AgentPitrRestoreRequest req, CancellationToken ct)
    {
        var agent = _db.GetGuestAgentSecret(agentId)
            ?? throw new InvalidOperationException("In-Guest Agent tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        var body = JsonContent(new
        {
            engine = req.Engine,
            target_time = req.TargetTimeUtc,
            host_name = "",
            repo_path = repo.Path,
            passphrase = repo.PlainPassphrase,
            out_dir = req.OutDir,
            include_base = req.IncludeBase
        });
        using var client = CreateClient(agent, TimeSpan.FromMinutes(15));
        using var res = await client.PostAsync($"{agent.BaseUrl}/v1/pitr/restore", body, ct);
        var raw = await res.Content.ReadAsStringAsync(ct);
        if (!res.IsSuccessStatusCode)
            throw new InvalidOperationException($"Agent PITR bərpa xətası ({(int)res.StatusCode}): {raw}");
        return raw;
    }

    public async Task<(GuestAgentDto Agent, AgentDeployResultDto DeployResult)> DeployAgentAsync(
        AgentDeployRequest req, CancellationToken ct) =>
        await DeployAgentCoreAsync(req, null, null, ct);

    public BackupJobDto StartDeployAgentJob(AgentDeployRequest req)
    {
        var (targetOs, binPath) = ResolveAndValidateDeployBinary(req);
        var agentName = string.IsNullOrWhiteSpace(req.Name) ? req.Host.Trim() : req.Name.Trim();
        var transportLabel = $"{targetOs}/{((req.Transport ?? "auto").Trim().ToLowerInvariant())}";
        var job = _db.CreateDeployJob(agentName, req.Host.Trim(), transportLabel);

        _ = Task.Run(async () =>
        {
            var logs = new StringBuilder();
            long lastBytes = 0;
            try
            {
                var (agent, deploy) = await DeployAgentCoreAsync(
                    req,
                    prog =>
                    {
                        if (prog.TotalBytes > 0) lastBytes = prog.TotalBytes;
                        else if (prog.BytesProcessed > lastBytes) lastBytes = prog.BytesProcessed;
                        _db.UpdateBackupJobProgress(job.Id, prog.BytesProcessed, prog.TotalBytes, prog.Percent, prog.SpeedMbS);
                    },
                    line => logs.AppendLine(line),
                    CancellationToken.None);

                if (!string.IsNullOrWhiteSpace(deploy.Log))
                    logs.AppendLine(deploy.Log);
                _db.CompleteDeployJobSuccess(job.Id, agent.Id, deploy, lastBytes, logs.ToString().Trim());
            }
            catch (ProxyCommandException ex)
            {
                _logger.LogWarning("Agent deploy job {JobId} failed: {Message}", job.Id, ex.Message);
                _db.CompleteBackupJobError(job.Id, ex.Message, ex.LogOutput);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Agent deploy job {JobId} failed", job.Id);
                _db.CompleteBackupJobError(job.Id, ex.Message, logs.ToString().Trim());
            }
        });

        return job;
    }

    private (string TargetOs, string BinPath) ResolveAndValidateDeployBinary(AgentDeployRequest req)
    {
        var targetOs = string.Equals(req.TargetOs?.Trim(), "windows", StringComparison.OrdinalIgnoreCase)
            ? "windows"
            : "linux";
        var binPath = PlatformHelper.ResolveAgentBinaryPath(targetOs, _env.ContentRootPath);
        if (!File.Exists(binPath))
            throw new InvalidOperationException($"Agent binary tapılmadı: '{binPath}'.");
        return (targetOs, binPath);
    }

    private async Task<(GuestAgentDto Agent, AgentDeployResultDto DeployResult)> DeployAgentCoreAsync(
        AgentDeployRequest req,
        Action<ProxyProgressUpdate>? onProgress,
        Action<string>? onLog,
        CancellationToken ct)
    {
        var (targetOs, binPath) = ResolveAndValidateDeployBinary(req);

        var token = string.IsNullOrWhiteSpace(req.AuthToken)
            ? Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant()
            : req.AuthToken.Trim();
        var transport = (req.Transport ?? "auto").Trim().ToLowerInvariant();
        var useWinRm = targetOs == "windows" && OperatingSystem.IsWindows() &&
                       (transport == "winrm" || (transport == "auto" && req.RemotePort != 22));

        AgentDeployResultDto deployRes;
        if (useWinRm)
        {
            var size = new FileInfo(binPath).Length;
            onProgress?.Invoke(new ProxyProgressUpdate(0, "Agent Deploy", 0, size, 15, 0));
            deployRes = await DeployWindowsViaWinRmAsync(req, binPath, token, ct);
            onProgress?.Invoke(new ProxyProgressUpdate(0, "Agent Deploy", size, size, 95, 0));
        }
        else
        {
            deployRes = await _proxy.DeployAgentOverSshAsync(req, binPath, token, ct, onProgress, onLog);
        }

        var agentName = string.IsNullOrWhiteSpace(req.Name) ? req.Host.Trim() : req.Name.Trim();
        var created = _db.CreateGuestAgent(new GuestAgentCreateRequest(
            Name: agentName,
            BaseUrl: deployRes.AgentUrl,
            AuthToken: token,
            InsecureTls: true));

        var secret = _db.GetGuestAgentSecret(created.Id)!;
        Exception? lastHealthErr = null;
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                var health = await CheckHealthAsync(secret, ct);
                _db.SaveGuestAgentHealth(created.Id, health);
                lastHealthErr = null;
                break;
            }
            catch (Exception ex)
            {
                lastHealthErr = ex;
                if (attempt < 2) await Task.Delay(1000, ct);
            }
        }
        if (lastHealthErr is not null)
        {
            _db.SaveGuestAgentError(created.Id, lastHealthErr.Message);
        }

        _db.RecordSecurityEvent("INFO", "AGENT_REMOTE_DEPLOYED",
            $"Uzaq VM-ə agent deploy edildi: {agentName} ({deployRes.TargetOs}/{deployRes.Transport}) -> {deployRes.AgentUrl}");

        var dto = _db.GetGuestAgentById(created.Id) ?? created;
        return (dto, deployRes);
    }

    private static async Task<AgentDeployResultDto> DeployWindowsViaWinRmAsync(
        AgentDeployRequest req, string localExePath, string bearerToken, CancellationToken ct)
    {
        var host = req.Host.Trim();
        var agentPort = req.AgentPort > 0 ? req.AgentPort : 8444;
        var winrmPort = req.RemotePort > 0 ? req.RemotePort : 5985;
        var useSsl = winrmPort == 5986;

        static string PsEsc(string s) => "'" + s.Replace("'", "''") + "'";
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $sec = ConvertTo-SecureString -String {{PsEsc(req.Password ?? "")}} -AsPlainText -Force
            $cred = New-Object System.Management.Automation.PSCredential({{PsEsc(req.Username.Trim())}}, $sec)
            $opt = New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck
            $sessArgs = @{ ComputerName = {{PsEsc(host)}}; Port = {{winrmPort}}; Credential = $cred; SessionOption = $opt }
            if (${{useSsl.ToString().ToLowerInvariant()}}) { $sessArgs['UseSSL'] = $true }
            $sess = New-PSSession @sessArgs
            try {
                Invoke-Command -Session $sess -ScriptBlock {
                    New-Item -ItemType Directory -Force -Path 'C:\Program Files\DXVault\agent' | Out-Null
                }
                Copy-Item -Path {{PsEsc(localExePath)}} -Destination 'C:\Program Files\DXVault\agent\dxvault-agent.exe' -ToSession $sess -Force
                $out = Invoke-Command -Session $sess -ScriptBlock {
                    param($port, $tok)
                    New-NetFirewallRule -DisplayName "DXVault In-Guest Agent ($port)" -Direction Inbound -Protocol TCP -LocalPort $port -Action Allow -ErrorAction SilentlyContinue | Out-Null
                    & 'C:\Program Files\DXVault\agent\dxvault-agent.exe' install-service --listen "0.0.0.0:$port" --token $tok --service-name 'DXVaultAgent'
                } -ArgumentList {{agentPort}}, {{PsEsc(bearerToken)}}
                $out | Out-String
            } finally {
                if ($sess) { Remove-PSSession $sess -ErrorAction SilentlyContinue }
            }
            """;

        var enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var psi = new ProcessStartInfo
        {
            FileName = "powershell",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-EncodedCommand");
        psi.ArgumentList.Add(enc);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("PowerShell WinRM deploy başladılmadı.");
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(ct);
        var stderrTask = proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (proc.ExitCode != 0)
        {
            var err = string.IsNullOrWhiteSpace(stderr) ? stdout : stderr;
            throw new InvalidOperationException($"WinRM deploy xətası: {err.Trim()}");
        }

        return new AgentDeployResultDto(
            Status: "ok",
            Host: host,
            TargetOs: "windows",
            Transport: "winrm",
            ServiceName: "DXVaultAgent",
            AgentUrl: $"http://{host}:{agentPort}",
            Token: bearerToken,
            Log: stdout.Trim());
    }

    private static HttpClient CreateClient(GuestAgentSecretRecord agent, TimeSpan timeout)
    {
        var handler = new HttpClientHandler();
        if (agent.InsecureTls)
        {
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }
        var client = new HttpClient(handler) { Timeout = timeout };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", agent.PlainToken);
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
                if (doc.RootElement.TryGetProperty("error", out var e))
                    throw new InvalidOperationException(e.GetString() ?? $"HTTP {(int)res.StatusCode}");
            }
            catch (JsonException) { }
            throw new InvalidOperationException($"Agent HTTP {(int)res.StatusCode}: {raw}");
        }
        return JsonSerializer.Deserialize<T>(raw) ?? throw new InvalidOperationException("Empty agent JSON");
    }
}
