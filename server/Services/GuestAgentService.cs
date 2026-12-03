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
    private sealed record ActiveAgentHandle(GuestAgentSecretRecord Agent, string RemoteJobId);

    private readonly VaultDatabase _db;
    private readonly EmailAlertService _alerts;
    private readonly IProxyRunner _proxy;
    private readonly IHostEnvironment _env;
    private readonly ILogger<GuestAgentService> _logger;
    private readonly ConcurrentDictionary<string, ActiveAgentHandle> _active = new();

    public GuestAgentService(
        VaultDatabase db,
        EmailAlertService alerts,
        IProxyRunner proxy,
        IHostEnvironment env,
        ILogger<GuestAgentService> logger)
    {
        _db = db;
        _alerts = alerts;
        _proxy = proxy;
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
            _ => "path"
        };
        var labelPath = scope switch
        {
            "system" => "Tam Sistem (Bütün Disklər)",
            "system-raw" => "Tam Sistem (Raw Blok)",
            _ => req.SourcePath ?? ""
        };

        var body = JsonContent(new
        {
            scope,
            source_path = req.SourcePath ?? "",
            repo_path = repo.Path,
            passphrase = repo.PlainPassphrase,
            use_snapshot = req.UseSnapshot,
            app_quiesce = req.AppQuiesce ?? ""
        });

        using var client = CreateClient(agent, TimeSpan.FromSeconds(20));
        using var startRes = await client.PostAsync($"{agent.BaseUrl}/v1/backup/start", body, ct);
        var started = await ReadJsonOrThrow<StartResp>(startRes, ct);

        var job = _db.CreateBackupJob(
            targetId: $"agent:{agent.Id}",
            targetName: $"Agent: {agent.Name}",
            vmMoRef: scope == "path" ? (req.SourcePath ?? "") : scope,
            vmName: $"{agent.Name} ({labelPath})",
            repoId: repo.Id,
            repoName: repo.Name,
            backupType: scope == "path" ? "agent-tar" : scope);

        _active[job.Id] = new ActiveAgentHandle(agent, started.JobId);

        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    await Task.Delay(1000);
                    using var pollClient = CreateClient(agent, TimeSpan.FromSeconds(15));
                    using var pollRes = await pollClient.GetAsync($"{agent.BaseUrl}/v1/jobs/{started.JobId}");
                    var state = await ReadJsonOrThrow<AgentJobState>(pollRes, CancellationToken.None);

                    if (state.Progress is not null)
                    {
                        _db.UpdateBackupJobProgress(
                            job.Id,
                            state.Progress.BytesProcessed,
                            state.Progress.TotalBytes,
                            state.Progress.Percent,
                            state.Progress.SpeedMbS);
                    }

                    if (state.Status == "Succeeded" && state.Manifest is not null && state.Stats is not null)
                    {
                        var res = new ProxyBackupResult(state.Manifest, state.Stats, $"Snapshot: {state.SnapshotTech}");
                        _db.CompleteBackupJobSuccess(job.Id, res);
                        if (state.Stats.EntropyAlert)
                        {
                            _db.RecordSecurityEvent(
                                "CRITICAL",
                                "RANSOMWARE_ENTROPY",
                                $"Agent backup-da ransomware şübhəsi ({agent.Name}): entropiya={state.Stats.EntropyScore:F2}, sıxılma={state.Stats.CompressRatio:P0}. {state.Stats.AnomalyReason}",
                                job.VmName,
                                state.Manifest.BackupId);
                        }
                        break;
                    }
                    if (state.Status == "Cancelled")
                    {
                        _db.CompleteBackupJobCancelled(job.Id, $"Snapshot: {state.SnapshotTech}");
                        break;
                    }
                    if (state.Status == "Failed")
                    {
                        var errMsg = state.ErrorMessage ?? "Agent backup failed";
                        _db.CompleteBackupJobError(job.Id, errMsg);
                        _alerts.NotifyBackupFailed(job.VmName, job.TargetName, job.RepositoryName, errMsg);
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Agent job {JobId} monitor failed", job.Id);
                _db.CompleteBackupJobError(job.Id, ex.Message);
                _alerts.NotifyBackupFailed(job.VmName, job.TargetName, job.RepositoryName, ex.Message);
            }
            finally
            {
                _active.TryRemove(job.Id, out _);
            }
        });

        return job;
    }

    public async Task<BackupJobDto?> ControlJobAsync(string jobId, string action)
    {
        if (!_active.TryGetValue(jobId, out var h)) return null;
        using var client = CreateClient(h.Agent, TimeSpan.FromSeconds(15));
        using var res = await client.PostAsync($"{h.Agent.BaseUrl}/v1/jobs/{h.RemoteJobId}/{action}", null);
        if (res.IsSuccessStatusCode)
        {
            var nextStatus = action switch
            {
                "pause" => "Paused",
                "resume" => "Running",
                "cancel" => "Cancelling",
                _ => "Running"
            };
            _db.UpdateBackupJobStatus(jobId, nextStatus);
        }
        return _db.GetBackupJob(jobId);
    }

    public async Task<string> RestoreToAgentAsync(string agentId, AgentRestoreRequest req, CancellationToken ct)
    {
        var agent = _db.GetGuestAgentSecret(agentId)
            ?? throw new InvalidOperationException("In-Guest Agent tapılmadı.");
        var repo = _db.GetRepositorySecret(req.RepositoryId)
            ?? throw new InvalidOperationException("Repository tapılmadı.");

        var body = JsonContent(new
        {
            repo_path = repo.Path,
            passphrase = repo.PlainPassphrase,
            backup_id = req.BackupId,
            out_dir = req.OutDir
        });
        using var client = CreateClient(agent, TimeSpan.FromMinutes(180));
        using var res = await client.PostAsync($"{agent.BaseUrl}/v1/restore", body, ct);
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        if (!res.IsSuccessStatusCode)
        {
            var msg = doc.RootElement.TryGetProperty("error", out var e) ? e.GetString() : $"HTTP {(int)res.StatusCode}";
            throw new InvalidOperationException(msg);
        }
        return req.OutDir;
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

    private sealed record StartResp([property: JsonPropertyName("job_id")] string JobId);

    private sealed record AgentProgress(
        [property: JsonPropertyName("bytes_processed")] long BytesProcessed,
        [property: JsonPropertyName("total_bytes")] long TotalBytes,
        [property: JsonPropertyName("percent")] double Percent,
        [property: JsonPropertyName("speed_mb_s")] double SpeedMbS
    );

    private sealed record AgentJobState(
        [property: JsonPropertyName("status")] string Status,
        [property: JsonPropertyName("snapshot_tech")] string? SnapshotTech,
        [property: JsonPropertyName("progress")] AgentProgress? Progress,
        [property: JsonPropertyName("manifest")] ProxyBackupManifest? Manifest,
        [property: JsonPropertyName("stats")] ProxyBackupStats? Stats,
        [property: JsonPropertyName("error_message")] string? ErrorMessage
    );
}
