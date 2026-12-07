using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>
/// Manages Instant Live Mounts:
/// - "esxi": Veeam vPower-style built-in NFSv3 + CoW overlay mounted directly on ESXi (datastore + registered VM)
/// - "nbd":  Block-level HTTP Range proxy + NBD TCP stream for direct Linux / QEMU inspection
/// </summary>
public sealed class LiveMountManager : IDisposable
{
    private sealed record ActiveMount(
        LiveMountDto Dto,
        Process? Process,
        string InternalHttpUrl,
        int NbdPort,
        bool ExposeLan,
        TargetSecretRecord? Target = null
    );

    private sealed class VPowerDaemon
    {
        public required Process Process { get; init; }
        public required string CtrlBaseUrl { get; init; }
        public required string CtrlToken { get; init; }
    }

    private sealed record VPowerExportResponse(
        [property: JsonPropertyName("mount_id")] string MountId,
        [property: JsonPropertyName("export_path")] string ExportPath,
        [property: JsonPropertyName("vm_dir_name")] string VmDirName,
        [property: JsonPropertyName("vm_name")] string VmName,
        [property: JsonPropertyName("disk_format")] string? DiskFormat,
        [property: JsonPropertyName("disk_count")] int DiskCount,
        [property: JsonPropertyName("disk_sizes")] List<long>? DiskSizes,
        [property: JsonPropertyName("firmware")] string? Firmware,
        [property: JsonPropertyName("guest_id")] string? GuestId,
        [property: JsonPropertyName("controller")] string? Controller,
        [property: JsonPropertyName("source_vm_moref")] string? SourceVmMoRef,
        [property: JsonPropertyName("total_bytes")] long TotalBytes,
        [property: JsonPropertyName("suggested_nfs_ip")] string? SuggestedNfsIp
    );

    private sealed record EsxiMountCliResult(
        [property: JsonPropertyName("datastore_name")] string DatastoreName,
        [property: JsonPropertyName("datastore_moref")] string DatastoreMoRef,
        [property: JsonPropertyName("host_name")] string HostName,
        [property: JsonPropertyName("vm_moref")] string VmMoRef,
        [property: JsonPropertyName("vm_name")] string VmName,
        [property: JsonPropertyName("powered_on")] bool PoweredOn
    );

    private readonly string _proxyBinaryPath;
    private readonly ConcurrentDictionary<string, ActiveMount> _mounts = new();
    private readonly SemaphoreSlim _vpowerLock = new(1, 1);
    private VPowerDaemon? _vpower;

    private static readonly HttpClient InternalHttp = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseProxy = false
    })
    {
        Timeout = Timeout.InfiniteTimeSpan
    };

    public LiveMountManager(IConfiguration configuration, IHostEnvironment env)
    {
        _proxyBinaryPath = PlatformHelper.ResolveProxyPath(configuration["DXVault:ProxyBinaryPath"], env.ContentRootPath);
    }

    public List<LiveMountDto> ListMounts(string? externalHost = null)
    {
        foreach (var kv in _mounts)
        {
            if (kv.Value.Process is { HasExited: true })
            {
                _mounts.TryRemove(kv.Key, out _);
                kv.Value.Process.Dispose();
            }
        }
        return _mounts.Values
            .Select(m => FormatDtoForClient(m, externalHost))
            .OrderByDescending(m => m.StartedUtc)
            .ToList();
    }

    public async Task<LiveMountDto> StartEsxiInstantMountAsync(
        RepositorySecretRecord repo,
        TargetSecretRecord target,
        LiveMountStartRequest req,
        string? externalHost,
        CancellationToken ct)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");

        var daemon = await EnsureVPowerNfsAsync(ct);
        var mountId = Guid.NewGuid().ToString("N")[..10];
        var datastoreName = $"DXVault-Live-{mountId}";

        using var addReq = new HttpRequestMessage(HttpMethod.Post, $"{daemon.CtrlBaseUrl}/exports")
        {
            Content = JsonContent.Create(new
            {
                mount_id = mountId,
                repo_path = repo.Path,
                passphrase = repo.PlainPassphrase,
                backup_id = req.BackupId,
                vm_name = req.VmName ?? "",
                network_name = req.NetworkName ?? "",
                num_cpus = Math.Max(1, req.NumCpus),
                memory_mb = Math.Max(256, req.MemoryMb),
                target_endpoint = target.Endpoint,
                target_user = target.Username,
                target_password = target.PlainPassword,
                target_insecure = target.InsecureTls
            })
        };
        addReq.Headers.Authorization = new AuthenticationHeaderValue("Bearer", daemon.CtrlToken);
        using var expRes = await InternalHttp.SendAsync(addReq, ct);
        var expBody = await expRes.Content.ReadAsStringAsync(ct);
        if (!expRes.IsSuccessStatusCode)
        {
            throw new InvalidOperationException(ExtractErrorJson(expBody, expRes.StatusCode));
        }
        var expInfo = JsonSerializer.Deserialize<VPowerExportResponse>(expBody)
            ?? throw new InvalidOperationException("vPower NFS export boş cavab qaytardı.");

        var nfsServerIp = !string.IsNullOrWhiteSpace(req.NfsServerIp)
            ? req.NfsServerIp.Trim()
            : (!string.IsNullOrWhiteSpace(expInfo.SuggestedNfsIp) ? expInfo.SuggestedNfsIp : (externalHost ?? ""));
        if (string.IsNullOrWhiteSpace(nfsServerIp) || nfsServerIp is "127.0.0.1" or "localhost" or "::1")
        {
            await DeleteVPowerExportSafeAsync(daemon, mountId);
            throw new InvalidOperationException("ESXi-nin qoşula biləcəyi DXVault server IP ünvanı müəyyən edilmədi. Xahiş edirik NFS Server IP sahəsini doldurun.");
        }

        EsxiMountCliResult mountRes;
        try
        {
            var args = new List<string>
            {
                "esxi-live-mount",
                "--action", "mount",
                "--endpoint", target.Endpoint,
                "--user", target.Username,
                "--nfs-ip", nfsServerIp,
                "--nfs-path", expInfo.ExportPath,
                "--datastore", datastoreName,
                "--vm-dir", expInfo.VmDirName,
                "--vm-name", expInfo.VmName,
                "--cpus", Math.Max(1, req.NumCpus).ToString(),
                "--memory-mb", Math.Max(256, req.MemoryMb).ToString(),
                "--json"
            };
            if (!string.IsNullOrWhiteSpace(req.NetworkName))
            {
                args.Add("--network");
                args.Add(req.NetworkName.Trim());
            }
            if (expInfo.DiskSizes is { Count: > 0 })
            {
                args.Add("--disk-sizes");
                args.Add(string.Join(",", expInfo.DiskSizes));
            }
            if (!string.IsNullOrWhiteSpace(expInfo.Firmware))
            {
                args.Add("--firmware");
                args.Add(expInfo.Firmware);
            }
            if (!string.IsNullOrWhiteSpace(expInfo.GuestId))
            {
                args.Add("--guest-id");
                args.Add(expInfo.GuestId);
            }
            if (!string.IsNullOrWhiteSpace(expInfo.Controller))
            {
                args.Add("--controller");
                args.Add(expInfo.Controller);
            }
            if (!string.IsNullOrWhiteSpace(expInfo.SourceVmMoRef))
            {
                args.Add("--source-vm-moref");
                args.Add(expInfo.SourceVmMoRef);
            }
            if (!string.IsNullOrWhiteSpace(req.HostName))
            {
                args.Add("--host");
                args.Add(req.HostName.Trim());
            }
            if (target.InsecureTls) args.Add("--insecure");
            if (req.PowerOn) args.Add("--power-on");

            var stdout = await RunProxyCliAsync(args, target.PlainPassword, ct);
            mountRes = JsonSerializer.Deserialize<EsxiMountCliResult>(stdout)
                ?? throw new InvalidOperationException("esxi-live-mount boş JSON qaytardı.");
        }
        catch
        {
            await DeleteVPowerExportSafeAsync(daemon, mountId);
            throw;
        }

        var dto = new LiveMountDto(
            MountId: mountId,
            RepositoryId: repo.Id,
            BackupId: req.BackupId,
            DiskIndex: 0,
            HttpUrl: "",
            NbdUrl: $"nfs://{nfsServerIp}{expInfo.ExportPath}",
            StartedUtc: DateTimeOffset.UtcNow.ToString("O"),
            DiskFormat: expInfo.DiskFormat,
            FileName: $"{expInfo.VmName}.vmx",
            SizeBytes: expInfo.TotalBytes,
            ExposeLan: true,
            NbdPort: 2049,
            Mode: "esxi",
            TargetId: target.Id,
            TargetName: target.Name,
            HostName: mountRes.HostName,
            DatastoreName: mountRes.DatastoreName,
            VmMoRef: mountRes.VmMoRef,
            VmName: mountRes.VmName,
            PoweredOn: mountRes.PoweredOn);

        _mounts[mountId] = new ActiveMount(dto, null, "", 2049, true, target);
        return dto;
    }

    public async Task<LiveMountDto> StartMountAsync(
        RepositorySecretRecord repo,
        string backupId,
        int diskIndex,
        bool exposeLan,
        string? externalHost,
        CancellationToken ct)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");

        var mountId = Guid.NewGuid().ToString("N")[..12];
        var nbdBind = exposeLan ? "0.0.0.0" : "127.0.0.1";

        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.Environment["DXVAULT_REPO_PASSPHRASE"] = repo.PlainPassphrase;
        foreach (var a in new[]
        {
            "live-mount",
            "--repo", repo.Path,
            "--backup-id", backupId,
            "--disk-index", Math.Max(0, diskIndex).ToString(),
            "--listen-http", "127.0.0.1:0",
            "--listen-nbd", $"{nbdBind}:0"
        })
        {
            psi.ArgumentList.Add(a);
        }

        var proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var readyTcs = new TaskCompletionSource<Dictionary<string, string>>(TaskCreationOptions.RunContinuationsAsynchronously);
        var errBuf = new System.Text.StringBuilder();

        if (!proc.Start())
            throw new InvalidOperationException("Live Mount prosesi başladılmadı.");

        _ = Task.Run(async () =>
        {
            try
            {
                while (await proc.StandardOutput.ReadLineAsync() is { } line)
                {
                    if (line.StartsWith("LIVE_MOUNT_READY ", StringComparison.Ordinal))
                    {
                        var kv = ParseKeyValuePairs(line["LIVE_MOUNT_READY ".Length..]);
                        readyTcs.TrySetResult(kv);
                    }
                }
            }
            catch { /* process exited */ }
            finally
            {
                readyTcs.TrySetException(new InvalidOperationException("Live Mount gözlənilmədən dayandı."));
            }
        });

        _ = Task.Run(async () =>
        {
            try
            {
                while (await proc.StandardError.ReadLineAsync() is { } line)
                {
                    lock (errBuf) errBuf.AppendLine(line);
                }
            }
            catch { /* process exited */ }
        });

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(25));

        Dictionary<string, string> meta;
        try
        {
            meta = await readyTcs.Task.WaitAsync(timeoutCts.Token);
        }
        catch (Exception ex)
        {
            await Task.Delay(80, CancellationToken.None);
            string errMsg;
            lock (errBuf) errMsg = errBuf.ToString().Trim();
            try
            {
                if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            }
            catch { /* ignore */ }
            proc.Dispose();
            if (!string.IsNullOrWhiteSpace(errMsg))
                throw new InvalidOperationException(errMsg);
            throw new InvalidOperationException($"Live Mount başladılmadı: {ex.Message}");
        }

        var httpListen = meta.GetValueOrDefault("http", "");
        var nbdListen = meta.GetValueOrDefault("nbd", "");
        var fileName = meta.GetValueOrDefault("file", "disk.raw");
        var diskFormat = meta.GetValueOrDefault("format", "");
        _ = long.TryParse(meta.GetValueOrDefault("size", "0"), out var sizeBytes);

        var nbdPort = 0;
        var lastColon = nbdListen.LastIndexOf(':');
        if (lastColon >= 0) _ = int.TryParse(nbdListen[(lastColon + 1)..], out nbdPort);

        var internalHttpUrl = $"http://{httpListen}/{fileName}";
        var baseDto = new LiveMountDto(
            mountId,
            repo.Id,
            backupId,
            diskIndex,
            $"/api/live-mounts/{mountId}/stream/{fileName}",
            BuildNbdUrl(exposeLan, externalHost, nbdPort),
            DateTimeOffset.UtcNow.ToString("O"),
            string.IsNullOrWhiteSpace(diskFormat) ? null : diskFormat,
            fileName,
            sizeBytes,
            exposeLan,
            nbdPort,
            Mode: "nbd");

        var active = new ActiveMount(baseDto, proc, internalHttpUrl, nbdPort, exposeLan);
        _mounts[mountId] = active;
        return FormatDtoForClient(active, externalHost);
    }

    public async Task ProxyStreamAsync(string mountId, HttpContext httpContext, bool download, CancellationToken ct)
    {
        if (!_mounts.TryGetValue(mountId, out var mount) || string.IsNullOrWhiteSpace(mount.InternalHttpUrl) || (mount.Process is { HasExited: true }))
        {
            httpContext.Response.StatusCode = StatusCodes.Status404NotFound;
            await httpContext.Response.WriteAsJsonAsync(new { error = "Aktiv HTTP/NBD Live Mount tapılmadı." }, ct);
            return;
        }

        var method = HttpMethods.IsHead(httpContext.Request.Method) ? HttpMethod.Head : HttpMethod.Get;
        using var reqMsg = new HttpRequestMessage(method, mount.InternalHttpUrl);
        if (httpContext.Request.Headers.TryGetValue("Range", out var rangeVals))
        {
            foreach (var rv in rangeVals)
            {
                if (!string.IsNullOrWhiteSpace(rv) && RangeHeaderValue.TryParse(rv, out var parsedRange))
                    reqMsg.Headers.Range = parsedRange;
            }
        }
        if (httpContext.Request.Headers.TryGetValue("If-Range", out var ifRange) && !string.IsNullOrWhiteSpace(ifRange))
        {
            reqMsg.Headers.TryAddWithoutValidation("If-Range", (IEnumerable<string>)ifRange);
        }

        using var upstream = await InternalHttp.SendAsync(reqMsg, HttpCompletionOption.ResponseHeadersRead, ct);
        httpContext.Response.StatusCode = (int)upstream.StatusCode;

        foreach (var h in upstream.Headers)
        {
            if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) continue;
            httpContext.Response.Headers[h.Key] = h.Value.ToArray();
        }
        foreach (var h in upstream.Content.Headers)
        {
            if (h.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) continue;
            httpContext.Response.Headers[h.Key] = h.Value.ToArray();
        }
        if (download && !string.IsNullOrWhiteSpace(mount.Dto.FileName))
        {
            httpContext.Response.Headers["Content-Disposition"] = $"attachment; filename=\"{mount.Dto.FileName}\"";
        }

        if (method == HttpMethod.Get)
        {
            await using var stream = await upstream.Content.ReadAsStreamAsync(ct);
            await stream.CopyToAsync(httpContext.Response.Body, ct);
        }
    }

    public async Task<bool> StopMountAsync(string mountId, CancellationToken ct = default)
    {
        if (!_mounts.TryRemove(mountId, out var m))
            return false;

        if (m.Dto.Mode == "esxi")
        {
            Exception? unmountErr = null;
            if (m.Target is not null && !string.IsNullOrWhiteSpace(m.Dto.DatastoreName))
            {
                try
                {
                    var args = new List<string>
                    {
                        "esxi-live-mount",
                        "--action", "unmount",
                        "--endpoint", m.Target.Endpoint,
                        "--user", m.Target.Username,
                        "--datastore", m.Dto.DatastoreName,
                        "--json"
                    };
                    if (!string.IsNullOrWhiteSpace(m.Dto.HostName))
                    {
                        args.Add("--host");
                        args.Add(m.Dto.HostName);
                    }
                    if (!string.IsNullOrWhiteSpace(m.Dto.VmMoRef))
                    {
                        args.Add("--vm-moref");
                        args.Add(m.Dto.VmMoRef);
                    }
                    if (m.Target.InsecureTls) args.Add("--insecure");
                    await RunProxyCliAsync(args, m.Target.PlainPassword, ct);
                }
                catch (Exception ex)
                {
                    unmountErr = ex;
                }
            }
            if (_vpower is { } daemon && !daemon.Process.HasExited)
            {
                await DeleteVPowerExportSafeAsync(daemon, mountId);
            }
            if (unmountErr is not null)
                throw unmountErr;
            return true;
        }

        try
        {
            if (m.Process is not null && !m.Process.HasExited)
                m.Process.Kill(entireProcessTree: true);
        }
        catch { /* ignore */ }
        m.Process?.Dispose();
        return true;
    }

    public bool StopMount(string mountId) => StopMountAsync(mountId).GetAwaiter().GetResult();

    public void Dispose()
    {
        foreach (var id in _mounts.Keys.ToList())
        {
            try { StopMountAsync(id).GetAwaiter().GetResult(); } catch { /* best-effort */ }
        }
        if (_vpower is { } d)
        {
            try
            {
                if (!d.Process.HasExited) d.Process.Kill(entireProcessTree: true);
            }
            catch { /* ignore */ }
            d.Process.Dispose();
            _vpower = null;
        }
        _vpowerLock.Dispose();
    }

    private async Task<VPowerDaemon> EnsureVPowerNfsAsync(CancellationToken ct)
    {
        await _vpowerLock.WaitAsync(ct);
        try
        {
            if (_vpower is { Process.HasExited: false } existing)
                return existing;

            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            var psi = new ProcessStartInfo
            {
                FileName = _proxyBinaryPath,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.Environment["DXVAULT_VPOWER_TOKEN"] = token;
            foreach (var a in new[]
            {
                "vpower-nfs",
                "--ctrl-listen", "127.0.0.1:0",
                "--nfs-addr", "0.0.0.0:2049",
                "--mount-addr", "0.0.0.0:20048",
                "--portmap-addr", "0.0.0.0:111"
            })
            {
                psi.ArgumentList.Add(a);
            }

            var proc = new Process { StartInfo = psi };
            var readyTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            var errBuf = new System.Text.StringBuilder();
            if (!proc.Start())
                throw new InvalidOperationException("vPower NFS xidməti başladılmadı.");

            _ = Task.Run(async () =>
            {
                try
                {
                    while (await proc.StandardOutput.ReadLineAsync() is { } line)
                    {
                        if (line.StartsWith("VPOWER_NFS_READY ", StringComparison.Ordinal))
                        {
                            var kv = ParseKeyValuePairs(line["VPOWER_NFS_READY ".Length..]);
                            if (kv.TryGetValue("ctrl", out var ctrl))
                                readyTcs.TrySetResult($"http://{ctrl}");
                        }
                    }
                }
                catch { /* ignore */ }
                finally
                {
                    readyTcs.TrySetException(new InvalidOperationException("vPower NFS prosesi dayandı."));
                }
            });

            _ = Task.Run(async () =>
            {
                try
                {
                    while (await proc.StandardError.ReadLineAsync() is { } line)
                    {
                        lock (errBuf) errBuf.AppendLine(line);
                    }
                }
                catch { /* ignore */ }
            });

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));
            string ctrlUrl;
            try
            {
                ctrlUrl = await readyTcs.Task.WaitAsync(timeoutCts.Token);
            }
            catch (Exception ex)
            {
                await Task.Delay(80, CancellationToken.None);
                string errMsg;
                lock (errBuf) errMsg = errBuf.ToString().Trim();
                try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
                proc.Dispose();
                throw new InvalidOperationException(!string.IsNullOrWhiteSpace(errMsg) ? errMsg : $"vPower NFS start xətası: {ex.Message}");
            }

            _vpower = new VPowerDaemon { Process = proc, CtrlBaseUrl = ctrlUrl, CtrlToken = token };
            return _vpower;
        }
        finally
        {
            _vpowerLock.Release();
        }
    }

    private static async Task DeleteVPowerExportSafeAsync(VPowerDaemon daemon, string mountId)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Delete, $"{daemon.CtrlBaseUrl}/exports/{mountId}");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", daemon.CtrlToken);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            await InternalHttp.SendAsync(req, cts.Token);
        }
        catch { /* ignore */ }
    }

    private async Task<string> RunProxyCliAsync(List<string> args, string password, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = _proxyBinaryPath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.Environment["DXVAULT_PASSWORD"] = password;
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = new Process { StartInfo = psi };
        if (!proc.Start())
            throw new InvalidOperationException("dxvault-proxy başladılmadı.");

        var outTask = proc.StandardOutput.ReadToEndAsync(ct);
        var errTask = proc.StandardError.ReadToEndAsync(ct);
        await proc.WaitForExitAsync(ct);
        var stdout = (await outTask).Trim();
        var stderr = (await errTask).Trim();
        if (proc.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(stderr) ? $"dxvault-proxy exited with code {proc.ExitCode}" : stderr);
        return stdout;
    }

    private static Dictionary<string, string> ParseKeyValuePairs(string s)
    {
        var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var tok in s.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = tok.IndexOf('=');
            if (eq > 0) kv[tok[..eq]] = tok[(eq + 1)..];
        }
        return kv;
    }

    private static string ExtractErrorJson(string body, System.Net.HttpStatusCode code)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var el))
                return el.GetString() ?? body;
        }
        catch { /* ignore */ }
        return string.IsNullOrWhiteSpace(body) ? $"HTTP {(int)code}" : body;
    }

    private static LiveMountDto FormatDtoForClient(ActiveMount m, string? externalHost) =>
        m.Dto.Mode == "esxi"
            ? m.Dto
            : m.Dto with { NbdUrl = BuildNbdUrl(m.ExposeLan, externalHost, m.NbdPort) };

    private static string BuildNbdUrl(bool exposeLan, string? externalHost, int nbdPort)
    {
        var host = exposeLan && !string.IsNullOrWhiteSpace(externalHost) ? externalHost : "127.0.0.1";
        return $"nbd://{host}:{nbdPort}";
    }
}
