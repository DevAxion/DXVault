using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Http.Headers;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>
/// Manages active Instant Live Mount background processes (`dxvault-proxy live-mount`)
/// serving encrypted repository disks instantly over authenticated HTTP Range and NBD TCP.
/// </summary>
public sealed class LiveMountManager : IDisposable
{
    private sealed record ActiveMount(
        LiveMountDto Dto,
        Process Process,
        string InternalHttpUrl,
        int NbdPort,
        bool ExposeLan
    );

    private readonly string _proxyBinaryPath;
    private readonly ConcurrentDictionary<string, ActiveMount> _mounts = new();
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
            if (kv.Value.Process.HasExited)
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
                        var kv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var tok in line["LIVE_MOUNT_READY ".Length..].Split(' ', StringSplitOptions.RemoveEmptyEntries))
                        {
                            var eq = tok.IndexOf('=');
                            if (eq > 0) kv[tok[..eq]] = tok[(eq + 1)..];
                        }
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
            nbdPort);

        var active = new ActiveMount(baseDto, proc, internalHttpUrl, nbdPort, exposeLan);
        _mounts[mountId] = active;
        return FormatDtoForClient(active, externalHost);
    }

    public async Task ProxyStreamAsync(string mountId, HttpContext httpContext, bool download, CancellationToken ct)
    {
        if (!_mounts.TryGetValue(mountId, out var mount) || mount.Process.HasExited)
        {
            httpContext.Response.StatusCode = StatusCodes.Status404NotFound;
            await httpContext.Response.WriteAsJsonAsync(new { error = "Aktiv Live Mount tapılmadı." }, ct);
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

    public bool StopMount(string mountId)
    {
        if (!_mounts.TryRemove(mountId, out var m))
            return false;
        try
        {
            if (!m.Process.HasExited)
                m.Process.Kill(entireProcessTree: true);
        }
        catch { /* ignore */ }
        m.Process.Dispose();
        return true;
    }

    public void Dispose()
    {
        foreach (var id in _mounts.Keys.ToList())
            StopMount(id);
    }

    private static LiveMountDto FormatDtoForClient(ActiveMount m, string? externalHost) =>
        m.Dto with { NbdUrl = BuildNbdUrl(m.ExposeLan, externalHost, m.NbdPort) };

    private static string BuildNbdUrl(bool exposeLan, string? externalHost, int nbdPort)
    {
        var host = exposeLan && !string.IsNullOrWhiteSpace(externalHost) ? externalHost : "127.0.0.1";
        return $"nbd://{host}:{nbdPort}";
    }
}
