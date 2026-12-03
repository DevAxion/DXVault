using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>
/// Manages active Instant Live Mount background processes (`dxvault-proxy live-mount`)
/// serving encrypted repository disks instantly over HTTP Range and NBD TCP.
/// </summary>
public sealed class LiveMountManager : IDisposable
{
    private sealed record ActiveMount(LiveMountDto Dto, Process Process);

    private readonly string _proxyBinaryPath;
    private readonly ConcurrentDictionary<string, ActiveMount> _mounts = new();

    public LiveMountManager(IConfiguration configuration, IHostEnvironment env)
    {
        var configured = configuration["DXVault:ProxyBinaryPath"] ?? "../proxy/bin/dxvault-proxy.exe";
        _proxyBinaryPath = Path.IsPathRooted(configured) && File.Exists(configured)
            ? configured
            : Path.GetFullPath(Path.Combine(env.ContentRootPath, configured));
    }

    public List<LiveMountDto> ListMounts()
    {
        foreach (var kv in _mounts)
        {
            if (kv.Value.Process.HasExited)
            {
                _mounts.TryRemove(kv.Key, out _);
                kv.Value.Process.Dispose();
            }
        }
        return _mounts.Values.Select(m => m.Dto).OrderByDescending(m => m.StartedUtc).ToList();
    }

    public async Task<LiveMountDto> StartMountAsync(RepositorySecretRecord repo, string backupId, int diskIndex, CancellationToken ct)
    {
        if (!File.Exists(_proxyBinaryPath))
            throw new InvalidOperationException($"Go proxy binary not found at '{_proxyBinaryPath}'.");

        var httpPort = FindFreeLoopbackPort();
        var nbdPort = FindFreeLoopbackPort();
        var mountId = Guid.NewGuid().ToString("N")[..12];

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
            "--listen-http", $"127.0.0.1:{httpPort}",
            "--listen-nbd", $"127.0.0.1:{nbdPort}"
        })
        {
            psi.ArgumentList.Add(a);
        }

        var proc = new Process { StartInfo = psi };
        if (!proc.Start())
            throw new InvalidOperationException("Live Mount prosesi başladılmadı.");

        // Drain stdout/stderr asynchronously and wait briefly to ensure listeners bind cleanly.
        var errBuf = new System.Text.StringBuilder();
        _ = Task.Run(async () =>
        {
            try
            {
                while (await proc.StandardOutput.ReadLineAsync() is not null) { }
            }
            catch { /* process exited */ }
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

        await Task.Delay(350, ct);
        if (proc.HasExited)
        {
            string msg;
            lock (errBuf) msg = errBuf.ToString().Trim();
            proc.Dispose();
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(msg) ? $"Live Mount dərhal bağlandı (kod {proc.ExitCode})" : msg);
        }

        var dto = new LiveMountDto(
            mountId,
            repo.Id,
            backupId,
            diskIndex,
            $"http://127.0.0.1:{httpPort}/disk.img",
            $"nbd://127.0.0.1:{nbdPort}",
            DateTimeOffset.UtcNow.ToString("O"));

        _mounts[mountId] = new ActiveMount(dto, proc);
        return dto;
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

    private static int FindFreeLoopbackPort()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }
}
