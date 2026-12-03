using System.Diagnostics;
using System.Text;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed class NasMountService : IHostedService
{
    private readonly VaultDatabase _db;
    private readonly string _credDir;
    private readonly ILogger<NasMountService> _logger;

    public NasMountService(VaultDatabase db, IConfiguration configuration, IHostEnvironment env, ILogger<NasMountService> logger)
    {
        _db = db;
        _logger = logger;
        var dataRel = configuration["DXVault:DataDirectory"] ?? "data";
        var dataDir = Path.IsPathRooted(dataRel)
            ? dataRel
            : Path.Combine(env.ContentRootPath, dataRel);
        _credDir = Path.Combine(dataDir, "nas-creds");
        Directory.CreateDirectory(_credDir);
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _ = Task.Run(async () =>
        {
            foreach (var m in _db.ListNasMounts())
            {
                try
                {
                    var sec = _db.GetNasMountSecret(m.Id);
                    if (sec is not null)
                        await EnsureMountedAsync(sec, cancellationToken);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Startup NAS mount failed for {Name} ({MountPath})", m.Name, m.MountPath);
                }
            }
        }, cancellationToken);
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public static void ValidateSafeInput(string fieldName, string? val, bool required)
    {
        var v = (val ?? "").Trim();
        if (required && string.IsNullOrEmpty(v))
            throw new InvalidOperationException($"{fieldName} boş ola bilməz.");
        if (v.IndexOfAny(['\r', '\n', '\0', ';', '|', '&', '`']) >= 0)
            throw new InvalidOperationException($"{fieldName} içində icazəsiz simvol var.");
    }

    public static string FormatSmbLinuxSource(string host, string sharePath)
    {
        var h = host.Trim().Trim('/', '\\');
        var s = sharePath.Trim().Replace('\\', '/').Trim('/');
        return $"//{h}/{s}";
    }

    public static string FormatNfsSource(string host, string sharePath)
    {
        var h = host.Trim().Trim('/', '\\');
        var s = "/" + sharePath.Trim().Replace('\\', '/').TrimStart('/');
        return $"{h}:{s}";
    }

    public static string FormatWindowsUncSource(string host, string sharePath)
    {
        var h = host.Trim().Trim('/', '\\');
        var s = sharePath.Trim().Replace('/', '\\').Trim('\\');
        return $@"\\{h}\{s}";
    }

    public async Task<NasMountDto> MountAndSaveAsync(NasMountCreateRequest req, CancellationToken ct)
    {
        ValidateSafeInput("NAS Adı", req.Name, required: true);
        ValidateSafeInput("NAS IP / Host", req.Host, required: true);
        ValidateSafeInput("Paylaşım Yolu (Share)", req.SharePath, required: true);
        ValidateSafeInput("Mount Seçimləri", req.MountOptions, required: false);

        var proto = string.Equals(req.Protocol?.Trim(), "nfs", StringComparison.OrdinalIgnoreCase) ? "nfs" : "smb";
        var id = Guid.NewGuid().ToString("N");
        var mountPath = OperatingSystem.IsWindows()
            ? FormatWindowsUncSource(req.Host, req.SharePath)
            : VaultDatabase.BuildNasMountPath(req.Name, id);

        var secret = new NasMountSecretRecord(
            Id: id,
            Name: req.Name.Trim(),
            Protocol: proto,
            Host: req.Host.Trim(),
            SharePath: req.SharePath.Trim(),
            MountPath: mountPath,
            Username: string.IsNullOrWhiteSpace(req.Username) ? null : req.Username.Trim(),
            Domain: string.IsNullOrWhiteSpace(req.Domain) ? null : req.Domain.Trim(),
            PlainPassword: req.Password ?? "",
            MountOptions: string.IsNullOrWhiteSpace(req.MountOptions) ? null : req.MountOptions.Trim());

        var (tot, free) = await PerformOsMountAndProbeAsync(secret, ct);

        _db.CreateNasMount(req, mountPath, id);
        _db.SaveNasMountStatus(id, "Mounted", tot, free, null);
        return _db.GetNasMountById(id)!;
    }

    public async Task<NasMountDto> RemountAsync(string id, CancellationToken ct)
    {
        var sec = _db.GetNasMountSecret(id)
            ?? throw new InvalidOperationException("NAS paylaşımı tapılmadı.");
        return await EnsureMountedAsync(sec, ct);
    }

    public async Task<NasMountDto> EnsureMountedAsync(NasMountSecretRecord sec, CancellationToken ct)
    {
        try
        {
            var (tot, free) = await PerformOsMountAndProbeAsync(sec, ct);
            _db.SaveNasMountStatus(sec.Id, "Mounted", tot, free, null);
            return _db.GetNasMountById(sec.Id)!;
        }
        catch (Exception ex)
        {
            _db.SaveNasMountStatus(sec.Id, "Error", 0, 0, ex.Message);
            throw;
        }
    }

    public async Task UnmountAndDeleteAsync(string id, CancellationToken ct)
    {
        var sec = _db.GetNasMountSecret(id);
        if (sec is not null)
        {
            try
            {
                if (OperatingSystem.IsLinux())
                {
                    if (IsLinuxMountPointActive(sec.MountPath))
                    {
                        await RunCmdAsync("umount", new[] { "-l", sec.MountPath }, TimeSpan.FromSeconds(15), ct);
                    }
                    TryDeleteCredFile(sec.Id);
                    try
                    {
                        if (Directory.Exists(sec.MountPath) && !Directory.EnumerateFileSystemEntries(sec.MountPath).Any())
                            Directory.Delete(sec.MountPath);
                    }
                    catch { /* ignore cleanup error */ }
                }
                else if (OperatingSystem.IsWindows())
                {
                    await Task.Run(() => { if (OperatingSystem.IsWindows()) WindowsNetConnection.Disconnect(sec.MountPath); }, ct);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Best-effort unmount warning for {MountPath}", sec.MountPath);
            }
        }
        _db.DeleteNasMount(id);
    }

    public List<NasMountDto> ListWithLiveStats()
    {
        var list = _db.ListNasMounts();
        var outList = new List<NasMountDto>(list.Count);
        foreach (var item in list)
        {
            if (OperatingSystem.IsLinux() && IsLinuxMountPointActive(item.MountPath))
            {
                var (tot, free) = TryProbeDiskSpace(item.MountPath);
                if (item.Status != "Mounted" || item.TotalBytes != tot || item.FreeBytes != free)
                {
                    _db.SaveNasMountStatus(item.Id, "Mounted", tot, free, null);
                }
                outList.Add(item with { Status = "Mounted", TotalBytes = tot, FreeBytes = free, LastError = null });
            }
            else if (OperatingSystem.IsLinux() && item.Status == "Mounted")
            {
                _db.SaveNasMountStatus(item.Id, "Disconnected", 0, 0, "NAS mount nöqtəsi aktiv deyil (Yenidən Qoş sıxın)");
                outList.Add(item with { Status = "Disconnected", TotalBytes = 0, FreeBytes = 0, LastError = "NAS mount nöqtəsi aktiv deyil" });
            }
            else
            {
                outList.Add(item);
            }
        }
        return outList;
    }

    private async Task<(long Total, long Free)> PerformOsMountAndProbeAsync(NasMountSecretRecord sec, CancellationToken ct)
    {
        if (OperatingSystem.IsLinux())
        {
            Directory.CreateDirectory(sec.MountPath);
            if (!IsLinuxMountPointActive(sec.MountPath))
            {
                if (sec.Protocol == "nfs")
                {
                    if (!HasBinary("/sbin/mount.nfs", "/usr/sbin/mount.nfs", "/sbin/mount.nfs4", "/usr/sbin/mount.nfs4"))
                        throw new InvalidOperationException("Linux serverdə 'nfs-common' paketi quraşdırılmayıb (sudo apt-get install -y nfs-common və ya install-linux.sh işlədin).");

                    var src = FormatNfsSource(sec.Host, sec.SharePath);
                    var opts = string.IsNullOrWhiteSpace(sec.MountOptions)
                        ? "rw,soft,timeo=150,retrans=2"
                        : sec.MountOptions.Trim();
                    await RunCmdAsync("mount", new[] { "-t", "nfs", src, sec.MountPath, "-o", opts }, TimeSpan.FromSeconds(30), ct);
                }
                else
                {
                    if (!HasBinary("/sbin/mount.cifs", "/usr/sbin/mount.cifs"))
                        throw new InvalidOperationException("Linux serverdə 'cifs-utils' paketi quraşdırılmayıb (sudo apt-get install -y cifs-utils və ya install-linux.sh işlədin).");

                    var src = FormatSmbLinuxSource(sec.Host, sec.SharePath);
                    var credFile = WriteSmbCredFile(sec);
                    var extra = string.IsNullOrWhiteSpace(sec.MountOptions) ? "" : $",{sec.MountOptions.Trim()}";
                    var optsV3 = $"credentials={credFile},rw,iocharset=utf8,vers=3.0{extra}";
                    try
                    {
                        await RunCmdAsync("mount", new[] { "-t", "cifs", src, sec.MountPath, "-o", optsV3 }, TimeSpan.FromSeconds(30), ct);
                    }
                    catch (Exception ex) when (ex.Message.Contains("Operation not supported", StringComparison.OrdinalIgnoreCase) ||
                                               ex.Message.Contains("Invalid argument", StringComparison.OrdinalIgnoreCase))
                    {
                        // Older NAS appliances (SMB 2.1) fallback cleanly
                        var optsV2 = $"credentials={credFile},rw,iocharset=utf8,vers=2.1{extra}";
                        await RunCmdAsync("mount", new[] { "-t", "cifs", src, sec.MountPath, "-o", optsV2 }, TimeSpan.FromSeconds(30), ct);
                    }
                }
            }
        }
        else if (OperatingSystem.IsWindows())
        {
            if (sec.Protocol == "nfs")
                throw new InvalidOperationException("Windows Control Plane-də birbaşa NFS əvəzinə SMB/CIFS istifadə edin (və ya NFS Client aktiv edin).");

            var unc = FormatWindowsUncSource(sec.Host, sec.SharePath);
            string? user = null;
            if (!string.IsNullOrWhiteSpace(sec.Username))
                user = string.IsNullOrWhiteSpace(sec.Domain) ? sec.Username : $@"{sec.Domain}\{sec.Username}";
            // WNetAddConnection2 instead of `net use`: the password never appears on a command line.
            await Task.Run(() => { if (OperatingSystem.IsWindows()) WindowsNetConnection.Connect(unc, user, sec.PlainPassword, persistent: true); }, ct);
        }

        VerifyWriteAccess(sec.MountPath);
        return TryProbeDiskSpace(sec.MountPath);
    }

    private string WriteSmbCredFile(NasMountSecretRecord sec)
    {
        var path = Path.Combine(_credDir, $"{sec.Id}.cred");
        var content = BuildSmbCredentials(sec.Username, sec.PlainPassword, sec.Domain);
        // Recreate the file so it is born 0600: no window where other users can read the password.
        if (File.Exists(path)) File.Delete(path);
        var opts = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
            opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var fs = new FileStream(path, opts))
            fs.Write(new UTF8Encoding(false).GetBytes(content));
        return path;
    }

    /// <summary>
    /// mount.cifs credentials file body. Values are line-based, so CR/LF/NUL would let a value
    /// inject extra keys; such values are rejected.
    /// </summary>
    public static string BuildSmbCredentials(string? username, string? password, string? domain)
    {
        static string Clean(string field, string? v)
        {
            v ??= "";
            if (v.IndexOfAny(['\r', '\n', '\0']) >= 0)
                throw new InvalidOperationException($"{field} sətir sonu və ya NUL simvolu ehtiva edə bilməz.");
            return v;
        }
        var sb = new StringBuilder();
        sb.Append("username=").Append(Clean("İstifadəçi adı", string.IsNullOrEmpty(username) ? "guest" : username)).Append('\n');
        sb.Append("password=").Append(Clean("Şifrə", password)).Append('\n');
        if (!string.IsNullOrWhiteSpace(domain))
            sb.Append("domain=").Append(Clean("Domen", domain)).Append('\n');
return sb.ToString();
    }

    private void TryDeleteCredFile(string id)
    {
        try
        {
            var path = Path.Combine(_credDir, $"{id}.cred");
            if (File.Exists(path)) File.Delete(path);
        }
        catch { /* ignore */ }
    }

    private static bool IsLinuxMountPointActive(string mountPath)
    {
        try
        {
            if (!File.Exists("/proc/mounts")) return false;
            var target = mountPath.TrimEnd('/');
            foreach (var line in File.ReadLines("/proc/mounts"))
            {
                var parts = line.Split(' ');
                if (parts.Length >= 2 && string.Equals(parts[1].TrimEnd('/'), target, StringComparison.Ordinal))
                    return true;
            }
        }
        catch { /* ignore */ }
        return false;
    }

    private static bool HasBinary(params string[] paths) => paths.Any(File.Exists);

    private static void VerifyWriteAccess(string mountPath)
    {
        var probe = Path.Combine(mountPath, $".dxvault_rw_probe_{Guid.NewGuid():N}");
        File.WriteAllText(probe, "ok");
        File.Delete(probe);
    }

    private static (long Total, long Free) TryProbeDiskSpace(string path)
    {
        try
        {
            var di = new DriveInfo(path);
            return (di.TotalSize, di.AvailableFreeSpace);
        }
        catch
        {
            return (0, 0);
        }
    }

    private static async Task RunCmdAsync(string fileName, IEnumerable<string> args, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var proc = Process.Start(psi)
            ?? throw new InvalidOperationException($"{fileName} işə salına bilmədi.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);

        var stdoutTask = proc.StandardOutput.ReadToEndAsync(linked.Token);
        var stderrTask = proc.StandardError.ReadToEndAsync(linked.Token);
        await proc.WaitForExitAsync(linked.Token);
        var stdout = await stdoutTask;
        var stderr = await stderrTask;

        if (proc.ExitCode != 0)
        {
            var msg = string.IsNullOrWhiteSpace(stderr) ? stdout.Trim() : stderr.Trim();
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(msg)
                ? $"{fileName} xəta kodu {proc.ExitCode} qaytardı."
                : msg);
        }
    }
}
