using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

public sealed partial class SanStorageService(VaultDatabase db, ILogger<SanStorageService> logger) : IHostedService
{
    [GeneratedRegex(@"^(/dev/mapper/mpath[A-Za-z0-9_-]+|/dev/sd[a-z]{1,3}|/dev/nvme[0-9]+n[0-9]+|/dev/disk/by-id/wwn-0x[0-9a-fA-F]+)$", RegexOptions.Compiled)]
    private static partial Regex SafeBlockDeviceRegex();

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) return Task.CompletedTask;

        _ = Task.Run(async () =>
        {
            foreach (var m in db.ListSanMounts())
            {
                try
                {
                    if (OperatingSystem.IsWindows()) await RemountSavedWindowsAsync(m, cancellationToken);
                    else await RemountSavedAsync(m, cancellationToken);
                }
                catch (Exception ex)
                {
                    logger.LogWarning(ex, "Startup SAN mount failed for {Name} ({Dev})", m.Name, m.DevicePath);
                    db.UpsertSanMount(m.Id, m.Name, m.DevicePath, m.Wwn, m.FsType, m.MountPath, "Error", 0, 0, ex.Message);
                }
            }
        }, cancellationToken);
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public static bool IsAllowedDevicePath(string? path) =>
        !string.IsNullOrWhiteSpace(path) && (SafeBlockDeviceRegex().IsMatch(path.Trim()) || IsAllowedWindowsDevicePath(path));

    /// <summary>Formatting wipes the LUN, so the caller must retype the exact device path.</summary>
    public static bool IsFormatConfirmed(string devicePath, string? typedConfirmation) =>
        !string.IsNullOrWhiteSpace(typedConfirmation) &&
        string.Equals(devicePath.Trim(), typedConfirmation.Trim(), StringComparison.Ordinal);

    public async Task<SanInventoryDto> GetOverviewAsync(CancellationToken ct)
    {
        if (OperatingSystem.IsWindows())
        {
            var winPorts = await DiscoverWindowsPortsAsync(ct);
            var winLuns = await DiscoverWindowsLunsAsync(ct);
            return new SanInventoryDto(winPorts, winLuns, RefreshMountsLive(db.ListSanMounts()), await GetWindowsHostInfoAsync(winPorts, ct));
        }
        var hbas = DiscoverFcHbas();
        var luns = OperatingSystem.IsLinux() ? await DiscoverLinuxSanLunsAsync(ct) : new List<SanLunDto>();
        var mounts = RefreshMountsLive(db.ListSanMounts());
        return new SanInventoryDto(hbas, luns, mounts, GetLinuxHostInfo(hbas));
    }

    public async Task<SanInventoryDto> RescanFcAndScsiAsync(CancellationToken ct)
    {
        if (OperatingSystem.IsWindows())
        {
            try { await RunPowerShellAsync(PsRescan, null, TimeSpan.FromMinutes(1), ct); }
            catch (Exception ex) { logger.LogWarning(ex, "Windows storage rescan warning"); }
        }
        else if (OperatingSystem.IsLinux())
        {
            try
            {
                if (Directory.Exists("/sys/class/fc_host"))
                {
                    foreach (var dir in Directory.GetDirectories("/sys/class/fc_host"))
                    {
                        var lip = Path.Combine(dir, "issue_lip");
                        if (File.Exists(lip))
                        {
                            try { await File.WriteAllTextAsync(lip, "1", ct); } catch { /* ignore */ }
                        }
                    }
                }
                if (Directory.Exists("/sys/class/scsi_host"))
                {
                    foreach (var dir in Directory.GetDirectories("/sys/class/scsi_host"))
                    {
                        var scan = Path.Combine(dir, "scan");
                        if (File.Exists(scan))
                        {
                            try { await File.WriteAllTextAsync(scan, "- - -", ct); } catch { /* ignore */ }
                        }
                    }
                }
                await Task.Delay(TimeSpan.FromSeconds(1.5), ct);
                if (File.Exists("/sbin/multipath") || File.Exists("/usr/sbin/multipath"))
                {
                    try { await RunCmdAsync("multipath", new[] { "-r" }, TimeSpan.FromSeconds(15), ct); } catch { /* ignore */ }
                }
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "FC/SCSI rescan partial warning");
            }
        }
        return await GetOverviewAsync(ct);
    }

    public async Task<SanMountDto> MountOrFormatLunAsync(SanMountRequest req, CancellationToken ct)
    {
        if (OperatingSystem.IsWindows())
            return await MountOrFormatWindowsAsync(req, ct);
        if (!OperatingSystem.IsLinux())
            throw new InvalidOperationException("FC/SAN LUN qoşulması yalnız Linux və Windows Control Plane-də dəstəklənir.");

        NasMountService.ValidateSafeInput("SAN Adı", req.Name, required: true);
        var devPath = (req.DevicePath ?? "").Trim();
        if (!SafeBlockDeviceRegex().IsMatch(devPath))
            throw new InvalidOperationException("İcazə verilən blok cihazı yolu deyil (məs. /dev/mapper/mpatha və ya /dev/sdb).");

        var luns = await DiscoverLinuxSanLunsAsync(ct);
        var lun = luns.FirstOrDefault(l => string.Equals(l.DevicePath, devPath, StringComparison.Ordinal))
            ?? throw new InvalidOperationException($"Göstərilən SAN cihazı tapılmadı: {devPath}");

        if (lun.IsOsDisk)
            throw new InvalidOperationException("Əməliyyat sistemi diski (/ və ya /boot) üzərində əməliyyat QADAĞANDIR!");
        if (lun.IsVmfs)
            throw new InvalidOperationException("Bu LUN ESXi VMFS datastore-udur! Direct SAN backup üçün formatlamadan və mount etmədən istifadə edin.");
        if (lun.IsMounted && !string.IsNullOrWhiteSpace(lun.MountPoint))
            throw new InvalidOperationException($"Bu cihaz artıq '{lun.MountPoint}' nöqtəsinə mount edilib.");

        var fsType = string.Equals(req.FsType?.Trim(), "ext4", StringComparison.OrdinalIgnoreCase) ? "ext4" : "xfs";
        var existingFs = (lun.FsType ?? "").Trim().ToLowerInvariant();

        if (string.IsNullOrEmpty(existingFs))
        {
            if (!req.FormatIfNeeded)
                throw new InvalidOperationException("LUN-da fayl sistemi yoxdur; Format seçimini aktiv edin.");
            if (!IsFormatConfirmed(devPath, req.ConfirmDevicePath))
                throw new InvalidOperationException($"Format təsdiqlənmədi: davam etmək üçün cihaz yolunu ({devPath}) olduğu kimi yazın.");

            if (fsType == "xfs")
            {
                if (!File.Exists("/sbin/mkfs.xfs") && !File.Exists("/usr/sbin/mkfs.xfs"))
                    throw new InvalidOperationException("mkfs.xfs (xfsprogs) quraşdırılmayıb (sudo apt-get install -y xfsprogs və ya install-linux.sh işlədin).");
                await RunCmdAsync("mkfs.xfs", new[] { "-f", devPath }, TimeSpan.FromMinutes(3), ct);
            }
            else
            {
                await RunCmdAsync("mkfs.ext4", new[] { "-F", "-m", "0", devPath }, TimeSpan.FromMinutes(3), ct);
            }
        }
        else if (existingFs is "xfs" or "ext4" or "ext3")
        {
            // Keep existing repository filesystem intact without wiping data!
            fsType = existingFs;
        }
        else
        {
            throw new InvalidOperationException($"Dəstəklənməyən mövcud fayl sistemi '{existingFs}'. Məlumat təhlükəsizliyi üçün avtomatik format dayandırıldı.");
        }

        var id = Guid.NewGuid().ToString("N");
        var mountPath = VaultDatabase.BuildSanMountPath(req.Name, id);
        Directory.CreateDirectory(mountPath);

        var stableDev = ResolveStableDeviceByWwn(lun.Wwn, devPath);
        await RunCmdAsync("mount", new[] { stableDev, mountPath }, TimeSpan.FromSeconds(30), ct);

        var probe = Path.Combine(mountPath, $".dxvault_san_{Guid.NewGuid():N}");
        await File.WriteAllTextAsync(probe, "ok", ct);
        File.Delete(probe);

        var (tot, free) = TryProbeDiskSpace(mountPath);
        return db.UpsertSanMount(id, req.Name, devPath, lun.Wwn, fsType, mountPath, "Mounted", tot, free, null);
    }

    public async Task UnmountAndDeleteAsync(string id, CancellationToken ct)
    {
        var m = db.GetSanMountById(id);
        if (m is not null && OperatingSystem.IsWindows())
        {
            try { await UnmountWindowsAsync(m, ct); }
            catch (Exception ex) { logger.LogWarning(ex, "Best-effort SAN unmount warning for {MountPath}", m.MountPath); }
        }
        else if (m is not null && OperatingSystem.IsLinux())
        {
            try
            {
                if (IsLinuxMountPointActive(m.MountPath))
                    await RunCmdAsync("umount", new[] { "-l", m.MountPath }, TimeSpan.FromSeconds(15), ct);
                if (Directory.Exists(m.MountPath) && !Directory.EnumerateFileSystemEntries(m.MountPath).Any())
                    Directory.Delete(m.MountPath);
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Best-effort SAN unmount warning for {MountPath}", m.MountPath);
            }
        }
        db.DeleteSanMount(id);
    }

    private async Task RemountSavedAsync(SanMountDto m, CancellationToken ct)
    {
        Directory.CreateDirectory(m.MountPath);
        if (!IsLinuxMountPointActive(m.MountPath))
        {
            var dev = ResolveStableDeviceByWwn(m.Wwn, m.DevicePath);
            await RunCmdAsync("mount", new[] { dev, m.MountPath }, TimeSpan.FromSeconds(30), ct);
        }
        var (tot, free) = TryProbeDiskSpace(m.MountPath);
        db.UpsertSanMount(m.Id, m.Name, m.DevicePath, m.Wwn, m.FsType, m.MountPath, "Mounted", tot, free, null);
    }

    private List<SanMountDto> RefreshMountsLive(List<SanMountDto> mounts)
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsWindows()) return mounts;
        var outList = new List<SanMountDto>(mounts.Count);
        foreach (var m in mounts)
        {
            var active = OperatingSystem.IsWindows() ? IsWindowsMountActive(m.MountPath) : IsLinuxMountPointActive(m.MountPath);
            if (active)
            {
                var (tot, free) = OperatingSystem.IsWindows() ? TryProbeFolderSpace(m.MountPath) : TryProbeDiskSpace(m.MountPath);
                if (m.Status != "Mounted" || m.TotalBytes != tot || m.FreeBytes != free)
                    db.UpsertSanMount(m.Id, m.Name, m.DevicePath, m.Wwn, m.FsType, m.MountPath, "Mounted", tot, free, null);
                outList.Add(m with { Status = "Mounted", TotalBytes = tot, FreeBytes = free, LastError = null });
            }
            else
            {
                outList.Add(m with { Status = "Disconnected", TotalBytes = 0, FreeBytes = 0 });
            }
        }
        return outList;
    }

    private static SanHostInfoDto GetLinuxHostInfo(List<FcHbaInfoDto> hbas)
    {
        string? iqn = null;
        try
        {
            const string f = "/etc/iscsi/initiatorname.iscsi";
            if (File.Exists(f))
                iqn = File.ReadLines(f).Select(l => l.Trim())
                    .FirstOrDefault(l => l.StartsWith("InitiatorName=", StringComparison.Ordinal))?["InitiatorName=".Length..].Trim();
        }
        catch { /* unreadable */ }
        var elevated = Environment.IsPrivilegedProcess;
        var hints = new List<string>();
        if (!elevated) hints.Add("Server root kimi işləmir: rescan, format və mount alınmayacaq (systemd xidməti root ilə işləməlidir).");
        if (hbas.Count == 0) hints.Add("FC HBA tapılmadı (/sys/class/fc_host boşdur). FC kartı və driver-i yoxlayın; iSCSI üçün aşağıdakı IQN istifadə olunur.");
        if (iqn is null) hints.Add("iSCSI initiator quraşdırılmayıb: sudo apt-get install -y open-iscsi (IQN /etc/iscsi/initiatorname.iscsi faylında yaranır).");
        return new SanHostInfoDto("linux", elevated, iqn, false, iqn is not null, hints);
    }

    private static List<FcHbaInfoDto> DiscoverFcHbas()
    {
        var list = new List<FcHbaInfoDto>();
        if (!OperatingSystem.IsLinux() || !Directory.Exists("/sys/class/fc_host"))
            return list;

        foreach (var dir in Directory.GetDirectories("/sys/class/fc_host").OrderBy(x => x))
        {
            static string ReadSys(string p) => File.Exists(p) ? File.ReadAllText(p).Trim() : "";
            list.Add(new FcHbaInfoDto(
                HostName: Path.GetFileName(dir),
                PortNameWwpn: ReadSys(Path.Combine(dir, "port_name")),
                NodeNameWwnn: ReadSys(Path.Combine(dir, "node_name")),
                PortState: ReadSys(Path.Combine(dir, "port_state")),
                Speed: ReadSys(Path.Combine(dir, "speed"))));
        }
        return list;
    }

    private static async Task<List<SanLunDto>> DiscoverLinuxSanLunsAsync(CancellationToken ct)
    {
        var json = await RunCmdAsync("lsblk", new[]
        {
            "-J", "-b", "-o", "NAME,KNAME,PATH,SIZE,FSTYPE,MOUNTPOINT,MODEL,WWN,TRAN,TYPE"
        }, TimeSpan.FromSeconds(15), ct);
        return ParseLsblkJson(json);
    }

    public static List<SanLunDto> ParseLsblkJson(string json)
    {
        var result = new List<SanLunDto>();
        if (string.IsNullOrWhiteSpace(json)) return result;

        using var doc = JsonDocument.Parse(json);
        if (!doc.RootElement.TryGetProperty("blockdevices", out var devs))
            return result;

        foreach (var dev in devs.EnumerateArray())
        {
            var typ = Str(dev, "type");
            if (typ is not ("disk" or "mpath")) continue;

            var devPath = Str(dev, "path");
            var name = Str(dev, "name");
            var tran = Str(dev, "tran");
            var model = Str(dev, "model");
            var wwn = Str(dev, "wwn");
            var fstype = Str(dev, "fstype");
            var mp = Str(dev, "mountpoint");
            long size = dev.TryGetProperty("size", out var sz) && sz.TryGetInt64(out var lsz) ? lsz : 0;

            bool isMultipath = typ == "mpath";
            bool hasMultipathChild = false;
            bool isOsDisk = IsSystemMount(mp);
            bool hasChildMount = false;
            bool isVmfs = fstype.Contains("VMFS", StringComparison.OrdinalIgnoreCase);

            if (dev.TryGetProperty("children", out var children) && children.ValueKind == JsonValueKind.Array)
            {
                foreach (var ch in children.EnumerateArray())
                {
                    var chType = Str(ch, "type");
                    if (chType == "mpath") hasMultipathChild = true;
                    var chMp = Str(ch, "mountpoint");
                    if (!string.IsNullOrEmpty(chMp))
                    {
                        hasChildMount = true;
                        if (IsSystemMount(chMp)) isOsDisk = true;
                    }
                    var chFs = Str(ch, "fstype");
                    if (chFs.Contains("VMFS", StringComparison.OrdinalIgnoreCase))
                        isVmfs = true;
                    if (string.IsNullOrEmpty(fstype) && !string.IsNullOrEmpty(chFs))
                        fstype = chFs;
                    if (string.IsNullOrEmpty(mp) && !string.IsNullOrEmpty(chMp))
                        mp = chMp;
                }
            }

            // Skip raw paths that are already owned by a /dev/mapper/mpath* multipath device
            if (!isMultipath && hasMultipathChild)
                continue;

            bool isMounted = !string.IsNullOrEmpty(mp) || hasChildMount;
            bool isFcOrSan = isMultipath ||
                             tran.Equals("fc", StringComparison.OrdinalIgnoreCase) ||
                             tran.Equals("iscsi", StringComparison.OrdinalIgnoreCase) ||
                             tran.Equals("fcoe", StringComparison.OrdinalIgnoreCase) ||
                             !isOsDisk;

            if (!isFcOrSan && isOsDisk) continue;
            if (name.StartsWith("loop", StringComparison.OrdinalIgnoreCase) || name.StartsWith("sr", StringComparison.OrdinalIgnoreCase))
                continue;

            bool canMount = !isOsDisk && !isVmfs && !isMounted && SafeBlockDeviceRegex().IsMatch(devPath);
            result.Add(new SanLunDto(
                DevicePath: devPath,
                Name: name,
                Wwn: string.IsNullOrEmpty(wwn) ? null : wwn,
                Model: string.IsNullOrEmpty(model) ? null : model,
                Transport: string.IsNullOrEmpty(tran) ? (isMultipath ? "multipath" : "scsi") : tran,
                SizeBytes: size,
                FsType: string.IsNullOrEmpty(fstype) ? null : fstype,
                MountPoint: string.IsNullOrEmpty(mp) ? null : mp,
                IsMultipath: isMultipath,
                IsMounted: isMounted,
                IsOsDisk: isOsDisk,
                IsVmfs: isVmfs,
                CanMountOrFormat: canMount));
        }
        return result;

        static string Str(JsonElement el, string prop) =>
            el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String
                ? v.GetString()?.Trim() ?? ""
                : "";
    }

    private static bool IsSystemMount(string mp)
    {
        if (string.IsNullOrWhiteSpace(mp)) return false;
        var norm = mp.Trim();
        return norm is "/" or "/boot" or "/boot/efi" or "/var" or "/usr" or "/home" or "[SWAP]";
    }

    private static string ResolveStableDeviceByWwn(string? wwn, string fallbackDev)
    {
        if (!string.IsNullOrWhiteSpace(wwn))
        {
            var clean = wwn.Trim();
            var byId = $"/dev/disk/by-id/wwn-{clean}";
            if (File.Exists(byId)) return byId;
            var dmId = $"/dev/disk/by-id/dm-uuid-mpath-{clean.TrimStart("0x".ToCharArray())}";
            if (File.Exists(dmId)) return dmId;
        }
        return fallbackDev;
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

    private static (long Total, long Free) TryProbeDiskSpace(string path)
    {
        try
        {
            var di = new DriveInfo(path);
            return (di.TotalSize, di.AvailableFreeSpace);
        }
        catch { return (0, 0); }
    }

    private static async Task<string> RunCmdAsync(string fileName, IEnumerable<string> args, TimeSpan timeout, CancellationToken ct)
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
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(msg) ? $"{fileName} exit={proc.ExitCode}" : msg);
        }
        return stdout;
    }
}
