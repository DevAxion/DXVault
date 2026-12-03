using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>
/// Windows side of SAN storage: the same flow as Linux (discover → rescan → format if empty →
/// mount → create repository), using the Storage PowerShell module. LUNs are mounted as NTFS
/// folder mount points, so no drive letters are consumed.
/// All PowerShell scripts are constants; values reach them only through DXV_* environment
/// variables that are validated first, so request data is never parsed as script.
/// </summary>
public sealed partial class SanStorageService
{
    [GeneratedRegex(@"^\\\\\.\\PHYSICALDRIVE([0-9]{1,4})$", RegexOptions.IgnoreCase)]
    private static partial Regex WindowsDiskPathRegex();

    // VMFS GPT partition type and the Windows basic-data type.
    private const string VmfsGptType = "{aa31e02a-400f-11db-9590-000c2911d1b8}";

    public static bool IsAllowedWindowsDevicePath(string? path) =>
        !string.IsNullOrWhiteSpace(path) && WindowsDiskPathRegex().IsMatch(path.Trim());

    public static int ParseWindowsDiskNumber(string devicePath)
    {
        var m = WindowsDiskPathRegex().Match(devicePath.Trim());
        if (!m.Success) throw new InvalidOperationException($"Windows disk yolu deyil: {devicePath}");
        return int.Parse(m.Groups[1].Value);
    }

    public static string BuildWindowsSanMountPath(string name, string id)
    {
        var slug = new string((name ?? "san").Trim().ToLowerInvariant()
            .Select(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_' ? ch : '-').ToArray()).Trim('-');
        if (string.IsNullOrWhiteSpace(slug)) slug = "san";
        var suffix = id.Length >= 6 ? id[..6] : id;
        var sysDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
        return Path.Combine(sysDrive + "\\", "DXVault", "SAN", $"{slug}-{suffix}");
    }

    // ---------------------------------------------------------------- discovery

    private const string PsListDisks = """
        $ErrorActionPreference = 'Stop'
        $out = foreach ($d in @(Get-Disk)) {
          $parts = @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue)
          $vols  = @($parts | Get-Volume -ErrorAction SilentlyContinue)
          [pscustomobject]@{
            Number         = [int]$d.Number
            FriendlyName   = "$($d.FriendlyName)"
            UniqueId       = "$($d.UniqueId)"
            BusType        = "$($d.BusType)"
            Size           = [int64]$d.Size
            PartitionStyle = "$($d.PartitionStyle)"
            PartitionCount = [int]$d.NumberOfPartitions
            IsBoot         = [bool]$d.IsBoot
            IsSystem       = [bool]$d.IsSystem
            IsOffline      = [bool]$d.IsOffline
            IsReadOnly     = [bool]$d.IsReadOnly
            GptTypes       = @($parts | ForEach-Object { "$($_.GptType)".ToLowerInvariant() } | Where-Object { $_ })
            MbrTypes       = @($parts | ForEach-Object { [int]$_.MbrType } | Where-Object { $_ })
            FileSystems    = @($vols  | ForEach-Object { "$($_.FileSystemType)" } | Where-Object { $_ -and $_ -ne 'Unknown' })
            AccessPaths    = @($parts | ForEach-Object { $_.AccessPaths } | Where-Object { $_ -and $_ -notlike '\\?\Volume*' })
          }
        }
        ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
        """;

    private const string PsListPorts = """
        $ErrorActionPreference = 'SilentlyContinue'
        $out = foreach ($p in @(Get-InitiatorPort)) {
          [pscustomobject]@{
            Type   = "$($p.ConnectionType)"
            Port   = "$($p.PortAddress)"
            Node   = "$($p.NodeAddress)"
            Status = "$($p.OperationalStatus)"
          }
        }
        ConvertTo-Json -InputObject @($out) -Compress
        """;

    private async Task<List<SanLunDto>> DiscoverWindowsLunsAsync(CancellationToken ct) =>
        ParseWindowsDiskJson(await RunPowerShellAsync(PsListDisks, null, TimeSpan.FromSeconds(30), ct));

    public static List<SanLunDto> ParseWindowsDiskJson(string json)
    {
        var result = new List<SanLunDto>();
        if (string.IsNullOrWhiteSpace(json)) return result;
        using var doc = JsonDocument.Parse(json);
        foreach (var d in doc.RootElement.EnumerateArray())
        {
            var number = d.GetProperty("Number").GetInt32();
            var bus = Str(d, "BusType");
            var friendly = Str(d, "FriendlyName");
            var style = Str(d, "PartitionStyle");
            var gptTypes = Arr(d, "GptTypes");
            var mbrTypes = d.TryGetProperty("MbrTypes", out var mt) && mt.ValueKind == JsonValueKind.Array
                ? mt.EnumerateArray().Select(x => x.TryGetInt32(out var v) ? v : 0).ToList() : new List<int>();
            var fileSystems = Arr(d, "FileSystems");
            var accessPaths = Arr(d, "AccessPaths");
            var partCount = d.TryGetProperty("PartitionCount", out var pc) && pc.TryGetInt32(out var pcv) ? pcv : 0;

            bool isOs = Bool(d, "IsBoot") || Bool(d, "IsSystem");
            bool isVmfs = gptTypes.Contains(VmfsGptType) || mbrTypes.Contains(0xFB);
            bool isMultipath = friendly.Contains("Multi-Path", StringComparison.OrdinalIgnoreCase);
            bool isRaw = style.Equals("RAW", StringComparison.OrdinalIgnoreCase) && partCount == 0;

            // An offline disk exposes its partition table but not its volumes. If it has
            // partitions we cannot see the file system, so it is reported as unknown data
            // and never treated as empty.
            string? fs = fileSystems.FirstOrDefault(f => f.Equals("NTFS", StringComparison.OrdinalIgnoreCase) || f.Equals("ReFS", StringComparison.OrdinalIgnoreCase))
                         ?? fileSystems.FirstOrDefault();
            if (fs is null && !isRaw) fs = isVmfs ? "VMFS" : (Bool(d, "IsOffline") ? "naməlum (offline)" : "naməlum");

            var mountPoint = accessPaths.FirstOrDefault();
            bool isMounted = mountPoint is not null;
            bool knownFs = fs is not null && (fs.Equals("NTFS", StringComparison.OrdinalIgnoreCase) || fs.Equals("ReFS", StringComparison.OrdinalIgnoreCase));
            // Offline disks with partitions (Windows SAN policy keeps new LUNs offline) may hold an
            // existing repository: "mount" brings them online, checks for one NTFS/ReFS volume and
            // puts the disk back offline if that check fails. They are never formatted.
            bool offlineWithData = Bool(d, "IsOffline") && !isRaw && !isVmfs;
            bool canMount = !isOs && !isVmfs && !isMounted && !Bool(d, "IsReadOnly") && (isRaw || knownFs || offlineWithData);

            result.Add(new SanLunDto(
                DevicePath: $@"\\.\PHYSICALDRIVE{number}",
                Name: string.IsNullOrWhiteSpace(friendly) ? $"Disk {number}" : $"Disk {number} · {friendly}",
                Wwn: string.IsNullOrWhiteSpace(Str(d, "UniqueId")) ? null : Str(d, "UniqueId"),
                Model: string.IsNullOrWhiteSpace(friendly) ? null : friendly,
                Transport: MapBusType(bus),
                SizeBytes: d.TryGetProperty("Size", out var sz) && sz.TryGetInt64(out var s) ? s : 0,
                FsType: fs,
                MountPoint: mountPoint,
                IsMultipath: isMultipath,
                IsMounted: isMounted,
                IsOsDisk: isOs,
                IsVmfs: isVmfs,
                CanMountOrFormat: canMount));
        }
        return result;

        static string Str(JsonElement el, string p) => el.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()!.Trim() : "";
        static bool Bool(JsonElement el, string p) => el.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.True;
        static List<string> Arr(JsonElement el, string p) =>
            el.TryGetProperty(p, out var v) && v.ValueKind == JsonValueKind.Array
                ? v.EnumerateArray().Where(x => x.ValueKind == JsonValueKind.String).Select(x => x.GetString()!.Trim()).Where(x => x.Length > 0).ToList()
                : new List<string>();
    }

    private static string MapBusType(string bus) => bus.ToLowerInvariant() switch
    {
        "fibre channel" => "fc",
        "iscsi" => "iscsi",
        "sas" => "sas",
        "nvme" => "nvme",
        "sata" => "sata",
        "raid" => "raid",
        "file backed virtual" => "vhd",
        "" => "scsi",
        var other => other,
    };

    private async Task<List<FcHbaInfoDto>> DiscoverWindowsPortsAsync(CancellationToken ct)
    {
        var list = new List<FcHbaInfoDto>();
        try
        {
            var json = await RunPowerShellAsync(PsListPorts, null, TimeSpan.FromSeconds(20), ct);
            if (string.IsNullOrWhiteSpace(json)) return list;
            using var doc = JsonDocument.Parse(json);
            foreach (var p in doc.RootElement.EnumerateArray())
            {
                var type = p.GetProperty("Type").GetString() ?? "";
                if (!type.Contains("Fibre", StringComparison.OrdinalIgnoreCase) && !type.Contains("iSCSI", StringComparison.OrdinalIgnoreCase))
                    continue;
                var status = p.GetProperty("Status").GetString() ?? "";
                list.Add(new FcHbaInfoDto(
                    HostName: type.Contains("Fibre", StringComparison.OrdinalIgnoreCase) ? "FC" : "iSCSI",
                    PortNameWwpn: FormatWwn(p.GetProperty("Port").GetString()),
                    NodeNameWwnn: FormatWwn(p.GetProperty("Node").GetString()),
                    PortState: status.Contains("Operational", StringComparison.OrdinalIgnoreCase) || status.Contains("OK", StringComparison.OrdinalIgnoreCase) ? "Online" : status,
                    Speed: "-"));
            }
        }
        catch (Exception ex)
        {
            logger.LogDebug(ex, "Initiator port discovery failed (server may not run elevated)");
        }
        return list;
    }

    private async Task<SanHostInfoDto> GetWindowsHostInfoAsync(List<FcHbaInfoDto> ports, CancellationToken ct)
    {
        var elevated = Environment.IsPrivilegedProcess;
        var iqn = ports.FirstOrDefault(p => p.HostName == "iSCSI")?.PortNameWwpn;
        var isDefault = false;
        if (string.IsNullOrWhiteSpace(iqn))
        {
            // Without admin rights Windows hides initiator ports. Unless an admin changed it, the
            // Microsoft initiator name is derived from the FQDN, so show that as a best guess.
            iqn = DefaultMicrosoftIqn(System.Net.Dns.GetHostEntry("").HostName);
            isDefault = true;
        }
        var svcRunning = false;
        try
        {
            var st = await RunPowerShellAsync("(Get-Service MSiSCSI).Status", null, TimeSpan.FromSeconds(10), ct);
            svcRunning = st.Trim().Equals("Running", StringComparison.OrdinalIgnoreCase);
        }
        catch { /* ignore */ }

        var hints = new List<string>();
        if (!elevated) hints.Add("Server Administrator kimi işləmir: Windows WWPN/IQN-i gizlədir, rescan/format/mount da alınmayacaq. DXVault-u xidmət kimi və ya \"Run as administrator\" ilə başladın.");
        if (!ports.Any(p => p.HostName == "FC"))
            hints.Add(elevated ? "FC HBA tapılmadı. FC kartı və driver-i yoxlayın; iSCSI üçün aşağıdakı IQN istifadə olunur." : "FC WWPN-lər Administrator hüququ olmadan oxunmur.");
        if (!svcRunning) hints.Add("iSCSI üçün Microsoft iSCSI Initiator xidməti dayanıb: Set-Service MSiSCSI -StartupType Automatic; Start-Service MSiSCSI");
        return new SanHostInfoDto("windows", elevated, iqn, isDefault, svcRunning, hints);
    }

    public static string DefaultMicrosoftIqn(string fqdn) =>
        "iqn.1991-05.com.microsoft:" + (fqdn ?? "").Trim().TrimEnd('.').ToLowerInvariant();

    /// <summary>"2100001B32A0B1C2" → "0x2100001b32a0b1c2" (same shape as Linux sysfs); IQNs pass through.</summary>
    public static string FormatWwn(string? raw)
    {
        var v = (raw ?? "").Trim();
        if (v.Length == 16 && v.All(Uri.IsHexDigit)) return "0x" + v.ToLowerInvariant();
        return v;
    }

    // ---------------------------------------------------------------- actions

    private const string PsRescan = "Update-HostStorageCache -ErrorAction SilentlyContinue";

    // Re-checks identity and emptiness inside the script so nothing changed between UI and format.
    private const string PsFormatAndMount = """
        $ErrorActionPreference = 'Stop'
        $n = [int]$env:DXV_DISK
        $d = Get-Disk -Number $n
        if ("$($d.UniqueId)" -ne $env:DXV_UID) { throw "Disk $n artıq başqa LUN-dur (UniqueId dəyişib). Yenidən rescan edin." }
        if ($d.IsBoot -or $d.IsSystem) { throw 'Sistem diski formatlana bilməz.' }
        if ("$($d.PartitionStyle)" -ne 'RAW' -or $d.NumberOfPartitions -gt 0) { throw 'Disk boş (RAW) deyil, format dayandırıldı.' }
        if ($d.IsOffline)  { Set-Disk -Number $n -IsOffline $false }
        if ($d.IsReadOnly) { Set-Disk -Number $n -IsReadOnly $false }
        Initialize-Disk -Number $n -PartitionStyle GPT
        $p = New-Partition -DiskNumber $n -UseMaximumSize
        Format-Volume -Partition $p -FileSystem $env:DXV_FS -AllocationUnitSize 65536 -NewFileSystemLabel $env:DXV_LABEL -Confirm:$false | Out-Null
        New-Item -ItemType Directory -Force -Path $env:DXV_PATH | Out-Null
        Add-PartitionAccessPath -DiskNumber $n -PartitionNumber $p.PartitionNumber -AccessPath ($env:DXV_PATH.TrimEnd('\') + '\')
        """;

    private const string PsMountExisting = """
        $ErrorActionPreference = 'Stop'
        $n = [int]$env:DXV_DISK
        $d = Get-Disk -Number $n
        if ("$($d.UniqueId)" -ne $env:DXV_UID) { throw "Disk $n artıq başqa LUN-dur (UniqueId dəyişib). Yenidən rescan edin." }
        if ($d.IsBoot -or $d.IsSystem) { throw 'Sistem diski mount edilə bilməz.' }
        if (@(Get-Partition -DiskNumber $n -ErrorAction SilentlyContinue | Where-Object { "$($_.GptType)" -eq '{aa31e02a-400f-11db-9590-000c2911d1b8}' }).Count -gt 0) {
          throw 'VMFS LUN Windows-a qoşulmamalıdır.'
        }
        $wasOffline = [bool]$d.IsOffline
        try {
          if ($wasOffline) { Set-Disk -Number $n -IsOffline $false; Start-Sleep -Milliseconds 800 }
          $parts = @(Get-Partition -DiskNumber $n | Where-Object {
            $v = $_ | Get-Volume -ErrorAction SilentlyContinue
            $v -and @('NTFS','ReFS') -contains "$($v.FileSystemType)"
          })
          if ($parts.Count -ne 1) { throw "Diskdə tam bir NTFS/ReFS bölməsi gözlənilirdi, tapıldı: $($parts.Count)." }
          $p = $parts[0]
          $want = $env:DXV_PATH.TrimEnd('\') + '\'
          New-Item -ItemType Directory -Force -Path $env:DXV_PATH | Out-Null
          if (-not (@($p.AccessPaths) -contains $want)) {
            Add-PartitionAccessPath -DiskNumber $n -PartitionNumber $p.PartitionNumber -AccessPath $want
          }
        } catch {
          if ($wasOffline) { Set-Disk -Number $n -IsOffline $true -ErrorAction SilentlyContinue }
          throw
        }
        "$(($p | Get-Volume).FileSystemType)"
        """;

    private const string PsUnmount = """
        $ErrorActionPreference = 'Stop'
        $want = $env:DXV_PATH.TrimEnd('\') + '\'
        $d = Get-Disk | Where-Object { "$($_.UniqueId)" -eq $env:DXV_UID } | Select-Object -First 1
        if ($d) {
          foreach ($p in @(Get-Partition -DiskNumber $d.Number -ErrorAction SilentlyContinue)) {
            if (@($p.AccessPaths) -contains $want) {
              Remove-PartitionAccessPath -DiskNumber $d.Number -PartitionNumber $p.PartitionNumber -AccessPath $want
            }
          }
          if (-not $d.IsBoot -and -not $d.IsSystem) { Set-Disk -Number $d.Number -IsOffline $true }
        }
        if ((Test-Path $env:DXV_PATH) -and -not (Get-ChildItem -Force $env:DXV_PATH)) { Remove-Item -Force $env:DXV_PATH }
        """;

    private async Task<SanMountDto> MountOrFormatWindowsAsync(SanMountRequest req, CancellationToken ct)
    {
        NasMountService.ValidateSafeInput("SAN Adı", req.Name, required: true);
        var devPath = (req.DevicePath ?? "").Trim();
        if (!IsAllowedWindowsDevicePath(devPath))
            throw new InvalidOperationException(@"İcazə verilən disk yolu deyil (məs. \\.\PHYSICALDRIVE2).");
        var diskNo = ParseWindowsDiskNumber(devPath);

        var lun = (await DiscoverWindowsLunsAsync(ct)).FirstOrDefault(l => string.Equals(l.DevicePath, devPath, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"Göstərilən disk tapılmadı: {devPath}");
        if (lun.IsOsDisk) throw new InvalidOperationException("Əməliyyat sistemi diski üzərində əməliyyat QADAĞANDIR!");
        if (lun.IsVmfs) throw new InvalidOperationException("Bu LUN ESXi VMFS datastore-udur! Windows-a qoşulmamalıdır.");
        if (lun.IsMounted) throw new InvalidOperationException($"Bu disk artıq '{lun.MountPoint}' yoluna qoşulub.");
        if (string.IsNullOrWhiteSpace(lun.Wwn)) throw new InvalidOperationException("Diskin UniqueId-si oxunmadı; təhlükəsiz eyniləşdirmə mümkün deyil.");

        var id = Guid.NewGuid().ToString("N");
        var mountPath = BuildWindowsSanMountPath(req.Name, id);
        var env = new Dictionary<string, string>
        {
            ["DXV_DISK"] = diskNo.ToString(),
            ["DXV_UID"] = lun.Wwn,
            ["DXV_PATH"] = mountPath,
        };

        string fsType;
        if (lun.FsType is null)
        {
            if (!req.FormatIfNeeded)
                throw new InvalidOperationException("Diskdə fayl sistemi yoxdur; Format seçimini aktiv edin.");
            if (!IsFormatConfirmed(devPath, req.ConfirmDevicePath))
                throw new InvalidOperationException($"Format təsdiqlənmədi: davam etmək üçün disk yolunu ({devPath}) olduğu kimi yazın.");
            fsType = string.Equals(req.FsType?.Trim(), "ntfs", StringComparison.OrdinalIgnoreCase) ? "NTFS" : "ReFS";
            env["DXV_FS"] = fsType;
            env["DXV_LABEL"] = BuildVolumeLabel(req.Name);
            try
            {
                await RunPowerShellAsync(PsFormatAndMount, env, TimeSpan.FromMinutes(5), ct);
            }
            catch (InvalidOperationException ex) when (fsType == "ReFS" && ex.Message.Contains("ReFS", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Bu Windows versiyası ReFS ilə formatlamağı dəstəkləmir (yalnız Windows Server / Pro for Workstations). NTFS seçin.", ex);
            }
        }
        else
        {
            var output = await RunPowerShellAsync(PsMountExisting, env, TimeSpan.FromMinutes(1), ct);
            fsType = output.Trim().Split('\n').LastOrDefault()?.Trim() is { Length: > 0 } f ? f : lun.FsType;
        }

        VerifyWritable(mountPath);
        var (tot, free) = TryProbeFolderSpace(mountPath);
        return db.UpsertSanMount(id, req.Name, devPath, lun.Wwn, fsType, mountPath, "Mounted", tot, free, null);
    }

    private async Task RemountSavedWindowsAsync(SanMountDto m, CancellationToken ct)
    {
        if (!IsWindowsMountActive(m.MountPath))
        {
            if (string.IsNullOrWhiteSpace(m.Wwn)) throw new InvalidOperationException("UniqueId saxlanmayıb, avtomatik qoşulma mümkün deyil.");
            var lun = (await DiscoverWindowsLunsAsync(ct)).FirstOrDefault(l => string.Equals(l.Wwn, m.Wwn, StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidOperationException("LUN tapılmadı (storage təqdim etmir və ya rescan lazımdır).");
            await RunPowerShellAsync(PsMountExisting, new Dictionary<string, string>
            {
                ["DXV_DISK"] = ParseWindowsDiskNumber(lun.DevicePath).ToString(),
                ["DXV_UID"] = m.Wwn,
                ["DXV_PATH"] = m.MountPath,
            }, TimeSpan.FromMinutes(1), ct);
        }
        var (tot, free) = TryProbeFolderSpace(m.MountPath);
        db.UpsertSanMount(m.Id, m.Name, m.DevicePath, m.Wwn, m.FsType, m.MountPath, "Mounted", tot, free, null);
    }

    private async Task UnmountWindowsAsync(SanMountDto m, CancellationToken ct) =>
        await RunPowerShellAsync(PsUnmount, new Dictionary<string, string>
        {
            ["DXV_UID"] = m.Wwn ?? "",
            ["DXV_PATH"] = m.MountPath,
        }, TimeSpan.FromMinutes(1), ct);

    public static string BuildVolumeLabel(string name)
    {
        var s = new string((name ?? "").Where(ch => char.IsLetterOrDigit(ch) || ch is '-' or '_').ToArray());
        if (s.Length == 0) s = "DXVault";
        return s.Length > 32 ? s[..32] : s;
    }

    private static bool IsWindowsMountActive(string path)
    {
        try
        {
            var di = new DirectoryInfo(path);
            return di.Exists && di.Attributes.HasFlag(FileAttributes.ReparsePoint) && TryProbeFolderSpace(path).Total > 0;
        }
        catch { return false; }
    }

    private static void VerifyWritable(string path)
    {
        var probe = Path.Combine(path, $".dxvault_san_{Guid.NewGuid():N}");
        File.WriteAllText(probe, "ok");
        File.Delete(probe);
    }

    // DriveInfo only sees drive roots; folder mount points need GetDiskFreeSpaceEx.
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDiskFreeSpaceEx(string directory, out ulong freeToCaller, out ulong total, out ulong totalFree);

    private static (long Total, long Free) TryProbeFolderSpace(string path)
    {
        if (!OperatingSystem.IsWindows()) return TryProbeDiskSpace(path);
        try
        {
            var dir = path.EndsWith('\\') ? path : path + "\\";
            return GetDiskFreeSpaceEx(dir, out var free, out var total, out _) ? ((long)total, (long)free) : (0, 0);
        }
        catch { return (0, 0); }
    }

    private static async Task<string> RunPowerShellAsync(string script, IDictionary<string, string>? env, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "powershell.exe",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-OutputFormat", "Text", "-EncodedCommand",
                     Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes("[Console]::OutputEncoding=[Text.Encoding]::UTF8\n" + script)) })
            psi.ArgumentList.Add(a);
        psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
        if (env is not null)
            foreach (var (k, v) in env) psi.Environment[k] = v;

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("powershell.exe işə salına bilmədi.");
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linked.CancelAfter(timeout);
        var stdoutTask = proc.StandardOutput.ReadToEndAsync(linked.Token);
        var stderrTask = proc.StandardError.ReadToEndAsync(linked.Token);
        try
        {
            await proc.WaitForExitAsync(linked.Token);
        }
        catch (OperationCanceledException)
        {
            try { proc.Kill(entireProcessTree: true); } catch { /* ignore */ }
            throw new InvalidOperationException("PowerShell əmri vaxt limitini keçdi.");
        }
        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (proc.ExitCode != 0)
        {
            var msg = ExtractPsError(stderr);
            if (msg.Contains("Access denied", StringComparison.OrdinalIgnoreCase) || msg.Contains("PermissionDenied", StringComparison.OrdinalIgnoreCase)
                || msg.Contains("not available to the client", StringComparison.OrdinalIgnoreCase))
                msg = "Disk əməliyyatları üçün DXVault server Administrator hüququ ilə (və ya xidmət kimi) işləməlidir. " + msg;
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(msg) ? $"PowerShell exit={proc.ExitCode}" : msg);
        }
        return stdout;
    }

    /// <summary>First meaningful line of a PowerShell error record (drops the "At line:" noise).</summary>
    private static string ExtractPsError(string stderr)
    {
        var lines = stderr.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0).ToList();
        var first = lines.FirstOrDefault(l => !l.StartsWith("At ", StringComparison.Ordinal) && !l.StartsWith("+", StringComparison.Ordinal)
                                              && !l.StartsWith("#< CLIXML", StringComparison.Ordinal)) ?? "";
        return first;
    }
}
