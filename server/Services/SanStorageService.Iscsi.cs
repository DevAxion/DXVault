using System.Text.Json;
using System.Text.RegularExpressions;
using DXVault.Server.Models;

namespace DXVault.Server.Services;

/// <summary>iSCSI software-initiator: discover + login (persistent), list sessions, logout. Linux (open-iscsi) and Windows (MSiSCSI).</summary>
public sealed partial class SanStorageService
{
    [GeneratedRegex(@"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$|^\d{1,3}(?:\.\d{1,3}){3}$")]
    private static partial Regex PortalRegex();

    [GeneratedRegex(@"^(?:iqn\.\d{4}-\d{2}\.[a-z0-9](?:[a-z0-9.\-]*[a-z0-9])?(?::[A-Za-z0-9.:\-_]{1,200})?|eui\.[0-9A-Fa-f]{16}|naa\.[0-9A-Fa-f]{16,32})$")]
    private static partial Regex TargetIqnRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._:@\-]{1,128}$")]
    private static partial Regex ChapUserRegex();

    [GeneratedRegex(@"^tcp:\s+\[\d+\]\s+(\S+?),\d+\s+(\S+)")]
    private static partial Regex LinuxSessionLineRegex();

    public static bool IsValidPortal(string? p) => !string.IsNullOrWhiteSpace(p) && p.Length <= 253 && PortalRegex().IsMatch(p.Trim());
    public static bool IsValidTargetIqn(string? t) => !string.IsNullOrWhiteSpace(t) && TargetIqnRegex().IsMatch(t.Trim());

    /// <summary>Returns an error message, or null when the request is acceptable.</summary>
    public static string? ValidateIscsiRequest(IscsiConnectRequest req)
    {
        if (!IsValidPortal(req.Portal)) return "Portal IP və ya host adı düzgün deyil.";
        if (req.Port is { } port && (port < 1 || port > 65535)) return "Port 1–65535 aralığında olmalıdır.";
        if (!string.IsNullOrWhiteSpace(req.TargetIqn) && !IsValidTargetIqn(req.TargetIqn)) return "Target IQN formatı düzgün deyil (iqn.YYYY-MM.domain:ad).";
        var hasUser = !string.IsNullOrWhiteSpace(req.ChapUser);
        var hasSecret = !string.IsNullOrEmpty(req.ChapSecret);
        if (hasUser != hasSecret) return "CHAP üçün həm istifadəçi adı, həm də secret lazımdır.";
        if (hasUser)
        {
            if (!ChapUserRegex().IsMatch(req.ChapUser!.Trim())) return "CHAP istifadəçi adında icazəsiz simvol var.";
            if (req.ChapSecret!.Length is < 12 or > 16) return "CHAP secret 12–16 simvol olmalıdır.";
            if (req.ChapSecret.Any(char.IsControl)) return "CHAP secret-də idarəedici simvol ola bilməz.";
        }
        return null;
    }

    public async Task<List<IscsiSessionDto>> ListIscsiSessionsAsync(CancellationToken ct)
    {
        try
        {
            if (OperatingSystem.IsWindows())
                return ParseWindowsIscsiJson(await RunPowerShellAsync(PsIscsiSessions, null, TimeSpan.FromSeconds(20), ct));
            if (OperatingSystem.IsLinux())
                return ParseLinuxIscsiSessions(await RunCmdAsync("iscsiadm", ["-m", "session"], TimeSpan.FromSeconds(15), ct));
        }
        catch (Exception ex)
        {
            // iscsiadm exits 21 with "No active sessions" — not an error for us.
            logger.LogDebug(ex, "iSCSI session listing failed");
        }
        return [];
    }

    public async Task<List<IscsiSessionDto>> ConnectIscsiAsync(IscsiConnectRequest req, CancellationToken ct)
    {
        var err = ValidateIscsiRequest(req);
        if (err is not null) throw new ArgumentException(err);
        var portal = req.Portal.Trim();
        var port = req.Port ?? 3260;
        var target = string.IsNullOrWhiteSpace(req.TargetIqn) ? null : req.TargetIqn.Trim();
        var chapUser = string.IsNullOrWhiteSpace(req.ChapUser) ? null : req.ChapUser.Trim();

        if (OperatingSystem.IsWindows())
        {
            var env = new Dictionary<string, string>
            {
                ["DXV_PORTAL"] = portal,
                ["DXV_PORT"] = port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                ["DXV_TARGET"] = target ?? "",
                ["DXV_CHAP_USER"] = chapUser ?? "",
                ["DXV_CHAP_SECRET"] = chapUser is null ? "" : req.ChapSecret!,
            };
            await RunPowerShellAsync(PsIscsiConnect, env, TimeSpan.FromMinutes(2), ct);
        }
        else if (OperatingSystem.IsLinux())
        {
            var p = $"{portal}:{port}";
            var discovered = ParseLinuxDiscovery(await RunCmdAsync("iscsiadm", ["-m", "discovery", "-t", "sendtargets", "-p", p], TimeSpan.FromSeconds(30), ct));
            var targets = target is null ? discovered : discovered.Where(t => t == target).ToList();
            if (targets.Count == 0)
                throw new InvalidOperationException(target is null ? "Portalda heç bir target tapılmadı. Storage tərəfdə bu serverin IQN-inə icazə verildiyini yoxlayın." : "Göstərilən target bu portalda tapılmadı.");
            foreach (var t in targets)
            {
                var node = new[] { "-m", "node", "-T", t, "-p", p };
                if (chapUser is not null)
                {
                    await RunCmdAsync("iscsiadm", [.. node, "-o", "update", "-n", "node.session.auth.authmethod", "-v", "CHAP"], TimeSpan.FromSeconds(10), ct);
                    await RunCmdAsync("iscsiadm", [.. node, "-o", "update", "-n", "node.session.auth.username", "-v", chapUser], TimeSpan.FromSeconds(10), ct);
                    await RunCmdAsync("iscsiadm", [.. node, "-o", "update", "-n", "node.session.auth.password", "-v", req.ChapSecret!], TimeSpan.FromSeconds(10), ct);
                }
                await RunCmdAsync("iscsiadm", [.. node, "-o", "update", "-n", "node.startup", "-v", "automatic"], TimeSpan.FromSeconds(10), ct);
                try { await RunCmdAsync("iscsiadm", [.. node, "--login"], TimeSpan.FromSeconds(60), ct); }
                catch (InvalidOperationException ex) when (ex.Message.Contains("already present", StringComparison.OrdinalIgnoreCase)) { }
            }
        }
        else throw new PlatformNotSupportedException("iSCSI yalnız Linux və Windows-da dəstəklənir.");

        logger.LogInformation("iSCSI login to {Portal}:{Port} target={Target}", portal, port, target ?? "(all)");
        return await ListIscsiSessionsAsync(ct);
    }

    public async Task DisconnectIscsiAsync(string targetIqn, CancellationToken ct)
    {
        if (!IsValidTargetIqn(targetIqn)) throw new ArgumentException("Target IQN formatı düzgün deyil.");
        var t = targetIqn.Trim();
        if (OperatingSystem.IsWindows())
            await RunPowerShellAsync(PsIscsiDisconnect, new Dictionary<string, string> { ["DXV_TARGET"] = t }, TimeSpan.FromMinutes(1), ct);
        else if (OperatingSystem.IsLinux())
        {
            await RunCmdAsync("iscsiadm", ["-m", "node", "-T", t, "--logout"], TimeSpan.FromSeconds(60), ct);
            try { await RunCmdAsync("iscsiadm", ["-m", "node", "-T", t, "-o", "update", "-n", "node.startup", "-v", "manual"], TimeSpan.FromSeconds(10), ct); }
            catch { /* best effort */ }
        }
        else throw new PlatformNotSupportedException();
        logger.LogInformation("iSCSI logout from {Target}", t);
    }

    public static List<string> ParseLinuxDiscovery(string output) =>
        output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
              .Select(l => l.Split(' ', StringSplitOptions.RemoveEmptyEntries))
              .Where(p => p.Length >= 2 && IsValidTargetIqn(p[1]))
              .Select(p => p[1]).Distinct().ToList();

    public static List<IscsiSessionDto> ParseLinuxIscsiSessions(string output)
    {
        var list = new List<IscsiSessionDto>();
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var m = LinuxSessionLineRegex().Match(line);
            if (m.Success) list.Add(new IscsiSessionDto(m.Groups[2].Value, m.Groups[1].Value, true, true));
        }
        return list;
    }

    public static List<IscsiSessionDto> ParseWindowsIscsiJson(string json)
    {
        var list = new List<IscsiSessionDto>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        using var doc = JsonDocument.Parse(json);
        var items = doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray().ToList() : [doc.RootElement];
        foreach (var e in items)
        {
            string S(string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            bool B(string n) => e.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.True;
            var t = S("TargetNodeAddress");
            if (t.Length > 0) list.Add(new IscsiSessionDto(t, S("Portal"), B("IsConnected"), B("IsPersistent")));
        }
        return list;
    }

    private const string PsIscsiSessions = """
        $ErrorActionPreference = 'Stop'
        $s = @(Get-IscsiSession -ErrorAction SilentlyContinue | ForEach-Object {
            $c = Get-IscsiConnection -IscsiSession $_ -ErrorAction SilentlyContinue | Select-Object -First 1
            [pscustomobject]@{ TargetNodeAddress = $_.TargetNodeAddress; Portal = if ($c) { "$($c.TargetAddress):$($c.TargetPortNumber)" } else { '' }; IsConnected = [bool]$_.IsConnected; IsPersistent = [bool]$_.IsPersistent }
        })
        ConvertTo-Json -InputObject $s -Compress
        """;

    private const string PsIscsiConnect = """
        $ErrorActionPreference = 'Stop'
        $svc = Get-Service MSiSCSI
        if ($svc.StartType -ne 'Automatic') { Set-Service MSiSCSI -StartupType Automatic }
        if ($svc.Status -ne 'Running') { Start-Service MSiSCSI }
        $portal = $env:DXV_PORTAL; $port = [int]$env:DXV_PORT
        $chap = @{}
        if ($env:DXV_CHAP_USER) { $chap = @{ AuthenticationType = 'ONEWAYCHAP'; ChapUsername = $env:DXV_CHAP_USER; ChapSecret = $env:DXV_CHAP_SECRET } }
        $tp = Get-IscsiTargetPortal -TargetPortalAddress $portal -ErrorAction SilentlyContinue
        if (-not $tp) { $tp = New-IscsiTargetPortal -TargetPortalAddress $portal -TargetPortalPortNumber $port @chap } else { Update-IscsiTargetPortal -TargetPortalAddress $portal | Out-Null }
        $targets = @($tp | Get-IscsiTarget | Where-Object { -not $_.IsConnected })
        if ($env:DXV_TARGET) { $targets = @($targets | Where-Object { $_.NodeAddress -eq $env:DXV_TARGET }) }
        if ($targets.Count -eq 0 -and -not (Get-IscsiTarget | Where-Object { $_.IsConnected })) { throw 'Portalda qoşulmamış target tapılmadı. Storage tərəfdə bu serverin IQN-inə icazə verildiyini yoxlayın.' }
        foreach ($t in $targets) {
            Connect-IscsiTarget -NodeAddress $t.NodeAddress -TargetPortalAddress $portal -TargetPortalPortNumber $port -IsPersistent $true @chap | Out-Null
        }
        Update-HostStorageCache
        """;

    private const string PsIscsiDisconnect = """
        $ErrorActionPreference = 'Stop'
        $t = $env:DXV_TARGET
        Get-IscsiSession -ErrorAction SilentlyContinue | Where-Object { $_.TargetNodeAddress -eq $t -and $_.IsPersistent } | ForEach-Object { Unregister-IscsiSession -SessionIdentifier $_.SessionIdentifier }
        Disconnect-IscsiTarget -NodeAddress $t -Confirm:$false
        Update-HostStorageCache
        """;
}
