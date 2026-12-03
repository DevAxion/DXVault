namespace DXVault.Server.Services;

/// <summary>
/// Cross-platform helpers for OS-aware proxy binary resolution and storage mount filtering.
/// </summary>
public static class PlatformHelper
{
    private static readonly HashSet<string> LinuxIgnoredFs = new(StringComparer.OrdinalIgnoreCase)
    {
        "tmpfs", "devtmpfs", "sysfs", "proc", "cgroup", "cgroup2", "overlay",
        "squashfs", "ramfs", "devpts", "autofs", "efivarfs", "hugetlbfs",
        "mqueue", "securityfs", "pstore", "bpf", "tracefs", "debugfs",
        "configfs", "fuse.portal", "binfmt_misc", "nsfs", "rpc_pipefs"
    };

    public static string ResolveProxyPath(
        string? configured,
        string contentRoot,
        bool? forceWindows = null,
        Func<string, bool>? fileExists = null)
    {
        var isWin = forceWindows ?? OperatingSystem.IsWindows();
        var exists = fileExists ?? File.Exists;
        var candidates = new List<string>();

        var trimmed = (configured ?? "").Trim();
        // On non-Windows hosts, ignore legacy Windows .exe config placeholder when resolving candidates.
        if (!string.IsNullOrEmpty(trimmed) && (isWin || !trimmed.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)))
        {
            if (Path.IsPathRooted(trimmed))
                candidates.Add(trimmed);
            candidates.Add(Path.GetFullPath(Path.Combine(contentRoot, trimmed)));
            candidates.Add(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, trimmed)));
        }

        if (isWin)
        {
            candidates.Add(Path.GetFullPath(Path.Combine(contentRoot, "../proxy/bin/dxvault-proxy.exe")));
            candidates.Add(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../proxy/bin/dxvault-proxy.exe")));
            candidates.Add(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "dxvault-proxy.exe")));
            candidates.Add(@"C:\Program Files\DXVault\proxy\dxvault-proxy.exe");
        }
        else
        {
            candidates.Add(Path.GetFullPath(Path.Combine(contentRoot, "../proxy/bin/dxvault-proxy-linux")));
            candidates.Add(Path.GetFullPath(Path.Combine(contentRoot, "../proxy/bin/dxvault-proxy")));
            candidates.Add(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../proxy/dxvault-proxy")));
            candidates.Add(Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "dxvault-proxy")));
            candidates.Add("/opt/dxvault/bin/dxvault-proxy");
            candidates.Add("/usr/local/bin/dxvault-proxy");
        }

        foreach (var c in candidates.Distinct(StringComparer.Ordinal))
        {
            if (exists(c)) return c;
        }
        return candidates[0];
    }

    public static bool ShouldIncludeStorageDrive(string name, string format, DriveType driveType, bool? forceWindows = null)
    {
        var isWin = forceWindows ?? OperatingSystem.IsWindows();
        if (driveType is not (DriveType.Fixed or DriveType.Network))
            return false;
        if (isWin)
            return true;

        if (!string.IsNullOrWhiteSpace(format) && LinuxIgnoredFs.Contains(format.Trim()))
            return false;

        var norm = (name ?? "").TrimEnd('/');
        if (norm is "/proc" or "/sys" or "/dev" or "/run" or "/boot" or "/boot/efi" ||
            norm.StartsWith("/proc/", StringComparison.Ordinal) ||
            norm.StartsWith("/sys/", StringComparison.Ordinal) ||
            norm.StartsWith("/dev/", StringComparison.Ordinal) ||
            norm.StartsWith("/run/", StringComparison.Ordinal) ||
            norm.StartsWith("/snap/", StringComparison.Ordinal))
        {
            return false;
        }
        return true;
    }

    public static string SuggestRepoPath(string rootName, bool? forceWindows = null)
    {
        var isWin = forceWindows ?? OperatingSystem.IsWindows();
        if (isWin)
            return Path.Combine(rootName, "DXVaultRepo");

        var trimmed = rootName.Trim();
        if (trimmed == "/")
            return "/var/lib/dxvault/repo";
        return trimmed.TrimEnd('/') + "/dxvault-repo";
    }

    public static string ResolveAgentBinaryPath(
        string targetOs,
        string contentRoot,
        Func<string, bool>? fileExists = null)
    {
        var exists = fileExists ?? File.Exists;
        var isTargetWin = string.Equals(targetOs?.Trim(), "windows", StringComparison.OrdinalIgnoreCase);
        var candidates = isTargetWin
            ? new[]
            {
                Path.GetFullPath(Path.Combine(contentRoot, "../proxy/bin/dxvault-agent.exe")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../proxy/bin/dxvault-agent.exe")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../agent/dxvault-agent.exe")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "dxvault-agent.exe")),
                "/opt/dxvault/bin/dxvault-agent.exe",
                @"C:\Program Files\DXVault\agent\dxvault-agent.exe"
            }
            : new[]
            {
                Path.GetFullPath(Path.Combine(contentRoot, "../proxy/bin/dxvault-agent-linux")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../proxy/bin/dxvault-agent-linux")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../agent/dxvault-agent-linux")),
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "dxvault-agent-linux")),
                "/opt/dxvault/bin/dxvault-agent",
                "/opt/dxvault/bin/dxvault-agent-linux",
                "/usr/local/bin/dxvault-agent"
            };

        foreach (var c in candidates)
        {
            if (exists(c)) return c;
        }
        return candidates[0];
    }
}
