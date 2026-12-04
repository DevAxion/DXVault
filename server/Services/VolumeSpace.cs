using System.Runtime.InteropServices;

namespace DXVault.Server.Services;

/// <summary>Free/total bytes of the volume that holds a path (works for folder mount points and NFS/SMB mounts).</summary>
public static class VolumeSpace
{
    [DllImport("kernel32.dll", EntryPoint = "GetDiskFreeSpaceExW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetDiskFreeSpaceEx(string dir, out ulong freeToCaller, out ulong total, out ulong totalFree);

    public static (long Total, long Free)? Probe(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        try
        {
            // Walk up to the nearest existing directory (repo folder may not exist yet).
            var dir = Path.GetFullPath(path);
            while (!Directory.Exists(dir))
            {
                var parent = Path.GetDirectoryName(dir);
                if (parent is null || parent == dir) return null;
                dir = parent;
            }
            if (OperatingSystem.IsWindows())
            {
                var d = dir.EndsWith('\\') ? dir : dir + "\\";
                return GetDiskFreeSpaceEx(d, out var free, out var total, out _) && total > 0 ? ((long)total, (long)free) : null;
            }
            var di = new DriveInfo(dir); // Unix: statfs on the given path
            return di.TotalSize > 0 ? (di.TotalSize, di.AvailableFreeSpace) : null;
        }
        catch { return null; }
    }

    /// <summary>Probe with a timeout so a hung network mount cannot stall the API.</summary>
    public static async Task<(long Total, long Free)?> ProbeAsync(string? path, TimeSpan timeout)
    {
        var task = Task.Run(() => Probe(path));
        return await Task.WhenAny(task, Task.Delay(timeout)) == task ? task.Result : null;
    }
}
