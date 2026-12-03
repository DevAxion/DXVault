using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace DXVault.Server.Services;

/// <summary>
/// SMB connect/disconnect through the Windows networking API, so the share password is
/// never placed on a process command line (as `net use \\host\share password` would).
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsNetConnection
{
    private const int RESOURCETYPE_DISK = 1;
    private const int CONNECT_UPDATE_PROFILE = 0x1;
    private const int ERROR_SESSION_CREDENTIAL_CONFLICT = 1219;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NETRESOURCE
    {
        public int dwScope;
        public int dwType;
        public int dwDisplayType;
        public int dwUsage;
        public string? lpLocalName;
        public string? lpRemoteName;
        public string? lpComment;
        public string? lpProvider;
    }

    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetAddConnection2(ref NETRESOURCE netResource, string? password, string? username, int flags);

    [DllImport("mpr.dll", CharSet = CharSet.Unicode)]
    private static extern int WNetCancelConnection2(string name, int flags, bool force);

    public static void Connect(string uncPath, string? username, string? password, bool persistent)
    {
        var res = new NETRESOURCE { dwType = RESOURCETYPE_DISK, lpRemoteName = uncPath };
        var rc = WNetAddConnection2(ref res,
            string.IsNullOrEmpty(password) ? null : password,
            string.IsNullOrWhiteSpace(username) ? null : username,
            persistent ? CONNECT_UPDATE_PROFILE : 0);
        if (rc == 0) return;
        var msg = new Win32Exception(rc).Message;
        if (rc == ERROR_SESSION_CREDENTIAL_CONFLICT)
            msg += " (Bu serverə artıq başqa istifadəçi adı ilə qoşulma var.)";
        throw new InvalidOperationException($"SMB qoşulması uğursuz oldu ({uncPath}): {msg} [kod {rc}]");
    }

    public static void Disconnect(string uncPath)
    {
        var rc = WNetCancelConnection2(uncPath, CONNECT_UPDATE_PROFILE, true);
        if (rc != 0 && rc != 2250 /* ERROR_NOT_CONNECTED */)
            throw new InvalidOperationException($"SMB bağlantısı ayrılmadı ({uncPath}): {new Win32Exception(rc).Message} [kod {rc}]");
    }
}
