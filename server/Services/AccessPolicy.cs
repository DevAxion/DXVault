namespace DXVault.Server.Services;

/// <summary>Role rules for API paths, kept in one place so they can be unit tested.</summary>
public static class AccessPolicy
{
    /// <summary>True when only the Admin role may call this endpoint.</summary>
    public static bool RequiresAdmin(string path, string method)
    {
        var isGet = HttpMethods.IsGet(method) || HttpMethods.IsHead(method);
        var isDelete = HttpMethods.IsDelete(method);

        if (Starts(path, "/api/users")) return true;
        if (Starts(path, "/api/alerts/mail") && !isGet) return true;
        if (Starts(path, "/api/security/events") && isDelete) return true;

        // Block-device operations (rescan, format, mount, unmount) can destroy data on a LUN.
        if (Starts(path, "/api/san") && !isGet) return true;
        if (Starts(path, "/api/system") && !isGet) return true;

        return isDelete && (
            Starts(path, "/api/repositories") ||
            Starts(path, "/api/targets") ||
            Starts(path, "/api/schedules") ||
            Starts(path, "/api/nas-mounts"));
    }

    private static bool Starts(string path, string prefix) =>
        path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
}
