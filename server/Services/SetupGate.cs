using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace DXVault.Server.Services;

/// <summary>
/// First-run protection. Until the first admin account exists the API is closed,
/// and creating that account from a non-local address requires a one-time setup code
/// that is only readable on the server (log + data/setup-code.txt).
/// </summary>
public sealed class SetupGate
{
    private readonly string _codePath;
    private readonly ILogger<SetupGate> _logger;
    private readonly object _lock = new();
    private string? _code;

    public SetupGate(IConfiguration configuration, IHostEnvironment env, ILogger<SetupGate> logger)
    {
        _logger = logger;
        var dataRel = configuration["DXVault:DataDirectory"] ?? "data";
        var dataDir = Path.IsPathRooted(dataRel) ? dataRel : Path.Combine(env.ContentRootPath, dataRel);
        Directory.CreateDirectory(dataDir);
        _codePath = Path.Combine(dataDir, "setup-code.txt");
    }

    /// <summary>Creates (or reuses) the one-time setup code and announces where to find it.</summary>
    public void EnsureCode()
    {
        lock (_lock)
        {
            if (_code is not null) return;
            _code = GenerateCode();
            try
            {
                if (File.Exists(_codePath)) File.Delete(_codePath);
                var opts = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
                if (!OperatingSystem.IsWindows())
                    opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using var fs = new FileStream(_codePath, opts);
                fs.Write(Encoding.UTF8.GetBytes(_code + Environment.NewLine));
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Setup code file could not be written to {Path}", _codePath);
            }
            _logger.LogWarning(
                // ASCII on purpose: Windows service consoles often mangle non-Latin characters.
                "DXVault: no admin account yet. Remote setup code: {Code} (also in {Path}). " +
                "Setup from localhost needs no code.", _code, _codePath);
        }
    }

    /// <summary>Invalidates the code after the first admin has been created.</summary>
    public void Consume()
    {
        lock (_lock)
        {
            _code = null;
            try { if (File.Exists(_codePath)) File.Delete(_codePath); } catch { /* best effort */ }
        }
    }

    public bool IsSetupAllowed(IPAddress? remote, string? suppliedCode)
    {
        if (IsLoopback(remote)) return true;
        string? expected;
        lock (_lock) expected = _code;
        return CodesMatch(expected, suppliedCode);
    }

    public static bool IsLoopback(IPAddress? remote)
    {
        if (remote is null) return false;
        if (remote.IsIPv4MappedToIPv6) remote = remote.MapToIPv4();
        return IPAddress.IsLoopback(remote);
    }

    public static bool CodesMatch(string? expected, string? supplied)
    {
        if (string.IsNullOrEmpty(expected) || string.IsNullOrWhiteSpace(supplied)) return false;
        var a = Encoding.UTF8.GetBytes(Normalize(expected));
        var b = Encoding.UTF8.GetBytes(Normalize(supplied));
        return CryptographicOperations.FixedTimeEquals(a, b);
    }

    private static string Normalize(string s) => s.Trim().Replace("-", "").Replace(" ", "").ToUpperInvariant();

    private static string GenerateCode()
    {
        // 12 chars from an unambiguous alphabet (~60 bits), shown as XXXX-XXXX-XXXX.
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        Span<char> chars = stackalloc char[12];
        for (var i = 0; i < chars.Length; i++)
            chars[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
        var s = new string(chars);
        return $"{s[..4]}-{s[4..8]}-{s[8..]}";
    }
}
