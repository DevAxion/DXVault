using System.Net;
using DXVault.Server.Services;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DXVault.Server.Tests;

public sealed class SecurityHardeningTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "dxvault-sec-" + Guid.NewGuid().ToString("N"));

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
    }

    // --- AccessPolicy -------------------------------------------------------

    [Theory]
    [InlineData("/api/san/mount", "POST")]
    [InlineData("/api/san/rescan", "POST")]
    [InlineData("/api/san/mounts/abc", "DELETE")]
    [InlineData("/api/users", "GET")]
    [InlineData("/api/repositories/1", "DELETE")]
    [InlineData("/api/nas-mounts/1", "DELETE")]
    public void Admin_only_endpoints_are_blocked_for_other_roles(string path, string method) =>
        Assert.True(AccessPolicy.RequiresAdmin(path, method));

    [Theory]
    [InlineData("/api/san/overview", "GET")]
    [InlineData("/api/nas-mounts", "POST")]
    [InlineData("/api/jobs", "POST")]
    [InlineData("/api/repositories", "POST")]
    public void Operator_endpoints_stay_open(string path, string method) =>
        Assert.False(AccessPolicy.RequiresAdmin(path, method));

    // --- SAN format confirmation -------------------------------------------

    [Fact]
    public void San_format_requires_exact_device_path()
    {
        Assert.True(SanStorageService.IsFormatConfirmed("/dev/sdb", "/dev/sdb"));
        Assert.True(SanStorageService.IsFormatConfirmed("/dev/sdb", "  /dev/sdb "));
        Assert.False(SanStorageService.IsFormatConfirmed("/dev/sdb", null));
        Assert.False(SanStorageService.IsFormatConfirmed("/dev/sdb", ""));
        Assert.False(SanStorageService.IsFormatConfirmed("/dev/sdb", "/dev/sdc"));
        Assert.False(SanStorageService.IsFormatConfirmed("/dev/sdb", "/DEV/SDB"));
    }

    // --- SMB credentials file ----------------------------------------------

    [Fact]
    public void Smb_credentials_are_written_line_by_line()
    {
        var body = NasMountService.BuildSmbCredentials("backup", "p;a$s=w", "CORP");
        Assert.Equal("username=backup\npassword=p;a$s=w\ndomain=CORP\n", body);
        Assert.StartsWith("username=guest\n", NasMountService.BuildSmbCredentials(null, "", null));
    }

    [Theory]
    [InlineData("secret\nusername=root")]
    [InlineData("secret\rx")]
    [InlineData("secret\0x")]
    public void Smb_credentials_reject_line_injection(string password) =>
        Assert.Throws<InvalidOperationException>(() => NasMountService.BuildSmbCredentials("backup", password, null));

    // --- First-run setup gate ----------------------------------------------

    private SetupGate CreateGate()
    {
        var cfg = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["DXVault:DataDirectory"] = _tempDir })
            .Build();
        return new SetupGate(cfg, new TestEnv(_tempDir), NullLogger<SetupGate>.Instance);
    }

    [Fact]
    public void Setup_from_localhost_needs_no_code()
    {
        var gate = CreateGate();
        Assert.True(gate.IsSetupAllowed(IPAddress.Loopback, null));
        Assert.True(gate.IsSetupAllowed(IPAddress.IPv6Loopback, null));
        Assert.True(gate.IsSetupAllowed(IPAddress.Loopback.MapToIPv6(), null));
    }

    [Fact]
    public void Remote_setup_requires_the_one_time_code()
    {
        var gate = CreateGate();
        var remote = IPAddress.Parse("10.0.0.15");
        Assert.False(gate.IsSetupAllowed(remote, null)); // no code issued yet

        gate.EnsureCode();
        var codeFile = Path.Combine(_tempDir, "setup-code.txt");
        var code = File.ReadAllText(codeFile).Trim();
        Assert.Matches("^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$", code);

        Assert.False(gate.IsSetupAllowed(remote, "AAAA-BBBB-CCCC"));
        Assert.True(gate.IsSetupAllowed(remote, code));
        Assert.True(gate.IsSetupAllowed(remote, code.ToLowerInvariant().Replace("-", "")));

        gate.Consume();
        Assert.False(File.Exists(codeFile));
        Assert.False(gate.IsSetupAllowed(remote, code));
    }

    private sealed class TestEnv(string root) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = "Test";
        public string ApplicationName { get; set; } = "DXVault.Server.Tests";
        public string ContentRootPath { get; set; } = root;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
