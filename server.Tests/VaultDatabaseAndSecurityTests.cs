using System.Security.Cryptography;
using System.Text;
using DXVault.Server.Models;
using DXVault.Server.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace DXVault.Server.Tests;

public sealed class VaultDatabaseAndSecurityTests : IDisposable
{
    private readonly string _tempDir;

    public VaultDatabaseAndSecurityTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dxvault-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore SQLite WAL cleanup races */ }
    }

    private VaultDatabase CreateTempDb()
    {
        var cfg = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DXVault:DataDirectory"] = _tempDir
            })
            .Build();
        var env = new TestHostEnv { ContentRootPath = _tempDir };
        var dp = new EphemeralDataProtectionProvider();
        return new VaultDatabase(cfg, env, dp);
    }

    [Fact]
    public void SecurityCrypto_HashesPasswordAndVerifiesRfc6238TotpAndQrSvg()
    {
        var hash = SecurityCrypto.HashPassword("StrongP@ss123!");
        Assert.True(SecurityCrypto.VerifyPassword("StrongP@ss123!", hash));
        Assert.False(SecurityCrypto.VerifyPassword("WrongPass", hash));

        var secret = SecurityCrypto.GenerateTotpSecret();
        var uri = SecurityCrypto.BuildOtpAuthUri("DXVault", "admin", secret);
        Assert.Contains("otpauth://totp/", uri);
        Assert.Contains(secret, uri);

        // Compute valid current 6-digit RFC 6238 TOTP matching secret
        var code = ComputeCurrentTotp(secret);
        Assert.True(SecurityCrypto.VerifyTotp(secret, code));
        Assert.False(SecurityCrypto.VerifyTotp(secret, "000000") && code != "000000");

        var svg = QrCodeSvg.GenerateSvg(uri);
        Assert.StartsWith("<svg", svg);
        Assert.Contains("</svg>", svg);
    }

    [Fact]
    public void VaultDatabase_TargetsEncryptPasswordAndPersistMultiDriverTypes()
    {
        var db = CreateTempDb();
        foreach (var drv in new[] { "vmware", "proxmox", "azure", "aws", "kvm", "hyperv" })
        {
            var t = db.CreateTarget(new TargetCreateRequest(
                Name: $"target-{drv}",
                Endpoint: $"{drv}://10.1.2.3",
                Username: "svc-user",
                Password: $"secret-{drv}-!@#",
                InsecureTls: true,
                TargetType: drv));
            Assert.Equal(drv, t.TargetType);

            var secret = db.GetTargetSecret(t.Id);
            Assert.NotNull(secret);
            Assert.Equal($"secret-{drv}-!@#", secret!.PlainPassword);
        }

        Assert.Equal(6, db.ListTargets().Count);
    }

    [Fact]
    public void VaultDatabase_RbacUsersAndLastAdminDeletionGuardWork()
    {
        var db = CreateTempDb();
        var admin = db.CreateAppUser(new AppUserCreateRequest("rootadmin", "Pass1!", "Admin", EnableTotp: true), out var totp);
        Assert.Equal("Admin", admin.Role);
        Assert.True(admin.TotpEnabled);
        Assert.False(string.IsNullOrWhiteSpace(totp));

        var op = db.CreateAppUser(new AppUserCreateRequest("backupop", "Pass2!", "operator"), out _);
        var vw = db.CreateAppUser(new AppUserCreateRequest("auditor", "Pass3!", "readonly"), out _);
        Assert.Equal("Operator", op.Role);
        Assert.Equal("Viewer", vw.Role);

        // Deleting last remaining Admin must throw
        Assert.Throws<InvalidOperationException>(() => db.DeleteAppUser(admin.Id));

        // Deleting Operator & Viewer succeeds
        Assert.True(db.DeleteAppUser(op.Id));
        Assert.True(db.DeleteAppUser(vw.Id));
        Assert.Single(db.ListAppUsers());
    }

    [Fact]
    public void VaultDatabase_MailSettingsProtectPasswordAndSecurityEventsRaiseCallback()
    {
        var db = CreateTempDb();
        SecurityEventDto? captured = null;
        db.OnSecurityEvent += ev => captured = ev;

        var saved = db.SaveMailSettings(new MailSettingsUpdateRequest(
            Enabled: true,
            SmtpHost: "smtp.example.local",
            SmtpPort: 587,
            UseSsl: true,
            Username: "alerts@example.local",
            Password: "smtp-secret-password",
            FromEmail: "dxvault@example.local",
            ToEmails: "sec@example.local",
            NotifyOnBackupFail: true,
            NotifyOnSecurity: true));

        Assert.True(saved.HasPassword);
        Assert.Equal("smtp-secret-password", db.GetMailSettingsSecret().PlainPassword);

        // Updating without password preserves existing protected password
        var updated = db.SaveMailSettings(new MailSettingsUpdateRequest(
            Enabled: true,
            SmtpHost: "smtp2.example.local",
            SmtpPort: 465,
            UseSsl: true,
            Username: "alerts@example.local",
            Password: null,
            FromEmail: "dxvault@example.local",
            ToEmails: "sec@example.local"));
        Assert.True(updated.HasPassword);
        Assert.Equal("smtp-secret-password", db.GetMailSettingsSecret().PlainPassword);

        db.RecordSecurityEvent("CRITICAL", "RANSOMWARE_ENTROPY", "High entropy alert", "vm-01", "bkp-1");
        Assert.NotNull(captured);
        Assert.Equal("CRITICAL", captured!.Severity);
        Assert.Equal("vm-01", captured.VmName);
    }

    [Fact]
    public void PlatformHelper_ResolvesLinuxAndWindowsProxyAndFiltersVirtualMounts()
    {
        // Linux should ignore legacy .exe placeholder and resolve -linux binary cleanly
        var resolvedLin = PlatformHelper.ResolveProxyPath(
            "../proxy/bin/dxvault-proxy.exe",
            "/srv/dxvault/server",
            forceWindows: false,
            fileExists: p => p.Replace('\\', '/').EndsWith("/proxy/bin/dxvault-proxy-linux", StringComparison.Ordinal));
        Assert.EndsWith("dxvault-proxy-linux", resolvedLin.Replace('\\', '/'));

        // Explicit Linux override works directly
        var explicitLin = PlatformHelper.ResolveProxyPath(
            "/opt/dxvault/bin/dxvault-proxy",
            "/srv/dxvault/server",
            forceWindows: false,
            fileExists: p => p.Replace('\\', '/') == "/opt/dxvault/bin/dxvault-proxy");
        Assert.Equal("/opt/dxvault/bin/dxvault-proxy", explicitLin.Replace('\\', '/'));

        // Virtual Linux mounts filtered out, real data mounts preserved
        Assert.False(PlatformHelper.ShouldIncludeStorageDrive("/run/user/1000", "tmpfs", DriveType.Fixed, forceWindows: false));
        Assert.False(PlatformHelper.ShouldIncludeStorageDrive("/snap/core22/1", "squashfs", DriveType.Fixed, forceWindows: false));
        Assert.True(PlatformHelper.ShouldIncludeStorageDrive("/mnt/backups", "ext4", DriveType.Fixed, forceWindows: false));

        Assert.Equal("/var/lib/dxvault/repo", PlatformHelper.SuggestRepoPath("/", forceWindows: false));
        Assert.Equal("/mnt/backups/dxvault-repo", PlatformHelper.SuggestRepoPath("/mnt/backups", forceWindows: false));

        var linAgent = PlatformHelper.ResolveAgentBinaryPath(
            "linux", "/srv/dxvault/server",
            fileExists: p => p.Replace('\\', '/').EndsWith("/proxy/bin/dxvault-agent-linux", StringComparison.Ordinal));
        Assert.EndsWith("dxvault-agent-linux", linAgent.Replace('\\', '/'));

        var winAgent = PlatformHelper.ResolveAgentBinaryPath(
            "windows", "/srv/dxvault/server",
            fileExists: p => p.Replace('\\', '/').EndsWith("/proxy/bin/dxvault-agent.exe", StringComparison.Ordinal));
        Assert.EndsWith("dxvault-agent.exe", winAgent.Replace('\\', '/'));
    }

    [Fact]
    public void LoginRateLimiter_BlocksAfterMaxFailuresAndResetsAfterWindowOrSuccess()
    {
        var now = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);
        var limiter = new LoginRateLimiter(
            maxFailures: 3,
            window: TimeSpan.FromMinutes(5),
            lockoutDuration: TimeSpan.FromMinutes(5),
            utcNow: () => now);

        Assert.True(limiter.CheckAllowed("10.0.0.1|admin", out _));
        Assert.False(limiter.RecordFailure("10.0.0.1|admin"));
        Assert.False(limiter.RecordFailure("10.0.0.1|admin"));
        // 3rd failure triggers lockout
        Assert.True(limiter.RecordFailure("10.0.0.1|admin"));
        Assert.False(limiter.CheckAllowed("10.0.0.1|admin", out var retry));
        Assert.True(retry > TimeSpan.FromMinutes(4));

        // After lockout window expires, access is restored
        now = now.AddMinutes(6);
        Assert.True(limiter.CheckAllowed("10.0.0.1|admin", out _));

        // RecordSuccess clears accumulated failures
        Assert.False(limiter.RecordFailure("10.0.0.2|admin"));
        limiter.RecordSuccess("10.0.0.2|admin");
        Assert.False(limiter.RecordFailure("10.0.0.2|admin"));
    }

    [Fact]
    public async Task RepositoryLockService_SerializesConcurrentWritersOnSamePath()
    {
        var svc = new RepositoryLockService();
        int active = 0, maxObserved = 0;

        var tasks = Enumerable.Range(0, 6).Select(async _ =>
        {
            await using var _lock = await svc.AcquireAsync(Path.Combine(_tempDir, "repo-1"));
            var cur = Interlocked.Increment(ref active);
            if (cur > maxObserved) maxObserved = cur;
            await Task.Delay(25);
            Interlocked.Decrement(ref active);
        });

        await Task.WhenAll(tasks);
        Assert.Equal(1, maxObserved);
    }

    [Fact]
    public void VaultDatabase_TracksRestoreJobLifecycle()
    {
        var db = CreateTempDb();
        var job = db.CreateRestoreJob("tgt-1", "esxi05.mgmt", "Win10-restored", "repo-1", "Repo-backup", "20261203T084631Z-2b249696");
        Assert.Equal("Running", job.Status);
        Assert.Equal("restore", job.BackupType);
        Assert.Equal("20261203T084631Z-2b249696", job.BackupId);

        db.UpdateBackupJobProgress(job.Id, 1024 * 1024 * 512, 1024L * 1024 * 1024, 50.0, 42.5);
        var mid = db.GetBackupJob(job.Id)!;
        Assert.Equal(50.0, mid.ProgressPercent);
        Assert.Equal(42.5, mid.SpeedMbS);

        db.CompleteRestoreJobSuccess(job.Id, new DirectRestoreResult("vm-99", "Win10-restored", "ds1", 1, false), 1024L * 1024 * 1024, "Uploading...\nDone");
        var done = db.GetBackupJob(job.Id)!;
        Assert.Equal("Succeeded", done.Status);
        Assert.Equal("vm-99", done.VmMoRef);
        Assert.Equal(100.0, done.ProgressPercent);
        Assert.Equal("Uploading...\nDone", done.LogOutput);
    }

    [Fact]
    public void VaultDatabase_CreatesAndUpdatesSchedule()
    {
        var db = CreateTempDb();
        var repo = db.CreateRepository("Repo1", Path.Combine(_tempDir, "repo"), "secret");
        var target = db.CreateTarget(new TargetCreateRequest("esxi03", "10.30.11.12", "root", "pw"));
        db.SaveTargetSyncSuccess(target.Id, new ProxyInventoryReport(
            "HostAgent", "7.0", "ESXi",
            new ProxyDriverCapabilities(true, true, ["nbd"]),
            [],
            [new ProxyVmInfo("vm-5", "Win10", null, null, "poweredOn", true, false, null, 0, 0, 0, [])]));

        var created = db.CreateSchedule(new ScheduleCreateRequest(
            Name: "Test Backup",
            TargetId: target.Id,
            VmMoRef: "vm-5",
            RepositoryId: repo.Id,
            Mode: "cbt",
            ScheduleType: "interval",
            IntervalHours: 1,
            KeepLast: 7));
        Assert.Equal("Test Backup", created.Name);
        Assert.Equal(1, created.IntervalHours);

        var updated = db.UpdateSchedule(created.Id, new ScheduleCreateRequest(
            Name: "Daily Nightly",
            TargetId: target.Id,
            VmMoRef: "vm-5",
            RepositoryId: repo.Id,
            Mode: "full",
            ScheduleType: "daily",
            IntervalHours: 24,
            RunTimeLocal: "03:30",
            KeepLast: 5,
            KeepDaily: 14,
            KeepWeekly: 4,
            KeepMonthly: 12,
            Enabled: false,
            AutoCloudSync: true));

        Assert.NotNull(updated);
        Assert.Equal("Daily Nightly", updated!.Name);
        Assert.Equal("full", updated.Mode);
        Assert.Equal("daily", updated.ScheduleType);
        Assert.Equal("03:30", updated.RunTimeLocal);
        Assert.Equal(5, updated.KeepLast);
        Assert.Equal(14, updated.KeepDaily);
        Assert.False(updated.Enabled);
        Assert.True(updated.AutoCloudSync);
        Assert.Null(db.UpdateSchedule("non-existent", new ScheduleCreateRequest("x", target.Id, "vm-5", repo.Id)));
    }

    private static string ComputeCurrentTotp(string base32)
    {
        const string alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var clean = base32.Trim().TrimEnd('=').ToUpperInvariant();
        var bytes = new List<byte>();
        int buf = 0, bits = 0;
        foreach (var c in clean)
        {
            var idx = alpha.IndexOf(c);
            if (idx < 0) continue;
            buf = (buf << 5) | idx;
            bits += 5;
            if (bits >= 8)
            {
                bytes.Add((byte)((buf >> (bits - 8)) & 0xff));
                bits -= 8;
            }
        }
        long step = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        Span<byte> counter = stackalloc byte[8];
        for (int i = 7; i >= 0; i--) { counter[i] = (byte)(step & 0xff); step >>= 8; }
        using var hmac = new HMACSHA1(bytes.ToArray());
        var hash = hmac.ComputeHash(counter.ToArray());
        int off = hash[^1] & 0x0f;
        int bin = ((hash[off] & 0x7f) << 24) | ((hash[off + 1] & 0xff) << 16) | ((hash[off + 2] & 0xff) << 8) | (hash[off + 3] & 0xff);
        return (bin % 1_000_000).ToString("D6");
    }

    private sealed class TestHostEnv : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "DXVault.Server.Tests";
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
