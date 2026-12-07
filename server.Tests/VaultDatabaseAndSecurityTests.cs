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

    [Fact]
    public void QrCodeSvg_GeneratesValidIsoFormatBitsAndQuietZone()
    {
        var secret = SecurityCrypto.GenerateTotpSecret();
        var uri = SecurityCrypto.BuildOtpAuthUri("DXVault", "admin", secret);
        var svg = QrCodeSvg.GenerateSvg(uri);

        var vbPrefix = "viewBox=\"0 0 ";
        var vbStart = svg.IndexOf(vbPrefix, StringComparison.Ordinal);
        Assert.True(vbStart >= 0);
        var vbRest = svg[(vbStart + vbPrefix.Length)..];
        var totalDim = int.Parse(vbRest.Split(' ')[0]);
        const int quietZone = 4;
        var size = totalDim - quietZone * 2;
        Assert.True(size >= 29 && (size - 17) % 4 == 0);

        var grid = new bool[totalDim, totalDim];
        var dPrefix = " d=\"";
        var dStart = svg.IndexOf(dPrefix, StringComparison.Ordinal) + dPrefix.Length;
        var dEnd = svg.IndexOf("\"/>", dStart, StringComparison.Ordinal);
        var path = svg[dStart..dEnd];
        foreach (var token in path.Split('M', StringSplitOptions.RemoveEmptyEntries))
        {
            var coords = token.Replace("h1v1h-1z", "").Split(',');
            int x = int.Parse(coords[0]);
            int y = int.Parse(coords[1]);
            Assert.InRange(x, quietZone, totalDim - quietZone - 1);
            Assert.InRange(y, quietZone, totalDim - quietZone - 1);
            grid[y, x] = true;
        }

        bool Mod(int x, int y) => grid[y + quietZone, x + quietZone];

        // Read Copy 1 format bits (0..14)
        int copy1 = 0;
        for (int i = 0; i <= 5; i++) if (Mod(8, i)) copy1 |= 1 << i;
        if (Mod(8, 7)) copy1 |= 1 << 6;
        if (Mod(8, 8)) copy1 |= 1 << 7;
        if (Mod(7, 8)) copy1 |= 1 << 8;
        for (int i = 9; i < 15; i++) if (Mod(14 - i, 8)) copy1 |= 1 << i;

        // Read Copy 2 format bits (0..14) and dark module
        int copy2 = 0;
        for (int i = 0; i < 8; i++) if (Mod(size - 1 - i, 8)) copy2 |= 1 << i;
        for (int i = 8; i < 15; i++) if (Mod(8, size - 15 + i)) copy2 |= 1 << i;
        Assert.True(Mod(8, size - 8));

        Assert.Equal(copy1, copy2);

        // Unmask format info (XOR 0x5412) and verify BCH(15, 5) remainder == 0 and EC Level == L (01)
        int unmasked = copy1 ^ 0x5412;
        int ecLevel = (unmasked >> 13) & 0b11;
        Assert.Equal(0b01, ecLevel);
        int rem = unmasked;
        for (int bit = 14; bit >= 10; bit--)
        {
            if (((rem >> bit) & 1) != 0)
                rem ^= 0x537 << (bit - 10);
        }
        Assert.Equal(0, rem);
    }

    [Fact]
    public void VaultDatabase_CdpScheduleComputesSecondsRpoAndPersistsTransport()
    {
        var anchor = new DateTime(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc);
        Assert.Equal(anchor.AddSeconds(15), VaultDatabase.ComputeNextRunUtc("cdp", 1, "02:00", anchor, 5));
        Assert.Equal(anchor.AddSeconds(30), VaultDatabase.ComputeNextRunUtc("cdp", 1, "02:00", anchor, 30));
        Assert.Equal(anchor.AddSeconds(3600), VaultDatabase.ComputeNextRunUtc("cdp", 1, "02:00", anchor, 9999));

        var db = CreateTempDb();
        var agent = db.CreateGuestAgent(new GuestAgentCreateRequest("FS01", "https://10.0.0.10:8444", "tok", true));
        var repo = db.CreateRepository("Repo1", Path.Combine(_tempDir, "r1"), "Pass!1");

        var created = db.CreateSchedule(new ScheduleCreateRequest(
            Name: "FS01-CDP",
            TargetId: agent.Id,
            VmMoRef: null,
            RepositoryId: repo.Id,
            Mode: "system",
            Quiesce: false,
            ScheduleType: "cdp",
            IntervalHours: 1,
            RunTimeLocal: "02:00",
            KeepLast: 24,
            KeepDaily: 7,
            KeepWeekly: 4,
            KeepMonthly: 6,
            Enabled: true,
            SourceKind: "agent",
            SourcePath: null,
            UseSnapshot: true,
            AutoCloudSync: false,
            RpoSeconds: 30,
            Transport: "san"));

        Assert.Equal("cdp", created.ScheduleType);
        Assert.Equal(30, created.RpoSeconds);
        Assert.Equal("san", created.Transport);

        var loaded = db.GetScheduleById(created.Id)!;
        Assert.Equal("cdp", loaded.ScheduleType);
        Assert.Equal(30, loaded.RpoSeconds);
        Assert.Equal("san", loaded.Transport);
    }

    [Fact]
    public void NasMountService_FormatsSourcesSafelyAndPersistsInDatabase()
    {
        Assert.Equal("//10.30.1.50/Backups/SQL", NasMountService.FormatSmbLinuxSource("10.30.1.50", @"\Backups\SQL\"));
        Assert.Equal("10.30.1.50:/volume1/dxvault", NasMountService.FormatNfsSource("10.30.1.50", "volume1/dxvault"));
        Assert.Equal(@"\\10.30.1.50\Backups\SQL", NasMountService.FormatWindowsUncSource("10.30.1.50", "Backups/SQL"));

        Assert.Throws<InvalidOperationException>(() => NasMountService.ValidateSafeInput("Host", "10.0.0.1;rm -rf /", true));
        Assert.Throws<InvalidOperationException>(() => NasMountService.ValidateSafeInput("Share", "bad\nline", true));

        var mp = VaultDatabase.BuildNasMountPath("Synology NAS!", "abcdef123456", forceWindows: false);
        Assert.Equal("/mnt/dxvault-nas/synology-nas-abcdef", mp);

        var db = CreateTempDb();
        var created = db.CreateNasMount(
            new NasMountCreateRequest("Synology", "smb", "10.30.1.50", "Backups", "svc_backup", "Secret!1", "WORKGROUP"),
            "/mnt/dxvault-nas/synology-123456",
            "id-nas-1");
        db.SaveNasMountStatus(created.Id, "Mounted", 4_000_000_000_000, 2_500_000_000_000, null);

        var listed = db.ListNasMounts();
        Assert.Single(listed);
        Assert.Equal("Mounted", listed[0].Status);
        Assert.Equal(2_500_000_000_000, listed[0].FreeBytes);

        var secret = db.GetNasMountSecret(created.Id)!;
        Assert.Equal("Secret!1", secret.PlainPassword);
        Assert.True(db.DeleteNasMount(created.Id));
        Assert.Empty(db.ListNasMounts());
    }

    [Fact]
    public void SanStorageService_ParseLsblkJson_ProtectsVmfsAndOsDisks()
    {
        const string sampleLsblk = """
        {
          "blockdevices": [
            {
              "name": "sda", "kname": "sda", "path": "/dev/sda", "size": 107374182400,
              "fstype": null, "mountpoint": null, "model": "VMware Virtual disk", "wwn": null, "tran": "scsi", "type": "disk",
              "children": [
                { "name": "sda1", "path": "/dev/sda1", "fstype": "ext4", "mountpoint": "/", "type": "part" }
              ]
            },
            {
              "name": "sdd", "kname": "sdd", "path": "/dev/sdd", "size": 107374182400,
              "fstype": null, "mountpoint": null, "model": "SAN Boot", "wwn": "0x6000000000000099", "tran": "fc", "type": "disk",
              "children": [
                { "name": "sdd1", "path": "/dev/sdd1", "fstype": "ext4", "mountpoint": "/", "type": "part" }
              ]
            },
            {
              "name": "sdb", "kname": "sdb", "path": "/dev/sdb", "size": 2199023255552,
              "fstype": "VMFS_volume_member", "mountpoint": null, "model": "3PAR VV", "wwn": "0x60002ac00000000000000012", "tran": "fc", "type": "disk"
            },
            {
              "name": "mpatha", "kname": "dm-0", "path": "/dev/mapper/mpatha", "size": 4398046511104,
              "fstype": null, "mountpoint": null, "model": "Pure FlashArray", "wwn": "0x624a9370a1b2c3d4", "tran": "fc", "type": "mpath"
            }
          ]
        }
        """;

        var luns = SanStorageService.ParseLsblkJson(sampleLsblk);
        Assert.Equal(3, luns.Count);

        var osDisk = luns.Single(l => l.Name == "sdd");
        Assert.True(osDisk.IsOsDisk);
        Assert.False(osDisk.CanMountOrFormat);

        var vmfsLun = luns.Single(l => l.Name == "sdb");
        Assert.True(vmfsLun.IsVmfs);
        Assert.False(vmfsLun.CanMountOrFormat);

        var rawFc = luns.Single(l => l.Name == "mpatha");
        Assert.True(rawFc.IsMultipath);
        Assert.False(rawFc.IsVmfs);
        Assert.False(rawFc.IsOsDisk);
        Assert.True(rawFc.CanMountOrFormat);

        Assert.True(SanStorageService.IsAllowedDevicePath("/dev/mapper/mpatha"));
        Assert.False(SanStorageService.IsAllowedDevicePath("/dev/sda;rm -rf /"));
    }

    [Fact]
    public void Schedule_PersistsPeriodicFullSettings_AndEvaluatesLocalCutoffs()
    {
        var db = CreateTempDb();
        var repo = db.CreateRepository("MainRepo", Path.Combine(_tempDir, "repo"), "secret-pass-123");
        var target = db.CreateTarget(new TargetCreateRequest("vCenter", "https://vc.local", "admin", "pw", true));
        db.SaveTargetSyncSuccess(target.Id, new ProxyInventoryReport(
            "vCenter", "7.0", "vCenter",
            new ProxyDriverCapabilities(true, true, ["nbd"]),
            [],
            [new ProxyVmInfo("vm-42", "APP01", null, null, "poweredOn", true, false, "windows2019srv_64Guest", 4, 8192, 64, [])]));

        var sched = db.CreateSchedule(new ScheduleCreateRequest(
            Name: "Every4h+DailySynth",
            TargetId: target.Id,
            VmMoRef: "vm-42",
            RepositoryId: repo.Id,
            Mode: "cbt",
            ScheduleType: "interval",
            IntervalHours: 4,
            KeepLast: 3,
            KeepDaily: 7,
            KeepWeekly: 4,
            KeepMonthly: 6,
            PeriodicFullMode: "daily_synthetic",
            PeriodicFullTimeLocal: "20:00"
        ));

        Assert.Equal("daily_synthetic", sched.PeriodicFullMode);
        Assert.Equal("20:00", sched.PeriodicFullTimeLocal);
        Assert.Null(sched.LastFullUtc);

        // Evaluate daily cutoff at 20:00 UTC using deterministic UTC timezone
        var created = new DateTime(2026, 12, 7, 14, 0, 0, DateTimeKind.Utc);
        var s = sched with { CreatedUtc = created.ToString("O") };
        Assert.False(VaultDatabase.ShouldTriggerPeriodicFull(s, new DateTime(2026, 12, 7, 18, 0, 0, DateTimeKind.Utc), TimeZoneInfo.Utc));
        Assert.True(VaultDatabase.ShouldTriggerPeriodicFull(s, new DateTime(2026, 12, 7, 20, 5, 0, DateTimeKind.Utc), TimeZoneInfo.Utc));

        var fullRanAt = new DateTime(2026, 12, 7, 20, 6, 0, DateTimeKind.Utc);
        db.MarkScheduleFullExecuted(sched.Id, fullRanAt);
        var reloaded = db.GetScheduleById(sched.Id)!;
        Assert.NotNull(reloaded.LastFullUtc);

        Assert.False(VaultDatabase.ShouldTriggerPeriodicFull(reloaded, new DateTime(2026, 12, 7, 23, 59, 0, DateTimeKind.Utc), TimeZoneInfo.Utc));
        Assert.False(VaultDatabase.ShouldTriggerPeriodicFull(reloaded, new DateTime(2026, 12, 8, 19, 59, 0, DateTimeKind.Utc), TimeZoneInfo.Utc));
        Assert.True(VaultDatabase.ShouldTriggerPeriodicFull(reloaded, new DateTime(2026, 12, 8, 20, 1, 0, DateTimeKind.Utc), TimeZoneInfo.Utc));

        // Weekly cutoff (Sunday 20:00 UTC): 2026-12-06 is Sunday, 2026-12-13 is next Sunday
        var updated = db.UpdateSchedule(sched.Id, new ScheduleCreateRequest(
            Name: "Every4h+WeeklySynth",
            TargetId: target.Id,
            VmMoRef: "vm-42",
            RepositoryId: repo.Id,
            Mode: "cbt",
            ScheduleType: "interval",
            IntervalHours: 4,
            PeriodicFullMode: "weekly_synthetic",
            PeriodicFullTimeLocal: "20:00"
        ))!;
        Assert.Equal("weekly_synthetic", updated.PeriodicFullMode);
        Assert.NotNull(updated.LastFullUtc); // UpdateSchedule preserves last_full_utc

        Assert.False(VaultDatabase.ShouldTriggerPeriodicFull(updated, new DateTime(2026, 12, 11, 21, 0, 0, DateTimeKind.Utc), TimeZoneInfo.Utc));
        Assert.True(VaultDatabase.ShouldTriggerPeriodicFull(updated, new DateTime(2026, 12, 13, 20, 5, 0, DateTimeKind.Utc), TimeZoneInfo.Utc));
    }

    [Fact]
    public void ValidateScheduleRequest_RejectsIllogicalCombinations()
    {
        // Reject VM Full/SSH + PeriodicFull
        Assert.NotNull(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "BadFull", TargetId: "t1", VmMoRef: "vm-1", RepositoryId: "r1",
            Mode: "full", PeriodicFullMode: "daily_synthetic")));
        Assert.NotNull(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "BadSsh", TargetId: "t1", VmMoRef: "vm-1", RepositoryId: "r1",
            Mode: "ssh", PeriodicFullMode: "weekly_active")));

        // Reject Agent tar/path + PeriodicFull, and Agent raw + active CBT full
        Assert.NotNull(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "BadAgentTar", TargetId: "a1", VmMoRef: null, RepositoryId: "r1",
            SourceKind: "agent", Mode: "system", PeriodicFullMode: "daily_synthetic")));
        Assert.NotNull(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "BadAgentActive", TargetId: "a1", VmMoRef: null, RepositoryId: "r1",
            SourceKind: "agent", Mode: "system-raw", PeriodicFullMode: "daily_active")));

        // Reject zero retention across all buckets and invalid HH:mm
        Assert.NotNull(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "BadRet", TargetId: "t1", VmMoRef: "vm-1", RepositoryId: "r1",
            KeepLast: 0, KeepDaily: 0, KeepWeekly: 0, KeepMonthly: 0)));
        Assert.NotNull(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "BadTime", TargetId: "t1", VmMoRef: "vm-1", RepositoryId: "r1",
            Mode: "cbt", PeriodicFullMode: "daily_synthetic", PeriodicFullTimeLocal: "29:99")));

        // Valid combinations pass
        Assert.Null(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "GoodCBT", TargetId: "t1", VmMoRef: "vm-1", RepositoryId: "r1",
            Mode: "cbt", ScheduleType: "interval", IntervalHours: 4, PeriodicFullMode: "daily_synthetic", PeriodicFullTimeLocal: "20:00")));
        Assert.Null(VaultDatabase.ValidateScheduleRequest(new ScheduleCreateRequest(
            Name: "GoodAgentRaw", TargetId: "a1", VmMoRef: null, RepositoryId: "r1",
            SourceKind: "agent", Mode: "system-raw", PeriodicFullMode: "weekly_synthetic")));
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
