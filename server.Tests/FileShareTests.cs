using System.Text.Json;
using DXVault.Server.Models;
using DXVault.Server.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace DXVault.Server.Tests;

public sealed class FileShareTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "dxvault-fs-" + Guid.NewGuid().ToString("N"));

    public FileShareTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* ignore */ }
    }

    private VaultDatabase Db()
    {
        var cfg = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["DXVault:DataDirectory"] = _dir })
            .Build();
        return new VaultDatabase(cfg, new Env { ContentRootPath = _dir }, new EphemeralDataProtectionProvider());
    }

    [Fact]
    public void Share_crud_and_schedule_use_share_manifest_key()
    {
        var db = Db();
        var agent = db.CreateGuestAgent(new GuestAgentCreateRequest("FS01", "https://10.0.0.5:8444", "tok"));
        var repoPath = Path.Combine(_dir, "repo");
        var repo = db.CreateRepository("Main", repoPath, "pass-1234567890");

        var share = db.CreateFileShare(new FileShareCreateRequest("FS01-Finance", agent.Id, @"D:\Shares\Finance", "*.docx, *.xlsx", "~$*;*.tmp\n*.tmp"));
        Assert.Equal("*.docx\n*.xlsx", share.Include);
        Assert.Equal("~$*\n*.tmp", share.Exclude); // de-duplicated, one per line
        Assert.Equal("FS01", share.AgentName);
        Assert.Equal("fs-" + share.Id, share.ManifestKey);

        var sched = db.CreateSchedule(new ScheduleCreateRequest(
            Name: "File Share: Finance", TargetId: agent.Id, VmMoRef: null, RepositoryId: repo.Id,
            Mode: "fileshare", SourceKind: "agent", SourcePath: share.Id, KeepYearly: 3, KeepWithinDays: 60));
        Assert.Equal(60, db.GetScheduleById(sched.Id)!.KeepWithinDays);
        Assert.Equal(share.ManifestKey, sched.VmMoRef);
        Assert.Equal(3, sched.KeepYearly);
        Assert.Equal(3, db.ListSchedules().Single().KeepYearly);
        Assert.Equal("fileshare", sched.Mode);

        var other = db.CreateGuestAgent(new GuestAgentCreateRequest("FS02", "https://10.0.0.6:8444", "tok"));
        Assert.ThrowsAny<Exception>(() => db.CreateSchedule(new ScheduleCreateRequest(
            Name: "wrong", TargetId: other.Id, VmMoRef: null, RepositoryId: repo.Id,
            Mode: "fileshare", SourceKind: "agent", SourcePath: share.Id)));

        var upd = db.UpdateFileShare(share.Id, new FileShareCreateRequest("Finance", agent.Id, @"D:\Shares\Finance", null, "*.tmp", UseVss: false));
        Assert.NotNull(upd);
        Assert.Null(upd!.Include);
        Assert.False(upd.UseVss);

        Assert.True(db.DeleteFileShare(share.Id));
        Assert.Empty(db.ListFileShares());
    }

    [Fact]
    public void Smb_share_uses_nas_mount_as_agentless_source()
    {
        var db = Db();
        var repo = db.CreateRepository("Main", Path.Combine(_dir, "repo"), "pass-1234567890");
        var mountPath = Path.Combine(_dir, "mnt", "fs01");
        var nas = db.CreateNasMount(new NasMountCreateRequest("FS01", "smb", "10.0.0.5", "milla", "u", "p"), mountPath, "m1");

        var src = db.GetGuestAgentSecret("nas:" + nas.Id);
        Assert.NotNull(src);
        Assert.Equal(mountPath, src!.LocalRoot);
        Assert.Equal("SMB: FS01", src.Name);
        Assert.Null(db.GetGuestAgentSecret("nas:missing"));

        var share = db.CreateFileShare(new FileShareCreateRequest("FS01-milla", "nas:" + nas.Id, Path.Combine(mountPath, "milla"), UseVss: false));
        Assert.True(share.IsSmb);
        Assert.Equal("SMB: FS01", share.AgentName);

        var sched = db.CreateSchedule(new ScheduleCreateRequest(
            Name: "File Share: milla", TargetId: "nas:" + nas.Id, VmMoRef: null, RepositoryId: repo.Id,
            Mode: "fileshare", SourceKind: "agent", SourcePath: share.Id, ScheduleType: "interval", IntervalHours: 1));
        Assert.Equal(share.ManifestKey, sched.VmMoRef);
        Assert.Equal("nas:" + nas.Id, sched.TargetId);

        // A NAS mount cannot be used for non-file-share agent plans.
        Assert.ThrowsAny<Exception>(() => db.CreateSchedule(new ScheduleCreateRequest(
            Name: "bad", TargetId: "nas:" + nas.Id, VmMoRef: null, RepositoryId: repo.Id,
            Mode: "path", SourceKind: "agent", SourcePath: "/x")));
    }

    [Theory]
    [InlineData("files", "keepboth", false, false, false)]
    [InlineData("files", "overwrite", false, false, true)]
    [InlineData("share", "skip", false, false, false)]
    [InlineData("rollback", "overwrite", false, false, true)]
    [InlineData("rollback", "overwrite", true, true, false)] // dry run never needs confirmation
    [InlineData("rollback", "overwrite", true, false, true)]
    public void Destructive_restores_need_confirmation(string mode, string conflict, bool deleteNew, bool dryRun, bool destructive) =>
        Assert.Equal(destructive, FileShareService.IsDestructive(new FileShareRestoreRequest("r", "b", mode, ["a"], Conflict: conflict, DeleteNew: deleteNew, DryRun: dryRun)));

    [Fact]
    public void Restore_validation()
    {
        Assert.Null(FileShareService.Validate(new FileShareRestoreRequest("r", "b", "files", ["Finance/a.xlsx"])));
        Assert.NotNull(FileShareService.Validate(new FileShareRestoreRequest("r", "b", "files", [])));
        Assert.NotNull(FileShareService.Validate(new FileShareRestoreRequest("r", "b", "nuke")));
        Assert.NotNull(FileShareService.Validate(new FileShareRestoreRequest("r", "b", "share", Conflict: "merge")));
        Assert.NotNull(FileShareService.Validate(new FileShareRestoreRequest("r", "b", "share", DeleteNew: true)));
        Assert.NotNull(FileShareService.Validate(new FileShareRestoreRequest("r", "b", "rollback", Root: @"E:\x")));
        Assert.Null(FileShareService.Validate(new FileShareRestoreRequest("r", "b", "rollback", DeleteNew: true)));
    }

    [Fact]
    public void Restore_summary_reads_proxy_report()
    {
        using var doc = JsonDocument.Parse("""
            {"mode":"rollback","restore_bytes":10,"unchanged_files":7,
             "report":{"written":3,"renamed":0,"skipped":1,"dirs":2,"bytes":1234,"errors":["x: denied"]},
             "prune":{"moved":2,"moved_to":"D:\\S\\.dxvault-rollback-1","errors":null}}
            """);
        var (summary, bytes) = FileShareService.Summarize(doc.RootElement);
        Assert.Equal(1234, bytes);
        Assert.Contains("Yazıldı: 3", summary);
        Assert.Contains("XƏTA: x: denied", summary);
        Assert.Contains("karantinə köçürüldü: 2", summary);
        Assert.Contains("Dəyişməyən (toxunulmadı): 7", summary);
    }

    private sealed class Env : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "DXVault.Server.Tests";
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
