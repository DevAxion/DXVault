using DXVault.Server.Services;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace DXVault.Server.Tests;

public sealed class ActiveJobGuardTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "dxvault-aj-" + Guid.NewGuid().ToString("N"));

    public ActiveJobGuardTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* ignore */ }
    }

    [Fact]
    public void Running_or_paused_job_blocks_same_source_only()
    {
        var cfg = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["DXVault:DataDirectory"] = _dir })
            .Build();
        var db = new VaultDatabase(cfg, new Env { ContentRootPath = _dir }, new EphemeralDataProtectionProvider());

        var job = db.CreateBackupJob("agent:a1", "Agent: FS01", @"F:\fs\milla", "FS01", "r1", "Repo", "agent-tar");
        Assert.Equal(job.Id, db.GetActiveBackupJob("agent:a1", @"F:\fs\milla")?.Id);
        Assert.Null(db.GetActiveBackupJob("agent:a1", @"F:\fs\other"));
        Assert.Null(db.GetActiveBackupJob("agent:a2", @"F:\fs\milla"));

        db.UpdateBackupJobStatus(job.Id, "Paused");
        Assert.NotNull(db.GetActiveBackupJob("agent:a1", @"F:\fs\milla"));
        db.UpdateBackupJobStatus(job.Id, "Succeeded");
        Assert.Null(db.GetActiveBackupJob("agent:a1", @"F:\fs\milla"));
    }

    private sealed class Env : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Development;
        public string ApplicationName { get; set; } = "DXVault.Server.Tests";
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
