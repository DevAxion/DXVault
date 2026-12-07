using DXVault.Server.Services;
using Xunit;

namespace DXVault.Server.Tests;

public sealed class MaintenanceTests
{
    [Theory]
    [InlineData(50, null)]
    [InlineData(79.9, null)]
    [InlineData(80, "WARN")]
    [InlineData(89.99, "WARN")]
    [InlineData(90, "CRITICAL")]
    [InlineData(100, "CRITICAL")]
    public void Fill_levels(double pct, string? level) => Assert.Equal(level, MaintenanceService.FillLevel(pct));

    [Theory]
    [InlineData("auto", "cbt", true)]
    [InlineData("vmware", "full", true)]
    [InlineData("azure", "cbt", true)]
    [InlineData("proxmox", "cbt", false)]
    [InlineData("hyperv", "cbt", false)]
    [InlineData("auto", "ssh", false)]
    public void Snapshot_cleanup_only_for_vsphere(string type, string mode, bool ok) =>
        Assert.Equal(ok, MaintenanceService.SupportsSnapshotCleanup(new TargetSecretRecord("t", "n", "e", "u", "p", false, null, type), mode));

    [Fact]
    public void Volume_probe_handles_missing_and_existing_paths()
    {
        var tmp = Path.GetTempPath();
        var probe = VolumeSpace.Probe(Path.Combine(tmp, "dxv-does-not-exist", "repo"));
        Assert.NotNull(probe);                 // walks up to the existing temp dir
        Assert.True(probe!.Value.Total > 0);
        Assert.Null(VolumeSpace.Probe(""));
    }

    [Fact]
    public void System_endpoints_are_admin_only()
    {
        Assert.True(AccessPolicy.RequiresAdmin("/api/system/db-backup", "POST"));
    }
}
