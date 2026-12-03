using DXVault.Server.Services;
using Xunit;

namespace DXVault.Server.Tests;

public sealed class SanWindowsTests
{
    private const string Sample = """
    [
      {"Number":0,"FriendlyName":"SAMSUNG NVMe","UniqueId":"eui.0025","BusType":"NVMe","Size":1024209543168,"PartitionStyle":"GPT","PartitionCount":5,
       "IsBoot":true,"IsSystem":true,"IsOffline":false,"IsReadOnly":false,"GptTypes":["{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"],"MbrTypes":[],"FileSystems":["NTFS"],"AccessPaths":["C:\\"]},
      {"Number":2,"FriendlyName":"PURE FlashArray Multi-Path Disk Device","UniqueId":"624A9370ABCDEF01","BusType":"Fibre Channel","Size":2199023255552,"PartitionStyle":"RAW","PartitionCount":0,
       "IsBoot":false,"IsSystem":false,"IsOffline":true,"IsReadOnly":false,"GptTypes":[],"MbrTypes":[],"FileSystems":[],"AccessPaths":[]},
      {"Number":3,"FriendlyName":"VMFS LUN","UniqueId":"600A0B80001","BusType":"Fibre Channel","Size":4398046511104,"PartitionStyle":"GPT","PartitionCount":1,
       "IsBoot":false,"IsSystem":false,"IsOffline":true,"IsReadOnly":false,"GptTypes":["{aa31e02a-400f-11db-9590-000c2911d1b8}"],"MbrTypes":[],"FileSystems":[],"AccessPaths":[]},
      {"Number":4,"FriendlyName":"Old repo","UniqueId":"600A0B80002","BusType":"iSCSI","Size":1099511627776,"PartitionStyle":"GPT","PartitionCount":2,
       "IsBoot":false,"IsSystem":false,"IsOffline":true,"IsReadOnly":false,"GptTypes":["{e3c9e316-0b5c-4db8-817d-f92df00215ae}","{ebd0a0a2-b9e5-4433-87c0-68b6b72699c7}"],"MbrTypes":[],"FileSystems":[],"AccessPaths":[]},
      {"Number":5,"FriendlyName":"Mounted repo","UniqueId":"600A0B80003","BusType":"iSCSI","Size":1099511627776,"PartitionStyle":"GPT","PartitionCount":2,
       "IsBoot":false,"IsSystem":false,"IsOffline":false,"IsReadOnly":false,"GptTypes":[],"MbrTypes":[],"FileSystems":["ReFS"],"AccessPaths":["C:\\DXVault\\SAN\\repo-abc123\\"]}
    ]
    """;

    [Fact]
    public void Parses_disks_with_same_safety_flags_as_linux()
    {
        var luns = SanStorageService.ParseWindowsDiskJson(Sample);
        Assert.Equal(5, luns.Count);

        var os = luns[0];
        Assert.True(os.IsOsDisk);
        Assert.False(os.CanMountOrFormat);

        var raw = luns[1];
        Assert.Equal(@"\\.\PHYSICALDRIVE2", raw.DevicePath);
        Assert.Equal("fc", raw.Transport);
        Assert.True(raw.IsMultipath);
        Assert.Null(raw.FsType);                 // empty → format offered
        Assert.True(raw.CanMountOrFormat);
        Assert.Equal("624A9370ABCDEF01", raw.Wwn);

        var vmfs = luns[2];
        Assert.True(vmfs.IsVmfs);
        Assert.False(vmfs.CanMountOrFormat);

        var offline = luns[3];
        Assert.NotNull(offline.FsType);          // has partitions → never treated as empty
        Assert.StartsWith("naməlum", offline.FsType);
        Assert.True(offline.CanMountOrFormat);   // mount-existing only

        var mounted = luns[4];
        Assert.True(mounted.IsMounted);
        Assert.Equal("ReFS", mounted.FsType);
        Assert.False(mounted.CanMountOrFormat);
    }

    [Theory]
    [InlineData(@"\\.\PHYSICALDRIVE2", true)]
    [InlineData(@"\\.\physicaldrive12", true)]
    [InlineData(@"\\.\PHYSICALDRIVE", false)]
    [InlineData(@"C:\", false)]
    [InlineData(@"\\.\PHYSICALDRIVE2; Format-Volume", false)]
    [InlineData("/dev/sdb", false)]
    public void Windows_device_path_is_strict(string path, bool ok) =>
        Assert.Equal(ok, SanStorageService.IsAllowedWindowsDevicePath(path));

    [Fact]
    public void Device_path_validation_accepts_both_platforms()
    {
        Assert.True(SanStorageService.IsAllowedDevicePath("/dev/mapper/mpatha"));
        Assert.True(SanStorageService.IsAllowedDevicePath(@"\\.\PHYSICALDRIVE3"));
        Assert.Equal(3, SanStorageService.ParseWindowsDiskNumber(@"\\.\PHYSICALDRIVE3"));
    }

    [Fact]
    public void Wwn_and_label_formatting()
    {
        Assert.Equal("0x2100001b32a0b1c2", SanStorageService.FormatWwn("2100001B32A0B1C2"));
        Assert.Equal("iqn.1991-05.com.microsoft:host", SanStorageService.FormatWwn("iqn.1991-05.com.microsoft:host"));
        Assert.Equal("SAN-LUN1", SanStorageService.BuildVolumeLabel("SAN-LUN1 '; rm"[..8]));
        Assert.Equal("DXVault", SanStorageService.BuildVolumeLabel("$$$"));
        Assert.Equal(32, SanStorageService.BuildVolumeLabel(new string('a', 50)).Length);
    }

    [Fact]
    public void Default_iqn_follows_microsoft_format() =>
        Assert.Equal("iqn.1991-05.com.microsoft:backup01.corp.local", SanStorageService.DefaultMicrosoftIqn("BACKUP01.corp.local."));

    [Fact]
    public void Windows_mount_path_is_under_system_drive()
    {
        var p = SanStorageService.BuildWindowsSanMountPath("Prod LUN!", "abcdef123456");
        Assert.EndsWith(@"DXVault\SAN\prod-lun-abcdef", p);
    }
}
