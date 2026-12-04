using DXVault.Server.Models;
using DXVault.Server.Services;
using Xunit;

namespace DXVault.Server.Tests;

public sealed class SanIscsiTests
{
    [Theory]
    [InlineData("10.30.1.50", true)]
    [InlineData("san01.corp.local", true)]
    [InlineData("10.0.0.1; rm -rf /", false)]
    [InlineData("-p", false)]
    [InlineData("", false)]
    public void Portal_validation(string portal, bool ok) => Assert.Equal(ok, SanStorageService.IsValidPortal(portal));

    [Theory]
    [InlineData("iqn.2005-10.org.freenas.ctl:backup", true)]
    [InlineData("iqn.1992-04.com.emc:cx.apm00123", true)]
    [InlineData("naa.6001405abcdef0123456789abcdef012", true)]
    [InlineData("iqn.2005-10.org.x:a b", false)]
    [InlineData("--login", false)]
    public void Target_validation(string t, bool ok) => Assert.Equal(ok, SanStorageService.IsValidTargetIqn(t));

    [Fact]
    public void Chap_rules()
    {
        Assert.Null(SanStorageService.ValidateIscsiRequest(new IscsiConnectRequest("10.0.0.5", 3260, null, null, null)));
        Assert.NotNull(SanStorageService.ValidateIscsiRequest(new IscsiConnectRequest("10.0.0.5", 3260, null, "user", null)));
        Assert.NotNull(SanStorageService.ValidateIscsiRequest(new IscsiConnectRequest("10.0.0.5", 3260, null, "user", "short")));
        Assert.Null(SanStorageService.ValidateIscsiRequest(new IscsiConnectRequest("10.0.0.5", null, null, "user", "123456789012")));
        Assert.NotNull(SanStorageService.ValidateIscsiRequest(new IscsiConnectRequest("10.0.0.5", 70000, null, null, null)));
    }

    [Fact]
    public void Parses_linux_output()
    {
        var d = SanStorageService.ParseLinuxDiscovery("10.0.0.5:3260,1 iqn.2005-10.org.freenas.ctl:backup\n10.0.0.6:3260,1 iqn.2005-10.org.freenas.ctl:backup\n");
        Assert.Single(d);
        var s = SanStorageService.ParseLinuxIscsiSessions("tcp: [1] 10.0.0.5:3260,1 iqn.2005-10.org.freenas.ctl:backup (non-flash)\n");
        Assert.Equal("10.0.0.5:3260", s[0].Portal);
        Assert.Equal("iqn.2005-10.org.freenas.ctl:backup", s[0].TargetIqn);
    }

    [Fact]
    public void Parses_windows_json_single_and_array()
    {
        Assert.Single(SanStorageService.ParseWindowsIscsiJson("""{"TargetNodeAddress":"iqn.1991-05.com.microsoft:t1","Portal":"10.0.0.5:3260","IsConnected":true,"IsPersistent":true}"""));
        Assert.Empty(SanStorageService.ParseWindowsIscsiJson("[]"));
    }
}
