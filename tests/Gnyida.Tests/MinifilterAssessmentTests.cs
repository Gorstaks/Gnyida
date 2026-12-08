using System;
using System.Collections.Generic;
using System.Linq;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests;

public sealed class MinifilterAssessmentTests
{
    private const string Root = @"C:\Windows";

    private static MinifilterEntry Inbox(string name, string altitude) => new()
    {
        Name = name,
        Altitudes = new List<string> { altitude },
        ImagePath = Root + @"\System32\drivers\" + name + ".sys",
        Registered = true,
        Loaded = true,
        ImageExists = true,
        MicrosoftSigned = true,
        ValidlySigned = true,
    };

    private static List<MinifilterFinding> Assess(ISet<string>? baseline, params MinifilterEntry[] filters) =>
        MinifilterAssessment.Assess(filters, baseline, Root);

    [Fact]
    public void CleanInboxSetProducesNoFindings()
    {
        // The registered set observed on a clean Windows 11 install.
        var findings = Assess(null,
            Inbox("applockerfltr", "265000"), Inbox("bindflt", "409800"), Inbox("FileCrypt", "141100"),
            Inbox("FileInfo", "40500"), Inbox("Filetrace", "385000"), Inbox("FsDepends", "407000"),
            Inbox("luafv", "135000"), Inbox("MsSecFlt", "385600"), Inbox("npsvctrig", "46000"),
            Inbox("WIMMount", "180700"), Inbox("Wof", "40700"));
        Assert.Empty(findings);
    }

    [Fact]
    public void AltitudeCollisionFlagsBothFilters()
    {
        var evil = Inbox("EvilFlt", "328010");
        evil.MicrosoftSigned = false;
        var findings = Assess(null, Inbox("WdFilter", "328010"), evil);
        var collisions = findings.Where(f => f.Kind == "AltitudeCollision").Select(f => f.FilterName).ToList();
        Assert.Contains("WdFilter", collisions);
        Assert.Contains("EvilFlt", collisions);
    }

    [Fact]
    public void AltitudeCollisionComparesDecimalForms()
    {
        var findings = Assess(null, Inbox("FileInfo", "40500"), Inbox("Other", "40500.000"));
        Assert.Equal(2, findings.Count(f => f.Kind == "AltitudeCollision"));
    }

    [Fact]
    public void EditedInboxAltitudeIsReported()
    {
        var findings = Assess(null, Inbox("FileInfo", "328010"));
        Assert.Contains(findings, f => f.Kind == "InboxAltitudeChanged" && f.FilterName == "FileInfo");
    }

    [Fact]
    public void LoadedFilterWithoutRegistrationIsReported()
    {
        var hidden = new MinifilterEntry { Name = "ghost", Loaded = true, Registered = false };
        Assert.Contains(Assess(null, hidden), f => f.Kind == "LoadedWithoutRegistration");
    }

    [Fact]
    public void UnsignedImageIsReported()
    {
        var f = Inbox("vendorflt", "370000");
        f.MicrosoftSigned = false;
        f.ValidlySigned = false;
        Assert.Contains(Assess(null, f), x => x.Kind == "UnsignedImage");
    }

    [Fact]
    public void ThirdPartySignedFilterInDriverFolderIsNotReportedAtBaseline()
    {
        var f = Inbox("vendorflt", "370000");
        f.MicrosoftSigned = false;
        Assert.Empty(Assess(null, f));
    }

    [Fact]
    public void SignedFilterInUserFolderIsReported()
    {
        var f = Inbox("dropflt", "370000");
        f.MicrosoftSigned = false;
        f.ImagePath = @"C:\Users\bob\AppData\Local\Temp\dropflt.sys";
        Assert.Contains(Assess(null, f), x => x.Kind == "UserWritableImage");
    }

    [Fact]
    public void NewFilterIsReportedOnlyAfterBaseline()
    {
        var f = Inbox("newflt", "370001");
        Assert.DoesNotContain(Assess(null, f), x => x.Kind == "NewMinifilter");
        var baseline = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "FileInfo" };
        Assert.Contains(Assess(baseline, f), x => x.Kind == "NewMinifilter" && x.FilterName == "newflt");
    }

    [Fact]
    public void LoadedFilterWhoseImageWasDeletedIsReported()
    {
        var f = Inbox("gone", "370002");
        f.ImageExists = false;
        Assert.Contains(Assess(null, f), x => x.Kind == "LoadedImageMissing");
    }

    [Theory]
    [InlineData("fileinfo", null, @"C:\Windows\System32\drivers\fileinfo.sys")]
    [InlineData("x", @"\SystemRoot\system32\drivers\x.sys", @"C:\Windows\system32\drivers\x.sys")]
    [InlineData("x", @"system32\drivers\x.sys", @"C:\Windows\system32\drivers\x.sys")]
    [InlineData("x", @"\??\C:\Users\a\x.sys", @"C:\Users\a\x.sys")]
    [InlineData("x", @"%SystemRoot%\x.sys", @"C:\Windows\x.sys")]
    [InlineData("x", @"\Device\HarddiskVolume3\x.sys", null)]
    public void ResolvesServiceImagePaths(string service, string? imagePath, string? expected)
    {
        Assert.Equal(expected, MinifilterAssessment.ResolveImagePath(service, imagePath, Root));
    }

    [Theory]
    [InlineData(@"C:\Windows\System32\drivers\a.sys", MinifilterAssessment.ImageLocation.DriverFolder)]
    [InlineData(@"C:\Windows\System32\DriverStore\FileRepository\x.inf_amd64_1\a.sys", MinifilterAssessment.ImageLocation.DriverStore)]
    [InlineData(@"C:\Program Files\Vendor\a.sys", MinifilterAssessment.ImageLocation.ProgramFiles)]
    [InlineData(@"C:\ProgramData\x\a.sys", MinifilterAssessment.ImageLocation.UserWritable)]
    [InlineData(@"C:\Windows\System32\driversX\a.sys", MinifilterAssessment.ImageLocation.Other)]
    public void ClassifiesImageLocations(string path, MinifilterAssessment.ImageLocation expected)
    {
        Assert.Equal(expected, MinifilterAssessment.ClassifyLocation(path, Root));
    }
}
