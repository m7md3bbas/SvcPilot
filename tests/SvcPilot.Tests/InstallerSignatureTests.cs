using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class InstallerSignatureTests
{
    private const string PinnedSha1 = "AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12";
    private static readonly string PinnedSha256 = new('C', 64);

    private static InstallerSignatureResult Signed(bool trusted = true, string sha1 = PinnedSha1) => new()
    {
        IsSigned = true,
        IsTrusted = trusted,
        SignerSubject = "CN=Publisher",
        ThumbprintSha1 = sha1,
        ThumbprintSha256 = PinnedSha256,
        Message = trusted ? "Valid signature." : "Not trusted."
    };

    [Fact]
    public void EvaluatePolicy_NoPolicy_AllowsUnsignedInstaller()
    {
        var (allowed, _) = InstallerSignatureVerifier.EvaluatePolicy(
            InstallerSignatureResult.Unsigned("unsigned"), new UpdateCheckConfig());
        Assert.True(allowed);
    }

    [Fact]
    public void EvaluatePolicy_PinnedPublisher_RefusesUnsigned()
    {
        var policy = new UpdateCheckConfig { TrustedPublisherThumbprints = { PinnedSha1 } };
        var (allowed, msg) = InstallerSignatureVerifier.EvaluatePolicy(InstallerSignatureResult.Unsigned("unsigned"), policy);
        Assert.False(allowed);
        Assert.Contains("not signed", msg);
    }

    [Fact]
    public void EvaluatePolicy_PinnedPublisher_RefusesUntrustedSignature()
    {
        var policy = new UpdateCheckConfig { TrustedPublisherThumbprints = { PinnedSha1 } };
        Assert.False(InstallerSignatureVerifier.EvaluatePolicy(Signed(trusted: false), policy).Allowed);
    }

    [Fact]
    public void EvaluatePolicy_PinnedPublisher_RefusesOtherSigner()
    {
        var policy = new UpdateCheckConfig { TrustedPublisherThumbprints = { PinnedSha1 } };
        var (allowed, msg) = InstallerSignatureVerifier.EvaluatePolicy(Signed(sha1: new string('F', 40)), policy);
        Assert.False(allowed);
        Assert.Contains("not a trusted publisher", msg);
    }

    [Theory]
    [InlineData("ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12")]
    [InlineData("AB 12 CD 34 EF 56 AB 12 CD 34 EF 56 AB 12 CD 34 EF 56 AB 12")]
    [InlineData("AB:12:CD:34:EF:56:AB:12:CD:34:EF:56:AB:12:CD:34:EF:56:AB:12")]
    [InlineData("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")]
    public void EvaluatePolicy_MatchingPin_AllowsSha1OrSha256InAnyFormat(string pin)
    {
        var policy = new UpdateCheckConfig { TrustedPublisherThumbprints = { pin } };
        Assert.True(InstallerSignatureVerifier.EvaluatePolicy(Signed(), policy).Allowed);
    }

    [Fact]
    public void EvaluatePolicy_RequireSignedWithoutPins_RefusesUnsignedButAllowsTrusted()
    {
        var policy = new UpdateCheckConfig { RequireSignedInstaller = true };
        Assert.False(InstallerSignatureVerifier.EvaluatePolicy(InstallerSignatureResult.Unsigned("x"), policy).Allowed);
        Assert.True(InstallerSignatureVerifier.EvaluatePolicy(Signed(), policy).Allowed);
    }

    [Theory]
    [InlineData("not-a-thumbprint")]
    [InlineData("AB12CD34EF56AB12CD34EF56AB12CD34EF56AB1")] // 39 chars (typo)
    [InlineData("AB12CD34EF56AB12CD34EF56AB12CD34EF56AB12Z")] // 40 hex + invalid char
    public void EvaluatePolicy_MalformedPin_FailsClosed(string badPin)
    {
        var policy = new UpdateCheckConfig { TrustedPublisherThumbprints = { badPin } };
        var (allowed, msg) = InstallerSignatureVerifier.EvaluatePolicy(Signed(), policy);
        Assert.False(allowed);
        Assert.Contains("Invalid trusted publisher thumbprint", msg);
    }

    [Fact]
    public void Inspect_UnsignedFile_ReportsNotSigned()
    {
        var path = Path.Combine(Path.GetTempPath(), $"svcpilot-unsigned-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(path, new byte[] { 0x4D, 0x5A, 0x00, 0x01 });
        try
        {
            var result = InstallerSignatureVerifier.Inspect(path);
            Assert.False(result.IsSigned);
            Assert.False(result.IsTrusted);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void VerifyStagedSigner_EmptyRecordedThumbprintAndNoPolicy_AcceptsWithoutInspection()
    {
        var staged = new StagedUpdateRecord { InstallerPath = "x.exe" };
        var (ok, _, thumb) = StagedUpdateManager.VerifyStagedSigner(staged, _ => throw new InvalidOperationException("should not inspect"));
        Assert.True(ok);
        Assert.Equal(string.Empty, thumb);
    }

    [Fact]
    public void VerifyStagedSigner_PolicyEnabledAfterUnsignedStaging_RefusesUnsigned()
    {
        var staged = new StagedUpdateRecord { InstallerPath = "x.exe", SignerThumbprint = string.Empty };
        var policy = new UpdateCheckConfig { TrustedPublisherThumbprints = { PinnedSha1 } };

        var (okUnsigned, msg, _) = StagedUpdateManager.VerifyStagedSigner(staged, _ => InstallerSignatureResult.Unsigned("unsigned"), policy);
        Assert.False(okUnsigned);
        Assert.Contains("not signed", msg);

        var (okSigned, _, thumb) = StagedUpdateManager.VerifyStagedSigner(staged, _ => Signed(), policy);
        Assert.True(okSigned);
        Assert.Equal(PinnedSha1, thumb);
    }

    [Fact]
    public void VerifyStagedSigner_SignerChangedAfterStaging_Refuses()
    {
        var staged = new StagedUpdateRecord { InstallerPath = "x.exe", SignerThumbprint = PinnedSha1 };
        Assert.True(StagedUpdateManager.VerifyStagedSigner(staged, _ => Signed()).Ok);
        Assert.False(StagedUpdateManager.VerifyStagedSigner(staged, _ => Signed(sha1: new string('F', 40))).Ok);
        Assert.False(StagedUpdateManager.VerifyStagedSigner(staged, _ => InstallerSignatureResult.Unsigned("x")).Ok);

        var stagedSha256 = new StagedUpdateRecord { InstallerPath = "x.exe", SignerThumbprint = PinnedSha256 };
        Assert.True(StagedUpdateManager.VerifyStagedSigner(stagedSha256, _ => Signed()).Ok);
    }

    [Fact]
    public void BuildApplyScript_WithSignerThumbprint_EnforcesValidAuthenticodeStatus()
    {
        var script = StagedUpdateManager.BuildApplyScript(
            @"C:\ProgramData\SvcPilot\Updates\SvcPilot-Setup-v2.5.0-win-x64.exe",
            new string('a', 64),
            @"C:\ProgramData\SvcPilot\Updates\staged-update.json",
            waitForPid: 1234,
            relaunchUi: true,
            targetUiExe: @"C:\Program Files\SvcPilot\SvcPilot.exe",
            expectedSignerThumbprint: PinnedSha1);

        Assert.Contains($"$expectedSigner = '{PinnedSha1}'", script);
        Assert.Contains("$sig.Status -ne 'Valid'", script);
        Assert.Contains("exit 4", script);
    }

    [Fact]
    public void AutomationConfig_SigningPolicy_RoundTripsThroughStore()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"SvcPilot-SigCfg-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var cfgPath = Path.Combine(dir, "automation.json");
            var store = new AutomationConfigStore(cfgPath);
            var cfg = AutomationConfigStore.CreateDefaultForConfigPath(cfgPath);
            cfg.UpdateCheck.RequireSignedInstaller = true;
            cfg.UpdateCheck.TrustedPublisherThumbprints = new List<string> { PinnedSha1, PinnedSha256 };
            store.Save(cfg);

            Assert.True(store.TryLoad(out var loaded, out var err));
            Assert.Null(err);
            Assert.True(loaded.UpdateCheck.RequireSignedInstaller);
            Assert.Equal(2, loaded.UpdateCheck.TrustedPublisherThumbprints.Count);
            Assert.Contains(PinnedSha1, loaded.UpdateCheck.TrustedPublisherThumbprints);
            Assert.Contains(PinnedSha256, loaded.UpdateCheck.TrustedPublisherThumbprints);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
