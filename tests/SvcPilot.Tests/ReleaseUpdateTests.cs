using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class ReleaseUpdateTests
{
    [Fact]
    public void ParseReleaseJson_GitHubLatestRelease_DetectsNewerVersionAndAssets()
    {
        const string githubJson = """
        {
          "tag_name": "v2.2.0",
          "name": "SvcPilot v2.2.0",
          "html_url": "https://github.com/m7md3bbas/SvcPilot/releases/tag/v2.2.0",
          "prerelease": false,
          "published_at": "2026-12-25T10:30:00Z",
          "body": "- Added safe remote rollout\n- Improved diagnostics",
          "assets": [
            {
              "name": "SvcPilot-v2.2.0-win-x64.zip",
              "browser_download_url": "https://github.com/m7md3bbas/SvcPilot/releases/download/v2.2.0/SvcPilot-v2.2.0-win-x64.zip"
            },
            {
              "name": "SvcPilot-Setup-v2.2.0-win-x64.exe",
              "browser_download_url": "https://github.com/m7md3bbas/SvcPilot/releases/download/v2.2.0/SvcPilot-Setup-v2.2.0-win-x64.exe"
            },
            {
              "name": "SHA256SUMS.txt",
              "browser_download_url": "https://github.com/m7md3bbas/SvcPilot/releases/download/v2.2.0/SHA256SUMS.txt"
            }
          ]
        }
        """;

        var info = ReleaseManifestParser.ParseReleaseJson(
            githubJson,
            currentVersion: "2.1.0",
            source: UpdateCheckConfig.DefaultGitHubLatestUrl);

        Assert.True(info.Succeeded);
        Assert.True(info.IsUpdateAvailable);
        Assert.Equal("2.1.0", info.CurrentVersion);
        Assert.Equal("2.2.0", info.LatestVersion);
        Assert.Equal("SvcPilot-Setup-v2.2.0-win-x64.exe", info.InstallerFileName);
        Assert.Contains("SvcPilot-Setup-v2.2.0-win-x64.exe", info.InstallerDownloadUrl);
        Assert.EndsWith("SHA256SUMS.txt", info.ChecksumsUrl);
        Assert.Contains("Added safe remote rollout", info.ReleaseNotesSummary);
    }

    [Theory]
    [InlineData("2.1.0", "v2.1.0", false)]
    [InlineData("2.1.0.0", "v2.1.0", false)]
    [InlineData("2.2.0", "v2.1.0", false)]
    [InlineData("2.0.0", "v2.1.0", true)]
    [InlineData("1.9.9", "2.0.0", true)]
    public void ParseReleaseJson_ComparesSemanticVersionsAccurately(string current, string latestTag, bool expectedAvailable)
    {
        var json = $$"""{ "tag_name": "{{latestTag}}", "name": "SvcPilot {{latestTag}}" }""";
        var info = ReleaseManifestParser.ParseReleaseJson(json, current, "https://example.local/latest.json");

        Assert.True(info.Succeeded);
        Assert.Equal(expectedAvailable, info.IsUpdateAvailable);
    }

    [Fact]
    public void ParseReleaseJson_IgnoresPrereleaseByDefault_IncludesWhenEnabled()
    {
        const string preJson = """{ "tag_name": "v2.3.0-rc1", "prerelease": true, "name": "RC1" }""";

        var defaultResult = ReleaseManifestParser.ParseReleaseJson(preJson, "2.1.0", "https://example.local/latest.json", includePrereleases: false);
        Assert.True(defaultResult.Succeeded);
        Assert.True(defaultResult.IsPrerelease);
        Assert.False(defaultResult.IsUpdateAvailable);

        var optInResult = ReleaseManifestParser.ParseReleaseJson(preJson, "2.1.0", "https://example.local/latest.json", includePrereleases: true);
        Assert.True(optInResult.Succeeded);
        Assert.True(optInResult.IsUpdateAvailable);
    }

    [Fact]
    public void ParseReleaseJson_InternalUncManifestFormat_ReadsInlineSha256AndPath()
    {
        var hash = new string('a', 64);
        var manifest = $$"""
        {
          "version": "2.2.1",
          "releaseName": "Internal IT Approved v2.2.1",
          "installerPath": "\\\\FILESERVER\\Tools\\SvcPilot\\SvcPilot-Setup-v2.2.1-win-x64.exe",
          "sha256": "{{hash.ToUpperInvariant()}}",
          "notes": "Approved for Friday rollout"
        }
        """;

        var info = ReleaseManifestParser.ParseReleaseJson(manifest, "2.1.0", @"\\FILESERVER\Tools\SvcPilot\latest.json");

        Assert.True(info.Succeeded);
        Assert.True(info.IsUpdateAvailable);
        Assert.Equal("2.2.1", info.LatestVersion);
        Assert.Equal(hash, info.InstallerSha256);
        Assert.Equal("SvcPilot-Setup-v2.2.1-win-x64.exe", info.InstallerFileName);
    }

    [Fact]
    public void ExtractSha256ForAsset_MatchesTargetFileAndRejectsInvalidHex()
    {
        var expectedHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        var otherHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        var sums = $"""
            {otherHash}  SvcPilot-v2.2.0-win-x64.zip
            {expectedHash}  *SvcPilot-Setup-v2.2.0-win-x64.exe
            not-a-valid-hash  SvcPilot-Setup-v2.2.0-win-x64.exe
            """;

        var found = ReleaseManifestParser.ExtractSha256ForAsset(sums, "SvcPilot-Setup-v2.2.0-win-x64.exe");
        Assert.Equal(expectedHash, found);
        Assert.Equal(string.Empty, ReleaseManifestParser.ExtractSha256ForAsset(sums, "Missing.exe"));
    }

    [Fact]
    public void ShouldCheckNow_And_ShouldNotifyForVersion_DeduplicateAlertsCleanly()
    {
        var cfg = new UpdateCheckConfig { Enabled = true, CheckIntervalHours = 24, NotifyByEmail = true };
        var state = new UpdateCheckState();
        var now = new DateTime(2026, 12, 23, 15, 0, 0, DateTimeKind.Utc);

        Assert.True(ReleaseManifestParser.ShouldCheckNow(state, cfg, now));

        state.LastCheckUtc = now.AddHours(-10);
        Assert.False(ReleaseManifestParser.ShouldCheckNow(state, cfg, now));

        state.LastCheckUtc = now.AddHours(-25);
        Assert.True(ReleaseManifestParser.ShouldCheckNow(state, cfg, now));

        cfg.Enabled = false;
        Assert.False(ReleaseManifestParser.ShouldCheckNow(state, cfg, now));

        cfg.Enabled = true;
        var update = new ReleaseUpdateInfo
        {
            CurrentVersion = "2.1.0",
            LatestVersion = "2.2.0",
            IsUpdateAvailable = true
        };

        Assert.True(ReleaseManifestParser.ShouldNotifyForVersion(state, update, cfg));
        state.LastNotifiedVersion = "v2.2.0";
        Assert.False(ReleaseManifestParser.ShouldNotifyForVersion(state, update, cfg));

        var nextUpdate = new ReleaseUpdateInfo
        {
            CurrentVersion = "2.1.0",
            LatestVersion = "2.3.0",
            IsUpdateAvailable = true
        };
        Assert.True(ReleaseManifestParser.ShouldNotifyForVersion(state, nextUpdate, cfg));
    }

    [Fact]
    public void UpdateState_And_AutomationConfig_RoundTripAtomically()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"SvcPilot-UpdTest-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var statePath = Path.Combine(dir, "update-state.json");
            var state = new UpdateCheckState
            {
                LastCheckUtc = new DateTime(2026, 12, 23, 12, 0, 0, DateTimeKind.Utc),
                LastSeenLatestVersion = "2.2.0",
                LastNotifiedVersion = "2.2.0"
            };
            ReleaseManifestParser.SaveState(statePath, state);

            var reloadedState = ReleaseManifestParser.LoadState(statePath);
            Assert.Equal("2.2.0", reloadedState.LastNotifiedVersion);
            Assert.Equal(state.LastCheckUtc, reloadedState.LastCheckUtc);

            var cfgPath = Path.Combine(dir, "automation.json");
            var store = new AutomationConfigStore(cfgPath);
            var cfg = AutomationConfigStore.CreateDefaultForConfigPath(cfgPath);
            cfg.UpdateCheck.Enabled = true;
            cfg.UpdateCheck.CheckIntervalHours = 12;
            cfg.UpdateCheck.SourceUrlOrPath = @"\\FILESERVER\SvcPilot\latest.json";
            store.Save(cfg);

            Assert.True(store.TryLoad(out var loadedCfg, out var err));
            Assert.Null(err);
            Assert.True(loadedCfg.UpdateCheck.Enabled);
            Assert.Equal(12, loadedCfg.UpdateCheck.CheckIntervalHours);
            Assert.Equal(@"\\FILESERVER\SvcPilot\latest.json", loadedCfg.UpdateCheck.SourceUrlOrPath);
            Assert.Equal(Path.Combine(dir, "update-state.json"), loadedCfg.UpdateStateFilePath);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void EmailReportFormatter_UpdateAvailableHtml_IncludesSha256AndSafePushCommandAndEscapesHtml()
    {
        var hash = new string('f', 64);
        var info = new ReleaseUpdateInfo
        {
            CurrentVersion = "2.1.0",
            LatestVersion = "2.2.0",
            IsUpdateAvailable = true,
            ReleaseName = "SvcPilot <v2.2.0>",
            ReleaseUrl = "https://github.com/m7md3bbas/SvcPilot/releases/tag/v2.2.0",
            InstallerFileName = "SvcPilot-Setup-v2.2.0-win-x64.exe",
            InstallerSha256 = hash,
            ReleaseNotesSummary = "<script>alert(1)</script> Fix & polish"
        };

        var subject = EmailReportFormatter.BuildUpdateAvailableSubject(info);
        var html = EmailReportFormatter.BuildUpdateAvailableHtmlBody(info, "VM-MGMT-01");

        Assert.Contains("[SvcPilot UPDATE]", subject);
        Assert.Contains("v2.2.0", subject);
        Assert.Contains(hash, html);
        Assert.Contains("Update-SvcPilotRemote.ps1", html);
        Assert.Contains("VM-MGMT-01", html);
        Assert.DoesNotContain("<script>", html);
        Assert.Contains("&lt;script&gt;", html);
    }
}
