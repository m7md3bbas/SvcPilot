using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class AccountMatcherTests
{
    [Theory]
    [InlineData(@"CONTOSO\svc_bi_prod", @"contoso\SVC_BI_PROD", true)]
    [InlineData(@"CONTOSO\svc_bi_prod", "svc_bi_prod@contoso.local", true)]
    [InlineData("svc_bi_prod@contoso.com", @"CONTOSO\svc_bi_prod", true)]
    [InlineData(@"CONTOSO\svc_bi_prod", @"FABRIKAM\svc_bi_prod", false)]
    [InlineData(@"CONTOSO\svc_bi_prod", @"CONTOSO\other_user", false)]
    [InlineData("LocalSystem", @"CONTOSO\svc_bi_prod", false)]
    public void Matches_HandlesDomainAndUpnFormats(string serviceAccount, string target, bool expected)
    {
        Assert.Equal(expected, AccountMatcher.Matches(serviceAccount, target));
    }

    [Theory]
    [InlineData("LocalSystem", true)]
    [InlineData(@"NT AUTHORITY\NetworkService", true)]
    [InlineData(@"NT SERVICE\MSSQLSERVER", true)]
    [InlineData(@"CONTOSO\svc_app", false)]
    [InlineData(@"CONTOSO\gmsa_sql$", false)]
    public void IsBuiltInAccount_DistinguishesSystemAccounts(string account, bool expected)
    {
        Assert.Equal(expected, AccountMatcher.IsBuiltInAccount(account));
    }

    [Theory]
    [InlineData(@"CONTOSO\gmsa_sql$", true)]
    [InlineData("gmsa_sql$@contoso.local", true)]
    [InlineData(@"CONTOSO\svc_sql", false)]
    [InlineData(@"NT SERVICE\MSSQLSERVER", false)]
    public void IsGmsaAccount_DetectsTrailingDollar(string account, bool expected)
    {
        Assert.Equal(expected, AccountMatcher.IsGmsaAccount(account));
    }

    [Fact]
    public void GetGmsaMigrationHint_ReturnsSqlHintForSqlService()
    {
        var sqlSvc = new ServiceItem
        {
            AccountName = @"CONTOSO\svc_bi_prod",
            Kind = ServiceKind.SqlServerService
        };

        Assert.Equal("gMSA Supported (SQL 2012+)", AccountMatcher.GetGmsaMigrationHint(sqlSvc));
    }

    [Theory]
    [InlineData("Dynamics365@oilsandgrains.com", true, false, @"oilsandgrains\Dynamics365")]
    [InlineData("svc_sql@contoso.local", true, false, @"contoso\svc_sql")]
    [InlineData(@"OILSANDGRAINS\dynamics365", false, true, null)]
    [InlineData(@"NT AUTHORITY\NetworkService", false, true, null)]
    [InlineData("LocalSystem", false, false, null)]
    [InlineData("@oilsandgrains.com", false, false, null)]
    [InlineData("Dynamics365@", false, false, null)]
    [InlineData(@"OILSANDGRAINS\user@foo", false, false, null)]
    public void AccountFormatHelpers_IdentifyUpnDownLevelAndFallbackAccurately(
        string account,
        bool expectedUpn,
        bool expectedDownLevel,
        string? expectedFallback)
    {
        Assert.Equal(expectedUpn, AccountMatcher.IsUpnFormat(account));
        Assert.Equal(expectedDownLevel, AccountMatcher.IsDownLevelFormat(account));
        Assert.Equal(expectedFallback, AccountMatcher.TryBuildFallbackDownLevelAccount(account));
    }
}
