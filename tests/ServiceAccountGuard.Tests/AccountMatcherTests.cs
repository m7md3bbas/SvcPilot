using ServiceAccountGuard.Core.Models;
using ServiceAccountGuard.Core.Services;

namespace ServiceAccountGuard.Tests;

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
}
