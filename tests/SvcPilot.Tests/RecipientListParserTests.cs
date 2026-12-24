using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class RecipientListParserTests
{
    [Theory]
    [InlineData("admin@contoso.com", true)]
    [InlineData("first.last+ops@sub.contoso.co.uk", true)]
    [InlineData("not-an-email", false)]
    [InlineData("missing@domain", false)]
    [InlineData("@contoso.com", false)]
    [InlineData("user@.contoso.com", false)]
    [InlineData("user@contoso..com", false)]
    [InlineData("two words@contoso.com", false)]
    [InlineData("", false)]
    public void IsValidEmail_ValidatesFormatsAccurately(string input, bool expected)
    {
        Assert.Equal(expected, RecipientListParser.IsValidEmail(input));
    }

    [Fact]
    public void ParseManualInput_SplitsMultiEmailPaste_DeduplicatesAndFlagsInvalid()
    {
        var existing = new[] { "it1@contoso.com" };
        var result = RecipientListParser.ParseManualInput(
            "IT1@contoso.com, it2@contoso.com; bad-addr it3@contoso.com",
            existing);

        Assert.Equal(2, result.AddedEmails.Count);
        Assert.Contains("it2@contoso.com", result.AddedEmails);
        Assert.Contains("it3@contoso.com", result.AddedEmails);
        Assert.Equal(1, result.DuplicateCount);
        Assert.Single(result.InvalidEntries);
        Assert.Equal("bad-addr", result.InvalidEntries[0]);
    }

    [Fact]
    public void ParseCsvContent_MultiColumnWithEmailHeader_SkipsCommentsAndHeadersAndDeduplicates()
    {
        var csv = """
            # IT Operations Recipients
            Name,Department,Email
            "Alice, Ops",Infrastructure,alice@contoso.com
            Bob,Database,bob@contoso.com
            Alice Duplicate,Ops,ALICE@contoso.com
            Charlie,ERP,invalid-email
            """;

        var result = RecipientListParser.ParseCsvContent(csv, new[] { "bob@contoso.com" });

        Assert.Single(result.AddedEmails);
        Assert.Equal("alice@contoso.com", result.AddedEmails[0]);
        Assert.Equal(2, result.DuplicateCount);
        Assert.Single(result.InvalidEntries);
        Assert.Equal("invalid-email", result.InvalidEntries[0]);
    }

    [Fact]
    public void ParseCsvContent_SingleColumnPlainList_ImportsAllValidLines()
    {
        var txt = """
            Email
            ops1@contoso.com
            ops2@contoso.com; ops3@contoso.com
            """;

        var result = RecipientListParser.ParseCsvContent(txt, Array.Empty<string>());

        Assert.Equal(3, result.AddedEmails.Count);
        Assert.Equal(0, result.DuplicateCount);
        Assert.Empty(result.InvalidEntries);
    }

    [Fact]
    public void ParseCsvContent_HeaderlessMultiColumn_AutoDetectsEmailCells()
    {
        var csv = """
            Primary Admin,IT,admin1@contoso.com
            Backup Admin,DBA,admin2@contoso.com
            """;

        var result = RecipientListParser.ParseCsvContent(csv, Array.Empty<string>());

        Assert.Equal(2, result.AddedEmails.Count);
        Assert.Contains("admin1@contoso.com", result.AddedEmails);
        Assert.Contains("admin2@contoso.com", result.AddedEmails);
        Assert.Empty(result.InvalidEntries);
    }

    [Fact]
    public void BuildSampleCsv_RoundTripsCleanlyThroughParseCsvContent()
    {
        var sample = RecipientListParser.BuildSampleCsv();
        var result = RecipientListParser.ParseCsvContent(sample, Array.Empty<string>());

        Assert.Equal(3, result.AddedEmails.Count);
        Assert.Empty(result.InvalidEntries);
        Assert.Equal(0, result.DuplicateCount);
    }
}
