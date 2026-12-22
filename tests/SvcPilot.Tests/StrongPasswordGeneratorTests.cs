using SvcPilot.Core.Services;

namespace SvcPilot.Tests;

public sealed class StrongPasswordGeneratorTests
{
    private const string ForbiddenTroublemakerChars = "\"'\\`;%$&<>|^ 0O1lI";

    [Fact]
    public void Generate_Produces20CharAdAndSqlSafePasswordWithAllComplexityClasses()
    {
        for (var i = 0; i < 50; i++)
        {
            var pwd = StrongPasswordGenerator.Generate();

            Assert.Equal(StrongPasswordGenerator.DefaultLength, pwd.Length);
            Assert.True(pwd.Count(c => StrongPasswordGenerator.UppercaseChars.Contains(c)) >= 2);
            Assert.True(pwd.Count(c => StrongPasswordGenerator.LowercaseChars.Contains(c)) >= 2);
            Assert.True(pwd.Count(c => StrongPasswordGenerator.DigitChars.Contains(c)) >= 2);
            Assert.True(pwd.Count(c => StrongPasswordGenerator.SafeSymbolChars.Contains(c)) >= 2);

            foreach (var ch in pwd)
            {
                Assert.DoesNotContain(ch, ForbiddenTroublemakerChars);
            }

            var assessment = StrongPasswordGenerator.EvaluateStrength(pwd.AsSpan());
            Assert.Equal(PasswordStrengthLevel.Strong, assessment.Level);
            Assert.True(assessment.Score >= 85);
        }
    }

    [Fact]
    public void Generate_ProducesUniqueValuesAcrossConsecutiveCalls()
    {
        var samples = Enumerable.Range(0, 100)
            .Select(_ => StrongPasswordGenerator.Generate())
            .ToHashSet(StringComparer.Ordinal);

        Assert.Equal(100, samples.Count);
    }

    [Fact]
    public void GenerateChars_ClampsLengthBounds_AndSupportsZeroing()
    {
        var tooShort = StrongPasswordGenerator.GenerateChars(4);
        var tooLong = StrongPasswordGenerator.GenerateChars(200);

        Assert.Equal(StrongPasswordGenerator.MinLength, tooShort.Length);
        Assert.Equal(StrongPasswordGenerator.MaxLength, tooLong.Length);

        Array.Clear(tooShort);
        Assert.All(tooShort, c => Assert.Equal('\0', c));
    }

    [Theory]
    [InlineData("", PasswordStrengthLevel.Empty)]
    [InlineData("abc123", PasswordStrengthLevel.Weak)]
    [InlineData("aaaaaaaaaaaaaaa", PasswordStrengthLevel.Weak)]
    [InlineData("Summer2026!", PasswordStrengthLevel.Weak)]
    [InlineData("Password123!", PasswordStrengthLevel.Fair)]
    [InlineData("K9m!vQ4xR2", PasswordStrengthLevel.Fair)]
    [InlineData("K9m!vQ4xR2n#pT", PasswordStrengthLevel.Good)]
    [InlineData("K9m!vQ4xR2n#pT8wZ5+H", PasswordStrengthLevel.Strong)]
    public void EvaluateStrength_ScoresPasswordsAccurately(string password, PasswordStrengthLevel expected)
    {
        var result = StrongPasswordGenerator.EvaluateStrength(password.AsSpan());
        Assert.Equal(expected, result.Level);
    }
}
