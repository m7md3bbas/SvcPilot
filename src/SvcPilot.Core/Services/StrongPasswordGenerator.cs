using System.Security.Cryptography;

namespace SvcPilot.Core.Services;

public enum PasswordStrengthLevel
{
    Empty = 0,
    Weak = 1,
    Fair = 2,
    Good = 3,
    Strong = 4
}

public enum PasswordPolicyAction
{
    Allow = 0,
    WarnAndConfirm = 1,
    Block = 2
}

public sealed record PasswordStrengthAssessment(
    PasswordStrengthLevel Level,
    int Score,
    string Label,
    string Hint);

public sealed record PasswordPolicyDecision(
    PasswordPolicyAction Action,
    PasswordStrengthAssessment Assessment,
    string Message);

/// <summary>
/// Generates cryptographically strong, Windows/AD/SQL/script-safe service account passwords
/// and evaluates password strength completely offline.
/// </summary>
public static class StrongPasswordGenerator
{
    public const int DefaultLength = 20;
    public const int MinLength = 12;
    public const int MaxLength = 64;

    // Excludes visually ambiguous characters (0/O, 1/l/I) and shell/connection-string/WMI troublemakers (" ' \ ` ; % $ & < > | ^ space)
    public const string UppercaseChars = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    public const string LowercaseChars = "abcdefghijkmnopqrstuvwxyz";
    public const string DigitChars = "23456789";
    public const string SafeSymbolChars = "!@#*-_=+?";

    private const string AllAllowedChars = UppercaseChars + LowercaseChars + DigitChars + SafeSymbolChars;

    private static readonly string[] CommonWeakTokens =
    [
        "password",
        "passw0rd",
        "p@ssw0rd",
        "p@ssword",
        "qwerty",
        "123456",
        "admin",
        "welcome",
        "letmein",
        "changeme",
        "service",
        "summer",
        "winter",
        "spring",
        "autumn"
    ];

    /// <summary>
    /// Generates a cryptographically random password as a clearable char array.
    /// Guarantees at least 2 characters from each AD complexity class (upper, lower, digit, safe symbol)
    /// and shuffles uniformly using <see cref="RandomNumberGenerator"/>.
    /// </summary>
    public static char[] GenerateChars(int length = DefaultLength)
    {
        var effectiveLength = Math.Clamp(length, MinLength, MaxLength);
        var buffer = new char[effectiveLength];

        var idx = 0;
        // Guarantee strong representation of all 4 AD complexity groups
        for (var i = 0; i < 2; i++) buffer[idx++] = PickRandomChar(UppercaseChars);
        for (var i = 0; i < 2; i++) buffer[idx++] = PickRandomChar(LowercaseChars);
        for (var i = 0; i < 2; i++) buffer[idx++] = PickRandomChar(DigitChars);
        for (var i = 0; i < 2; i++) buffer[idx++] = PickRandomChar(SafeSymbolChars);

        while (idx < effectiveLength)
        {
            buffer[idx++] = PickRandomChar(AllAllowedChars);
        }

        // Unbiased cryptographic Fisher-Yates shuffle
        for (var i = effectiveLength - 1; i > 0; i--)
        {
            var j = RandomNumberGenerator.GetInt32(i + 1);
            (buffer[i], buffer[j]) = (buffer[j], buffer[i]);
        }

        return buffer;
    }

    public static string Generate(int length = DefaultLength)
    {
        var chars = GenerateChars(length);
        try
        {
            return new string(chars);
        }
        finally
        {
            Array.Clear(chars, 0, chars.Length);
        }
    }

    public static PasswordStrengthAssessment EvaluateStrength(ReadOnlySpan<char> password)
    {
        if (password.IsEmpty)
        {
            return new PasswordStrengthAssessment(PasswordStrengthLevel.Empty, 0, string.Empty, string.Empty);
        }

        var len = password.Length;
        var hasUpper = false;
        var hasLower = false;
        var hasDigit = false;
        var hasSymbol = false;
        var uniqueChars = new HashSet<char>();

        foreach (var ch in password)
        {
            uniqueChars.Add(ch);
            if (char.IsUpper(ch)) hasUpper = true;
            else if (char.IsLower(ch)) hasLower = true;
            else if (char.IsDigit(ch)) hasDigit = true;
            else hasSymbol = true;
        }

        var classCount = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);

        var score = len switch
        {
            < 8 => 15,
            < 12 => 35,
            < 16 => 58,
            < 20 => 74,
            _ => 80
        };

        score += classCount switch
        {
            4 => 20,
            3 => 13,
            2 => 6,
            _ => 0
        };

        var containsWeakToken = ContainsWeakPattern(password);
        if (containsWeakToken)
        {
            score -= 30;
        }

        var lowDiversity = uniqueChars.Count <= Math.Max(3, len / 3);
        if (lowDiversity)
        {
            score = Math.Min(score, 24);
        }

        if (len < 8)
        {
            score = Math.Min(score, 25);
        }
        else if (len < 12)
        {
            score = Math.Min(score, 54);
        }

        if (classCount < 3)
        {
            score = Math.Min(score, 54);
        }

        if (containsWeakToken)
        {
            score = Math.Min(score, len >= 16 ? 72 : 52);
        }

        score = Math.Clamp(score, 5, 100);

        var level = score switch
        {
            < 35 => PasswordStrengthLevel.Weak,
            < 60 => PasswordStrengthLevel.Fair,
            < 82 => PasswordStrengthLevel.Good,
            _ => PasswordStrengthLevel.Strong
        };

        var hint = BuildHint(len, classCount, lowDiversity, containsWeakToken);
        var label = $"{level} ({len} chars)";
        return new PasswordStrengthAssessment(level, score, label, hint);
    }

    /// <summary>
    /// Enforces Strong-only passwords when creating/rotating a new AD password,
    /// while warning with confirmation when applying an already-existing password in Standard Mode.
    /// </summary>
    public static PasswordPolicyDecision EvaluatePolicy(
        ReadOnlySpan<char> password,
        bool isChangingAdPassword)
    {
        var assessment = EvaluateStrength(password);
        if (assessment.Level == PasswordStrengthLevel.Strong)
        {
            return new PasswordPolicyDecision(
                PasswordPolicyAction.Allow,
                assessment,
                "Password meets Strong security requirements.");
        }

        if (isChangingAdPassword)
        {
            var reason = assessment.Level == PasswordStrengthLevel.Empty
                ? "A Strong password is required when changing an Active Directory password."
                : $"Only Strong passwords (16+ random characters with uppercase, lowercase, digits, and symbols) are accepted when changing an Active Directory password. Current rating: {assessment.Label}. {assessment.Hint}";

            return new PasswordPolicyDecision(
                PasswordPolicyAction.Block,
                assessment,
                reason);
        }

        var warning =
            $"This password is rated {assessment.Label} (not Strong).\n\n" +
            $"{assessment.Hint}\n\n" +
            "Only proceed if this password was already set in Active Directory. Continue anyway?";

        return new PasswordPolicyDecision(
            PasswordPolicyAction.WarnAndConfirm,
            assessment,
            warning);
    }

    private static char PickRandomChar(string pool) =>
        pool[RandomNumberGenerator.GetInt32(pool.Length)];

    private static bool ContainsWeakPattern(ReadOnlySpan<char> password)
    {
        foreach (var token in CommonWeakTokens)
        {
            if (password.IndexOf(token.AsSpan(), StringComparison.OrdinalIgnoreCase) >= 0)
            {
                return true;
            }
        }

        return false;
    }

    private static string BuildHint(int length, int classCount, bool lowDiversity, bool containsWeakToken)
    {
        if (length < 8)
        {
            return "Too short — Active Directory usually requires at least 8–12+ characters.";
        }

        if (lowDiversity)
        {
            return "Too many repeated characters — click Suggest Strong for a random password.";
        }

        if (containsWeakToken)
        {
            return "Contains a common predictable word/sequence — avoid dictionary words for service accounts.";
        }

        if (classCount < 3)
        {
            return "Add uppercase, lowercase, digits, or symbols to meet AD complexity rules.";
        }

        if (length < 12)
        {
            return "Recommended: use 16–20 characters for long-lived service accounts.";
        }

        return length >= 16 && classCount >= 4
            ? "Passes AD complexity & length best practices."
            : "Meets AD complexity — 16+ characters with all 4 character types is ideal.";
    }
}
