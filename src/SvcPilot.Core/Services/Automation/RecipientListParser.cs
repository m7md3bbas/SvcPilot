using System.Text;

namespace SvcPilot.Core.Services;

public sealed record RecipientImportResult(
    IReadOnlyList<string> AddedEmails,
    int DuplicateCount,
    IReadOnlyList<string> InvalidEntries);

/// <summary>
/// Pure, offline email validator and smart CSV/text recipient importer for Outlook/SMTP notifications.
/// Handles single-column lists, comma/semicolon-delimited pastes, and multi-column CSV files
/// (e.g., <c>Name,Department,Email</c>) with automatic header skipping and case-insensitive deduplication.
/// </summary>
public static class RecipientListParser
{
    public static bool IsValidEmail(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var trimmed = raw.Trim();
        if (trimmed.Any(char.IsWhiteSpace) || trimmed.Length > 254)
        {
            return false;
        }

        var atIdx = trimmed.IndexOf('@');
        if (atIdx <= 0 || atIdx != trimmed.LastIndexOf('@') || atIdx == trimmed.Length - 1)
        {
            return false;
        }

        var local = trimmed[..atIdx];
        var domain = trimmed[(atIdx + 1)..];
        if (local.Length > 64 || local.StartsWith('.') || local.EndsWith('.') || local.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (var ch in local)
        {
            if (char.IsControl(ch) || ch is '<' or '>' or '(' or ')' or '[' or ']' or '\\' or ',' or ';' or ':' or '"')
            {
                return false;
            }
        }

        var dotIdx = domain.IndexOf('.');
        if (domain.Length > 253 || dotIdx <= 0 || dotIdx == domain.Length - 1 || domain.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        var labels = domain.Split('.');
        if (labels[^1].Length < 2)
        {
            return false;
        }

        foreach (var label in labels)
        {
            if (label.Length == 0 || label.Length > 63 || label.StartsWith('-') || label.EndsWith('-'))
            {
                return false;
            }

            foreach (var ch in label)
            {
                if (!(char.IsLetterOrDigit(ch) || ch == '-'))
                {
                    return false;
                }
            }
        }

        return true;
    }

    /// <summary>
    /// Parses one or more manually typed or pasted emails (separated by commas, semicolons, spaces, or newlines).
    /// </summary>
    public static RecipientImportResult ParseManualInput(string? rawInput, IEnumerable<string> existingRecipients)
    {
        var seen = new HashSet<string>(
            existingRecipients.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => e.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var added = new List<string>();
        var invalid = new List<string>();
        var duplicates = 0;

        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return new RecipientImportResult(added, duplicates, invalid);
        }

        var tokens = rawInput.Split([',', ';', '\r', '\n', '\t', ' '], StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawToken in tokens)
        {
            var token = rawToken.Trim().Trim('"', '\'', '<', '>');
            if (string.IsNullOrWhiteSpace(token))
            {
                continue;
            }

            if (!IsValidEmail(token))
            {
                invalid.Add(token);
                continue;
            }

            if (seen.Add(token))
            {
                added.Add(token);
            }
            else
            {
                duplicates++;
            }
        }

        return new RecipientImportResult(added, duplicates, invalid);
    }

    /// <summary>
    /// Imports recipient emails from a CSV or plain-text file.
    /// Automatically supports:
    /// - Single-column lists (with or without an <c>Email</c> header),
    /// - Multi-column CSVs with an <c>Email</c> / <c>EmailAddress</c> / <c>Mail</c> header (e.g., <c>Name,Department,Email</c>),
    /// - Multi-column CSVs without headers (scans each row for valid email cells),
    /// - Comment lines starting with <c>#</c>.
    /// </summary>
    public static RecipientImportResult ParseCsvContent(string? csvText, IEnumerable<string> existingRecipients)
    {
        var seen = new HashSet<string>(
            existingRecipients.Where(e => !string.IsNullOrWhiteSpace(e)).Select(e => e.Trim()),
            StringComparer.OrdinalIgnoreCase);

        var added = new List<string>();
        var invalid = new List<string>();
        var duplicates = 0;

        if (string.IsNullOrWhiteSpace(csvText))
        {
            return new RecipientImportResult(added, duplicates, invalid);
        }

        var lines = csvText.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var emailColumnIndex = -1;
        var checkedHeader = false;

        foreach (var rawLine in lines)
        {
            var trimmedLine = rawLine.Trim();
            if (string.IsNullOrWhiteSpace(trimmedLine) || trimmedLine.StartsWith('#'))
            {
                continue;
            }

            var cols = SplitCsvLine(trimmedLine);
            if (cols.Count == 0)
            {
                continue;
            }

            // Detect optional header row on first non-comment line
            if (!checkedHeader)
            {
                checkedHeader = true;
                var detectedHeaderIdx = FindEmailHeaderColumn(cols);
                if (detectedHeaderIdx >= 0)
                {
                    emailColumnIndex = detectedHeaderIdx;
                    continue; // skip header row
                }

                // Single-column generic header like "Address" or "Recipients"
                if (cols.Count == 1 && !cols[0].Contains('@', StringComparison.Ordinal) &&
                    IsHeaderKeyword(cols[0]))
                {
                    emailColumnIndex = 0;
                    continue;
                }
            }

            if (emailColumnIndex >= 0)
            {
                if (emailColumnIndex >= cols.Count)
                {
                    continue;
                }

                foreach (var part in cols[emailColumnIndex].Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    var candidate = part.Trim();
                    if (!string.IsNullOrWhiteSpace(candidate))
                    {
                        ClassifyCandidate(candidate, seen, added, invalid, ref duplicates);
                    }
                }
            }
            else if (cols.Count == 1)
            {
                // Single-column file (may contain semicolon-separated emails on one line)
                foreach (var part in cols[0].Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    var candidate = part.Trim();
                    if (!string.IsNullOrWhiteSpace(candidate))
                    {
                        ClassifyCandidate(candidate, seen, added, invalid, ref duplicates);
                    }
                }
            }
            else
            {
                // Multi-column CSV without explicit Email header: pick valid email cell(s) in the row
                var foundValidInRow = false;
                var badAtCandidates = new List<string>();
                foreach (var cell in cols)
                {
                    var trimmedCell = cell.Trim();
                    if (IsValidEmail(trimmedCell))
                    {
                        foundValidInRow = true;
                        if (seen.Add(trimmedCell))
                        {
                            added.Add(trimmedCell);
                        }
                        else
                        {
                            duplicates++;
                        }
                    }
                    else if (trimmedCell.Contains('@', StringComparison.Ordinal))
                    {
                        badAtCandidates.Add(trimmedCell);
                    }
                }

                if (!foundValidInRow)
                {
                    invalid.AddRange(badAtCandidates);
                }
            }
        }

        return new RecipientImportResult(added, duplicates, invalid);
    }

    public static string BuildSampleCsv() =>
        "# SvcPilot Email Recipients CSV Template\r\n" +
        "# Format: either a simple list of emails (one per line), or columns with an Email header.\r\n" +
        "Name,Role,Email\r\n" +
        "IT Operations,Primary Admin,it-ops@contoso.local\r\n" +
        "SQL DBA Team,Database Alerts,dba-team@contoso.local\r\n" +
        "ERP Support,Application Alerts,erp-support@contoso.local\r\n";

    private static void ClassifyCandidate(
        string candidate,
        HashSet<string> seen,
        List<string> added,
        List<string> invalid,
        ref int duplicates)
    {
        if (!IsValidEmail(candidate))
        {
            invalid.Add(candidate);
            return;
        }

        if (seen.Add(candidate))
        {
            added.Add(candidate);
        }
        else
        {
            duplicates++;
        }
    }

    private static int FindEmailHeaderColumn(List<string> cols)
    {
        for (var i = 0; i < cols.Count; i++)
        {
            if (IsHeaderKeyword(cols[i]))
            {
                return i;
            }
        }

        return -1;
    }

    private static bool IsHeaderKeyword(string raw)
    {
        var norm = raw.Trim().Replace(" ", string.Empty).Replace("_", string.Empty).Replace("-", string.Empty);
        return norm.Equals("email", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("emailaddress", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("mail", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("recipient", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("recipients", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("to", StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> SplitCsvLine(string line)
    {
        var cells = new List<string>();
        var sb = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"')
                {
                    sb.Append('"');
                    i++;
                }
                else
                {
                    inQuotes = !inQuotes;
                }
            }
            else if (c == ',' && !inQuotes)
            {
                cells.Add(sb.ToString().Trim());
                sb.Clear();
            }
            else
            {
                sb.Append(c);
            }
        }

        cells.Add(sb.ToString().Trim());
        return cells;
    }
}
