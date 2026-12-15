namespace ServiceAccountGuard.Core.Models;

/// <summary>
/// Holds optional in-memory remote connection credentials for the current app session.
/// Never serialized to disk, settings, or logs. Zeros the password buffer on Clear() or Dispose().
/// </summary>
public sealed class RemoteCredentialSession : IDisposable
{
    private char[] _passwordChars = Array.Empty<char>();
    private string _username = string.Empty;

    public string Username => _username;
    public ReadOnlyMemory<char> Password => _passwordChars;
    public bool HasCredentials => !string.IsNullOrWhiteSpace(_username) && _passwordChars.Length > 0;

    public void Set(string username, char[] passwordChars)
    {
        Clear();
        _username = username?.Trim() ?? string.Empty;
        _passwordChars = passwordChars ?? Array.Empty<char>();
    }

    public void UpdatePassword(ReadOnlyMemory<char> newPassword)
    {
        if (_passwordChars.Length > 0)
        {
            Array.Clear(_passwordChars, 0, _passwordChars.Length);
        }

        _passwordChars = newPassword.ToArray();
    }

    public void Clear()
    {
        if (_passwordChars.Length > 0)
        {
            Array.Clear(_passwordChars, 0, _passwordChars.Length);
            _passwordChars = Array.Empty<char>();
        }

        _username = string.Empty;
    }

    public void Dispose() => Clear();
}
