namespace SvcPilot.Core.Models;

/// <summary>
/// Holds optional in-memory remote connection credentials for the active profile PLUS optional
/// per-server credential overrides (e.g., mixed domains or local admin logins in one dashboard).
/// Never serialized to plaintext, settings, or logs. Zeros all password buffers on Clear() or Dispose().
/// </summary>
public sealed class RemoteCredentialSession : IDisposable
{
    private readonly object _sync = new();
    private readonly Dictionary<string, (string Username, char[] PasswordChars)> _serverOverrides =
        new(StringComparer.OrdinalIgnoreCase);

    private char[] _passwordChars = Array.Empty<char>();
    private string _username = string.Empty;

    public string Username
    {
        get { lock (_sync) { return _username; } }
    }

    public ReadOnlyMemory<char> Password
    {
        get { lock (_sync) { return _passwordChars; } }
    }

    public bool HasCredentials
    {
        get { lock (_sync) { return !string.IsNullOrWhiteSpace(_username) && _passwordChars.Length > 0; } }
    }

    public int ServerOverrideCount
    {
        get { lock (_sync) { return _serverOverrides.Count; } }
    }

    public void Set(string username, char[] passwordChars)
    {
        lock (_sync)
        {
            ClearProfileDefaultLocked();
            _username = username?.Trim() ?? string.Empty;
            _passwordChars = passwordChars ?? Array.Empty<char>();
        }
    }

    public void UpdatePassword(ReadOnlyMemory<char> newPassword)
    {
        lock (_sync)
        {
            if (_passwordChars.Length > 0)
            {
                Array.Clear(_passwordChars, 0, _passwordChars.Length);
            }

            _passwordChars = newPassword.ToArray();
        }
    }

    /// <summary>
    /// Refreshes the password for both the profile default login and any per-server override
    /// whose username matches <paramref name="rotatedAccount"/> after a 1-step AD rotation.
    /// Returns the hostnames of per-server overrides that were updated.
    /// </summary>
    public List<string> UpdateMatchingPasswords(string rotatedAccount, ReadOnlyMemory<char> newPassword)
    {
        var updatedHosts = new List<string>();
        if (string.IsNullOrWhiteSpace(rotatedAccount) || newPassword.IsEmpty)
        {
            return updatedHosts;
        }

        lock (_sync)
        {
            if (!string.IsNullOrWhiteSpace(_username) &&
                Services.AccountMatcher.Matches(_username, rotatedAccount))
            {
                if (_passwordChars.Length > 0)
                {
                    Array.Clear(_passwordChars, 0, _passwordChars.Length);
                }

                _passwordChars = newPassword.ToArray();
            }

            foreach (var host in _serverOverrides.Keys.ToList())
            {
                var (user, existingPwd) = _serverOverrides[host];
                if (Services.AccountMatcher.Matches(user, rotatedAccount))
                {
                    if (existingPwd.Length > 0)
                    {
                        Array.Clear(existingPwd, 0, existingPwd.Length);
                    }

                    _serverOverrides[host] = (user, newPassword.ToArray());
                    updatedHosts.Add(host);
                }
            }
        }

        return updatedHosts;
    }

    public void SetServerOverride(string hostname, string username, char[] passwordChars)
    {
        if (string.IsNullOrWhiteSpace(hostname))
        {
            return;
        }

        var key = hostname.Trim();
        lock (_sync)
        {
            if (_serverOverrides.TryGetValue(key, out var existing) && existing.PasswordChars.Length > 0)
            {
                Array.Clear(existing.PasswordChars, 0, existing.PasswordChars.Length);
            }

            _serverOverrides[key] = (username?.Trim() ?? string.Empty, passwordChars ?? Array.Empty<char>());
        }
    }

    public void ClearServerOverride(string hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname))
        {
            return;
        }

        var key = hostname.Trim();
        lock (_sync)
        {
            if (_serverOverrides.Remove(key, out var existing) && existing.PasswordChars.Length > 0)
            {
                Array.Clear(existing.PasswordChars, 0, existing.PasswordChars.Length);
            }
        }
    }

    public void ClearAllServerOverrides()
    {
        lock (_sync)
        {
            foreach (var entry in _serverOverrides.Values)
            {
                if (entry.PasswordChars.Length > 0)
                {
                    Array.Clear(entry.PasswordChars, 0, entry.PasswordChars.Length);
                }
            }

            _serverOverrides.Clear();
        }
    }

    public bool HasServerOverride(string? hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname))
        {
            return false;
        }

        lock (_sync)
        {
            return _serverOverrides.TryGetValue(hostname.Trim(), out var ov) &&
                   !string.IsNullOrWhiteSpace(ov.Username) &&
                   ov.PasswordChars.Length > 0;
        }
    }

    public bool TryGetServerOverrideUsername(string? hostname, out string username)
    {
        username = string.Empty;
        if (string.IsNullOrWhiteSpace(hostname))
        {
            return false;
        }

        lock (_sync)
        {
            if (_serverOverrides.TryGetValue(hostname.Trim(), out var ov) &&
                !string.IsNullOrWhiteSpace(ov.Username) &&
                ov.PasswordChars.Length > 0)
            {
                username = ov.Username;
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Resolves effective remote credentials for a specific server:
    /// per-server override first, falling back to profile default Connect As, then Windows Login (null).
    /// </summary>
    public (string? Username, ReadOnlyMemory<char> Password) ResolveForServer(string? hostname)
    {
        lock (_sync)
        {
            if (!string.IsNullOrWhiteSpace(hostname) &&
                _serverOverrides.TryGetValue(hostname.Trim(), out var ov) &&
                !string.IsNullOrWhiteSpace(ov.Username) &&
                ov.PasswordChars.Length > 0)
            {
                return (ov.Username, ov.PasswordChars);
            }

            if (!string.IsNullOrWhiteSpace(_username) && _passwordChars.Length > 0)
            {
                return (_username, _passwordChars);
            }

            return (null, ReadOnlyMemory<char>.Empty);
        }
    }

    /// <summary>
    /// Clears only the profile-level default Connect As credentials while preserving per-server overrides.
    /// </summary>
    public void ClearProfileDefault()
    {
        lock (_sync)
        {
            ClearProfileDefaultLocked();
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            ClearProfileDefaultLocked();
            foreach (var entry in _serverOverrides.Values)
            {
                if (entry.PasswordChars.Length > 0)
                {
                    Array.Clear(entry.PasswordChars, 0, entry.PasswordChars.Length);
                }
            }

            _serverOverrides.Clear();
        }
    }

    public void Dispose() => Clear();

    private void ClearProfileDefaultLocked()
    {
        if (_passwordChars.Length > 0)
        {
            Array.Clear(_passwordChars, 0, _passwordChars.Length);
            _passwordChars = Array.Empty<char>();
        }

        _username = string.Empty;
    }
}
