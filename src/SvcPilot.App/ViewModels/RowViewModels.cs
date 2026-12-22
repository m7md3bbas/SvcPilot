using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.App.ViewModels;

public sealed record ServerFilterOption(string Hostname, string Label)
{
    public override string ToString() => Label;
}

public sealed record TeamLockModeOption(TeamLockMode Mode, string Title, string Description)
{
    public override string ToString() => Title;
}

public sealed record WaveOption(int Wave, string ShortLabel, string Description)
{
    public override string ToString() => ShortLabel;
}

public sealed class ActiveLockRowViewModel
{
    public ActiveLockRowViewModel(LockLease model)
    {
        Model = model;
    }

    public LockLease Model { get; }

    public string ResourceBadge => Model.ResourceType.Equals("Account", StringComparison.OrdinalIgnoreCase)
        ? "AD Account"
        : "Server";

    public string ResourceKey => Model.ResourceKey;
    public string HolderText => $"{Model.LockedBy} on {Model.Machine}";
    public string LocationText => Model.HostLocation;

    public string RemainingText
    {
        get
        {
            var remaining = Model.GetRemaining(DateTime.UtcNow);
            if (remaining <= TimeSpan.Zero)
            {
                return "Expiring now";
            }

            return remaining.TotalMinutes >= 1
                ? $"{(int)remaining.TotalMinutes}m {remaining.Seconds}s left"
                : $"{Math.Max(1, remaining.Seconds)}s left";
        }
    }
}

public sealed class ServerRowViewModel : ViewModelBase
{
    private bool _enabled;
    private int _executionWave;
    private string _customAuthUsername = string.Empty;
    private bool _isCustomAuthRemembered;
    private string _scanStatus = "Not scanned";
    private bool _hasError;
    private int _matchedCount;
    private bool _isScanning;

    public ServerRowViewModel(TargetServer model)
    {
        Model = model;
        _enabled = model.Enabled;
        _executionWave = TargetServer.NormalizeWave(model.ExecutionWave);
    }

    public TargetServer Model { get; }

    public string Hostname => Model.Hostname;
    public string DisplayName => Model.DisplayName;
    public string EnvironmentTag => Model.EnvironmentTag;
    public string EffectiveLabel => Model.EffectiveLabel;

    public string CustomAuthUsername
    {
        get => _customAuthUsername;
        set
        {
            var normalized = value?.Trim() ?? string.Empty;
            if (SetProperty(ref _customAuthUsername, normalized))
            {
                OnPropertyChanged(nameof(HasCustomAuth));
                OnPropertyChanged(nameof(AuthDisplayText));
                OnPropertyChanged(nameof(AuthTooltip));
            }
        }
    }

    public bool IsCustomAuthRemembered
    {
        get => _isCustomAuthRemembered;
        set
        {
            if (SetProperty(ref _isCustomAuthRemembered, value))
            {
                OnPropertyChanged(nameof(AuthTooltip));
            }
        }
    }

    public bool HasCustomAuth => !string.IsNullOrWhiteSpace(_customAuthUsername);
    public string AuthDisplayText => HasCustomAuth ? _customAuthUsername : "Profile Default";
    public string AuthTooltip => HasCustomAuth
        ? $"Server-specific login: {_customAuthUsername} ({(_isCustomAuthRemembered ? "Remembered via Windows DPAPI" : "Session-only")}). Click to change or reset to Profile Default."
        : "Inheriting profile default Connect As / Windows Login. Click to set a dedicated login for this server only.";

    public int ExecutionWave
    {
        get => _executionWave;
        set
        {
            var normalized = TargetServer.NormalizeWave(value);
            if (SetProperty(ref _executionWave, normalized))
            {
                Model.ExecutionWave = normalized;
            }
        }
    }

    public bool Enabled
    {
        get => _enabled;
        set
        {
            if (SetProperty(ref _enabled, value))
            {
                Model.Enabled = value;
            }
        }
    }

    public string ScanStatus
    {
        get => _scanStatus;
        set => SetProperty(ref _scanStatus, value);
    }

    public bool HasError
    {
        get => _hasError;
        set => SetProperty(ref _hasError, value);
    }

    public int MatchedCount
    {
        get => _matchedCount;
        set => SetProperty(ref _matchedCount, value);
    }

    public bool IsScanning
    {
        get => _isScanning;
        set => SetProperty(ref _isScanning, value);
    }
}

public sealed class ServiceRowViewModel : ViewModelBase
{
    private bool _isSelected;
    private string _state;
    private string _lastActionResult = string.Empty;
    private bool? _lastActionSuccess;

    public ServiceRowViewModel(ServiceItem model)
    {
        Model = model;
        _state = model.State;
    }

    public ServiceItem Model { get; }

    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }

    public string ServerName => Model.ServerName;
    public string ServerLabel => Model.ServerLabel;
    public string ServerDisplayPrimary => Model.EffectiveServerTitle;
    public bool HasDistinctServerLabel =>
        !string.IsNullOrWhiteSpace(Model.ServerLabel) &&
        !Model.ServerLabel.Equals(Model.ServerName, StringComparison.OrdinalIgnoreCase);

    public string ServiceName => Model.ServiceName;
    public string DisplayName => Model.DisplayName;

    public string AccountName
    {
        get => Model.AccountName;
        set
        {
            var normalized = value?.Trim() ?? string.Empty;
            if (string.Equals(Model.AccountName, normalized, StringComparison.Ordinal))
            {
                return;
            }

            Model.AccountName = normalized;
            Model.IsGmsaAccount = AccountMatcher.IsGmsaAccount(normalized);
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsGmsaAccount));
        }
    }

    public string StartMode => Model.StartMode;
    public ServiceKind Kind => Model.Kind;
    public string KindLabel => Model.KindLabel;
    public string ShortKindLabel => Model.ShortKindLabel;
    public string GmsaMigrationHint => Model.GmsaMigrationHint;
    public string DependentSummary => Model.DependentSummary;
    public bool HasDependents => Model.DependentServices.Count > 0;
    public string UpdateStrategyLabel => Model.UpdateStrategyLabel;
    public bool IsAutomatic => Model.IsAutomatic;
    public bool IsGmsaAccount => Model.IsGmsaAccount;

    public string SecondaryNote => !string.IsNullOrWhiteSpace(LastActionResult)
        ? LastActionResult
        : HasDependents
            ? $"Dependents: {DependentSummary} • {GmsaMigrationHint}"
            : GmsaMigrationHint;

    public string State
    {
        get => _state;
        set
        {
            if (SetProperty(ref _state, value))
            {
                Model.State = value;
                OnPropertyChanged(nameof(IsStoppedAutoAlert));
            }
        }
    }

    public bool IsStoppedAutoAlert =>
        Model.IsAutomatic && !State.Equals("Running", StringComparison.OrdinalIgnoreCase);

    public string LastActionResult
    {
        get => _lastActionResult;
        set
        {
            if (SetProperty(ref _lastActionResult, value))
            {
                OnPropertyChanged(nameof(SecondaryNote));
            }
        }
    }

    public bool? LastActionSuccess
    {
        get => _lastActionSuccess;
        set => SetProperty(ref _lastActionSuccess, value);
    }
}
