using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Windows;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.App.ViewModels;

public sealed record TimeZoneOption(string Id, string DisplayLabel)
{
    public override string ToString() => DisplayLabel;
}

/// <summary>
/// ViewModel for the Desktop "VM Automation" tab: visually configures <c>automation.json</c>,
/// syncs server inventories, manages DPAPI machine vault slots, controls <c>SvcPilotService</c>,
/// and streams read-only preflight / test-email / demo output from the local <c>SvcPilot.Service.exe</c>
/// CLI so <c>SvcPilot.exe</c> remains 100% offline.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class AutomationViewModel : ViewModelBase
{
    private readonly Func<IReadOnlyList<TargetServer>> _getDesktopServers;
    private readonly Func<string> _getDesktopTargetAccount;
    private readonly Func<bool> _getIsElevated;
    private readonly Action<string> _setGlobalStatus;
    private readonly Action<string> _logActivity;
    private readonly Action? _onStagedUpdateChanged;
    private readonly Func<string, string, Task>? _onLiveRotationSucceeded;

    private AutomationConfig _loadedConfig = new();
    private bool _suppressDirtyTracking;
    private bool _hasUnsavedChanges;
    private bool _isRunningAction;
    private bool _isDiagnosticsExpanded;
    private VmServiceInstanceOption? _selectedInstance;

    // Service & instance metadata
    private string _serviceName = VmServiceController.DefaultServiceName;
    private string _configFilePath = Path.Combine(AutomationConfig.DefaultBaseDirectory, "automation.json");
    private string _serviceExePath = string.Empty;
    private bool _isServiceInstalled;
    private bool _isServiceRunning;
    private string _serviceStateLabel = "Not Installed";
    private string _serviceVersionLabel = string.Empty;
    private string _heartbeatSummary = "Click Refresh to inspect local VM service status.";
    private string _lastCycleSummary = string.Empty;
    private bool _hasIncompleteJob;
    private string _incompleteJobSummary = string.Empty;
    private string _configWarning = string.Empty;
    private int _syncedEnabledServers;
    private int _syncedTotalServers;

    // Vault status & compact inline verification badges
    private bool _hasAdSecret;
    private string _adSecretUser = string.Empty;
    private string _adVerifyBadgeText = string.Empty;
    private string _adVerifyTooltip = string.Empty;
    private string _adVerifyErrorText = string.Empty;
    private HealthSeverity _adVerifySeverity = HealthSeverity.Unknown;
    private bool _hasSmtpSecret;
    private string _smtpSecretUser = string.Empty;
    private string _smtpVerifyBadgeText = string.Empty;
    private string _smtpVerifyTooltip = string.Empty;
    private string _smtpVerifyErrorText = string.Empty;
    private HealthSeverity _smtpVerifySeverity = HealthSeverity.Unknown;
    private bool _hasConnectAsSecret;
    private string _connectAsSecretUser = string.Empty;
    private string _testEmailBadgeText = string.Empty;
    private string _testEmailTooltip = string.Empty;
    private string _testEmailErrorText = string.Empty;
    private HealthSeverity _testEmailSeverity = HealthSeverity.Unknown;

    // Pro Recipients editor
    private string _newRecipientInput = string.Empty;
    private string _recipientFeedbackText = string.Empty;
    private HealthSeverity _recipientFeedbackSeverity = HealthSeverity.Unknown;

    // Schedule & rotation config
    private bool _automationEnabled;
    private string _targetAccount = string.Empty;
    private DayOfWeek _preferredRotationDay = DayOfWeek.Friday;
    private int _rotationWindowStartHour = 2;
    private int _rotationWindowEndHour = 5;
    private TimeZoneOption _selectedTimeZone;
    private int _rotateDaysAtMost = 7;
    private int _emergencyAlertDays = 2;
    private bool _notifyOnMissedWindow = true;
    private int _checkIntervalMinutes = 30;
    private int _maxParallelServers = 4;
    private int _postVerificationDelaySeconds = 60;
    private int _maxReconciliationAttempts = 6;
    private int _auditRetentionDays = 90;
    private bool _restartAffectedServices = true;
    private bool _retryStoppedAutoServices = true;
    private string _preferredDomainController = string.Empty;

    // Email config
    private bool _emailEnabled;
    private string _smtpHost = string.Empty;
    private int _smtpPort = 587;
    private bool _useStartTls = true;
    private string _fromAddress = string.Empty;
    private string _smtpUsername = string.Empty;
    private string _recipientsText = string.Empty;
    private bool _includeNewPasswordInEmail;
    private bool _attachAuditCsv = true;

    // Background release updates (downloaded & SHA-256 verified by SvcPilot.Service.exe)
    private bool _updateCheckEnabled = true;
    private bool _autoDownloadUpdates = true;
    private string _updateSourceUrl = UpdateCheckConfig.DefaultGitHubLatestUrl;
    private int _updateCheckIntervalHours = 6;
    private bool _updateNotifyByEmail = false;

    // Output console
    private string _actionOutputText = string.Empty;
    private string _actionStatusBadge = string.Empty;

    public AutomationViewModel(
        Func<IReadOnlyList<TargetServer>> getDesktopServers,
        Func<string> getDesktopTargetAccount,
        Func<bool> getIsElevated,
        Action<string> setGlobalStatus,
        Action<string> logActivity,
        Action? onStagedUpdateChanged = null,
        Func<string, string, Task>? onLiveRotationSucceeded = null)
    {
        _getDesktopServers = getDesktopServers;
        _getDesktopTargetAccount = getDesktopTargetAccount;
        _getIsElevated = getIsElevated;
        _setGlobalStatus = setGlobalStatus;
        _logActivity = logActivity;
        _onStagedUpdateChanged = onStagedUpdateChanged;
        _onLiveRotationSucceeded = onLiveRotationSucceeded;

        Instances = new ObservableCollection<VmServiceInstanceOption>();
        Recipients = new ObservableCollection<string>();
        DaysOfWeekOptions = Enum.GetValues<DayOfWeek>();
        HourOptions = Enumerable.Range(0, 24).ToArray();
        ParallelServerOptions = [1, 2, 4, 6, 8, 12, 16];

        var tzList = new List<TimeZoneOption>
        {
            new(string.Empty, $"Local VM Time ({TimeZoneInfo.Local.DisplayName})")
        };
        foreach (var tz in TimeZoneInfo.GetSystemTimeZones())
        {
            tzList.Add(new TimeZoneOption(tz.Id, $"{tz.DisplayName} [{tz.Id}]"));
        }

        TimeZoneOptions = tzList;
        _selectedTimeZone = tzList[0];

        RefreshCommand = new RelayCommand(RefreshAll, () => !IsRunningAction);
        SaveConfigCommand = new RelayCommand(() => SaveConfiguration(showBanner: true), () => !IsRunningAction);
        SyncServersCommand = new RelayCommand(SyncServersFromDesktopProfile, () => !IsRunningAction);
        StartServiceCommand = new AsyncRelayCommand(() => ControlServiceAsync("Start"), () => !IsRunningAction && IsServiceInstalled && !IsServiceRunning);
        StopServiceCommand = new AsyncRelayCommand(() => ControlServiceAsync("Stop"), () => !IsRunningAction && IsServiceInstalled && IsServiceRunning);
        RestartServiceCommand = new AsyncRelayCommand(() => ControlServiceAsync("Restart"), () => !IsRunningAction && IsServiceInstalled);
        InstallOrUpgradeServiceCommand = new AsyncRelayCommand(InstallOrUpgradeServiceAsync, () => !IsRunningAction && HasServiceExe);
        RunPreflightCommand = new AsyncRelayCommand(() => RunCliCheckAsync("Preflight Check (Read-Only)", "--preflight-check"), () => !IsRunningAction && HasServiceExe);
        RunTestEmailCommand = new AsyncRelayCommand(RunInlineTestEmailAsync, () => !IsRunningAction && HasServiceExe);
        VerifyAdAuthCommand = new AsyncRelayCommand(VerifyAdAuthAsync, () => !IsRunningAction && HasServiceExe && HasAdSecret);
        VerifySmtpAuthCommand = new AsyncRelayCommand(VerifySmtpAuthAsync, () => !IsRunningAction && HasServiceExe);
        AddRecipientCommand = new RelayCommand(AddRecipientsFromInput, () => !IsRunningAction);
        RemoveRecipientCommand = new RelayCommand(param =>
        {
            if (param is string email)
            {
                RemoveRecipient(email);
            }
        });
        RunDemoRotationCommand = new AsyncRelayCommand(() => RunCliCheckAsync("Safe Demo Rotation", "--force-rotate --demo"), () => !IsRunningAction && HasServiceExe);
        RunHealthCommand = new AsyncRelayCommand(() => RunCliCheckAsync("Worker Health Check", "--health"), () => !IsRunningAction && HasServiceExe);
        RunCheckUpdateCommand = new AsyncRelayCommand(() => RunCliCheckAsync("Check & Download Update", "--check-update --stage"), () => !IsRunningAction && HasServiceExe);
        ClearOutputCommand = new RelayCommand(() => { ActionOutputText = string.Empty; ActionStatusBadge = string.Empty; });
        OpenDataFolderCommand = new RelayCommand(OpenDataFolder);
        OpenLogsFolderCommand = new RelayCommand(OpenLogsFolder);
    }

    public ObservableCollection<VmServiceInstanceOption> Instances { get; }
    public ObservableCollection<string> Recipients { get; }
    public IReadOnlyList<DayOfWeek> DaysOfWeekOptions { get; }
    public IReadOnlyList<int> HourOptions { get; }
    public IReadOnlyList<int> ParallelServerOptions { get; }
    public IReadOnlyList<TimeZoneOption> TimeZoneOptions { get; }

    public RelayCommand RefreshCommand { get; }
    public RelayCommand SaveConfigCommand { get; }
    public RelayCommand SyncServersCommand { get; }
    public AsyncRelayCommand StartServiceCommand { get; }
    public AsyncRelayCommand StopServiceCommand { get; }
    public AsyncRelayCommand RestartServiceCommand { get; }
    public AsyncRelayCommand InstallOrUpgradeServiceCommand { get; }
    public AsyncRelayCommand RunPreflightCommand { get; }
    public AsyncRelayCommand RunTestEmailCommand { get; }
    public AsyncRelayCommand VerifyAdAuthCommand { get; }
    public AsyncRelayCommand VerifySmtpAuthCommand { get; }
    public RelayCommand AddRecipientCommand { get; }
    public RelayCommand RemoveRecipientCommand { get; }
    public AsyncRelayCommand RunDemoRotationCommand { get; }
    public AsyncRelayCommand RunHealthCommand { get; }
    public AsyncRelayCommand RunCheckUpdateCommand { get; }
    public RelayCommand ClearOutputCommand { get; }
    public RelayCommand OpenDataFolderCommand { get; }
    public RelayCommand OpenLogsFolderCommand { get; }

    public bool IsElevated => _getIsElevated();
    public bool IsNotElevated => !IsElevated;

    public VmServiceInstanceOption? SelectedInstance
    {
        get => _selectedInstance;
        set
        {
            if (SetProperty(ref _selectedInstance, value) && value is not null)
            {
                _serviceName = value.ServiceName;
                _configFilePath = value.ConfigPath;
                if (!string.IsNullOrWhiteSpace(value.ExePath))
                {
                    _serviceExePath = value.ExePath;
                }

                OnPropertyChanged(nameof(ServiceName));
                OnPropertyChanged(nameof(ConfigFilePath));
                OnPropertyChanged(nameof(ServiceExePath));
                OnPropertyChanged(nameof(HasServiceExe));
                LoadConfigAndStatus();
            }
        }
    }

    public string ServiceName
    {
        get => _serviceName;
        set => SetProperty(ref _serviceName, value?.Trim() ?? VmServiceController.DefaultServiceName);
    }

    public string ConfigFilePath
    {
        get => _configFilePath;
        set => SetProperty(ref _configFilePath, value?.Trim() ?? string.Empty);
    }

    public string ServiceExePath
    {
        get => _serviceExePath;
        set
        {
            if (SetProperty(ref _serviceExePath, value?.Trim() ?? string.Empty))
            {
                OnPropertyChanged(nameof(HasServiceExe));
                OnPropertyChanged(nameof(ServiceExeMissing));
                OnPropertyChanged(nameof(CanRunLiveRotation));
                RaiseCommandStates();
            }
        }
    }

    public bool HasServiceExe => !string.IsNullOrWhiteSpace(_serviceExePath) && File.Exists(_serviceExePath);
    public bool ServiceExeMissing => !HasServiceExe;

    public bool IsServiceInstalled
    {
        get => _isServiceInstalled;
        private set
        {
            if (SetProperty(ref _isServiceInstalled, value))
            {
                OnPropertyChanged(nameof(IsServiceNotInstalled));
                OnPropertyChanged(nameof(InstallButtonLabel));
                RaiseCommandStates();
            }
        }
    }

    public bool IsServiceNotInstalled => !IsServiceInstalled;

    public bool IsServiceRunning
    {
        get => _isServiceRunning;
        private set
        {
            if (SetProperty(ref _isServiceRunning, value))
            {
                OnPropertyChanged(nameof(ServiceStatusSeverity));
                RaiseCommandStates();
            }
        }
    }

    public string InstallButtonLabel => IsServiceInstalled ? "Reinstall / Upgrade Service" : "Install Windows Service";

    public string ServiceStateLabel
    {
        get => _serviceStateLabel;
        private set => SetProperty(ref _serviceStateLabel, value);
    }

    public HealthSeverity ServiceStatusSeverity =>
        IsServiceRunning ? HealthSeverity.Healthy : (IsServiceInstalled ? HealthSeverity.Warning : HealthSeverity.Unknown);

    public string ServiceVersionLabel
    {
        get => _serviceVersionLabel;
        private set => SetProperty(ref _serviceVersionLabel, value);
    }

    public string HeartbeatSummary
    {
        get => _heartbeatSummary;
        private set => SetProperty(ref _heartbeatSummary, value);
    }

    public string LastCycleSummary
    {
        get => _lastCycleSummary;
        private set
        {
            if (SetProperty(ref _lastCycleSummary, value))
            {
                OnPropertyChanged(nameof(HasLastCycleSummary));
            }
        }
    }

    public bool HasLastCycleSummary => !string.IsNullOrWhiteSpace(_lastCycleSummary);

    public bool HasIncompleteJob
    {
        get => _hasIncompleteJob;
        private set => SetProperty(ref _hasIncompleteJob, value);
    }

    public string IncompleteJobSummary
    {
        get => _incompleteJobSummary;
        private set => SetProperty(ref _incompleteJobSummary, value);
    }

    public string ConfigWarning
    {
        get => _configWarning;
        private set
        {
            if (SetProperty(ref _configWarning, value))
            {
                OnPropertyChanged(nameof(HasConfigWarning));
            }
        }
    }

    public bool HasConfigWarning => !string.IsNullOrWhiteSpace(_configWarning);

    public int SyncedEnabledServersCount => _syncedEnabledServers;

    public string SyncedServersSummary =>
        $"{_syncedEnabledServers} enabled ({_syncedTotalServers} total) server(s) in {_loadedConfig.ServerInventoryPath}";

    public bool CanRunLiveRotation => HasServiceExe && HasAdSecret && !IsRunningAction && !IsNotElevated;

    public bool CanRelayBatchEmailReport =>
        HasServiceExe &&
        EmailEnabled &&
        !string.IsNullOrWhiteSpace(SmtpHost) &&
        !string.IsNullOrWhiteSpace(FromAddress) &&
        Recipients.Count > 0;

    public string BatchEmailSummary =>
        CanRelayBatchEmailReport
            ? $"{Recipients.Count} recipient(s) via {SmtpHost}"
            : string.Empty;

    public bool IsDiagnosticsExpanded
    {
        get => _isDiagnosticsExpanded;
        set => SetProperty(ref _isDiagnosticsExpanded, value);
    }

    // Vault badges
    public bool HasAdSecret
    {
        get => _hasAdSecret;
        private set
        {
            if (SetProperty(ref _hasAdSecret, value))
            {
                OnPropertyChanged(nameof(AdSecretStatusText));
                OnPropertyChanged(nameof(AdSecretSeverity));
                OnPropertyChanged(nameof(CanRunLiveRotation));
            }
        }
    }

    public string AdSecretUser => _adSecretUser;
    public string AdSecretStatusText => HasAdSecret ? $"Saved ({_adSecretUser})" : "Not configured";
    public HealthSeverity AdSecretSeverity => HasAdSecret ? HealthSeverity.Healthy : HealthSeverity.Critical;

    public string AdVerifyBadgeText
    {
        get => _adVerifyBadgeText;
        private set
        {
            if (SetProperty(ref _adVerifyBadgeText, value))
            {
                OnPropertyChanged(nameof(HasAdVerifyBadge));
            }
        }
    }

    public bool HasAdVerifyBadge => !string.IsNullOrWhiteSpace(_adVerifyBadgeText);

    public string AdVerifyTooltip
    {
        get => _adVerifyTooltip;
        private set => SetProperty(ref _adVerifyTooltip, value);
    }

    public string AdVerifyErrorText
    {
        get => _adVerifyErrorText;
        private set
        {
            if (SetProperty(ref _adVerifyErrorText, value))
            {
                OnPropertyChanged(nameof(HasAdVerifyError));
            }
        }
    }

    public bool HasAdVerifyError => !string.IsNullOrWhiteSpace(_adVerifyErrorText);

    public HealthSeverity AdVerifySeverity
    {
        get => _adVerifySeverity;
        private set => SetProperty(ref _adVerifySeverity, value);
    }

    public bool HasSmtpSecret
    {
        get => _hasSmtpSecret;
        private set
        {
            if (SetProperty(ref _hasSmtpSecret, value))
            {
                OnPropertyChanged(nameof(SmtpSecretStatusText));
                OnPropertyChanged(nameof(SmtpSecretSeverity));
            }
        }
    }

    public string SmtpSecretUser => _smtpSecretUser;
    public string SmtpSecretStatusText => HasSmtpSecret ? $"Saved ({_smtpSecretUser})" : "Not set";
    public HealthSeverity SmtpSecretSeverity => HasSmtpSecret ? HealthSeverity.Healthy : HealthSeverity.Unknown;

    public string SmtpVerifyBadgeText
    {
        get => _smtpVerifyBadgeText;
        private set
        {
            if (SetProperty(ref _smtpVerifyBadgeText, value))
            {
                OnPropertyChanged(nameof(HasSmtpVerifyBadge));
            }
        }
    }

    public bool HasSmtpVerifyBadge => !string.IsNullOrWhiteSpace(_smtpVerifyBadgeText);

    public string SmtpVerifyTooltip
    {
        get => _smtpVerifyTooltip;
        private set => SetProperty(ref _smtpVerifyTooltip, value);
    }

    public string SmtpVerifyErrorText
    {
        get => _smtpVerifyErrorText;
        private set
        {
            if (SetProperty(ref _smtpVerifyErrorText, value))
            {
                OnPropertyChanged(nameof(HasSmtpVerifyError));
            }
        }
    }

    public bool HasSmtpVerifyError => !string.IsNullOrWhiteSpace(_smtpVerifyErrorText);

    public HealthSeverity SmtpVerifySeverity
    {
        get => _smtpVerifySeverity;
        private set => SetProperty(ref _smtpVerifySeverity, value);
    }

    public string TestEmailBadgeText
    {
        get => _testEmailBadgeText;
        private set
        {
            if (SetProperty(ref _testEmailBadgeText, value))
            {
                OnPropertyChanged(nameof(HasTestEmailBadge));
            }
        }
    }

    public bool HasTestEmailBadge => !string.IsNullOrWhiteSpace(_testEmailBadgeText);

    public string TestEmailTooltip
    {
        get => _testEmailTooltip;
        private set => SetProperty(ref _testEmailTooltip, value);
    }

    public string TestEmailErrorText
    {
        get => _testEmailErrorText;
        private set
        {
            if (SetProperty(ref _testEmailErrorText, value))
            {
                OnPropertyChanged(nameof(HasTestEmailError));
            }
        }
    }

    public bool HasTestEmailError => !string.IsNullOrWhiteSpace(_testEmailErrorText);

    public HealthSeverity TestEmailSeverity
    {
        get => _testEmailSeverity;
        private set => SetProperty(ref _testEmailSeverity, value);
    }

    public string NewRecipientInput
    {
        get => _newRecipientInput;
        set => SetProperty(ref _newRecipientInput, value);
    }

    public string RecipientFeedbackText
    {
        get => _recipientFeedbackText;
        private set
        {
            if (SetProperty(ref _recipientFeedbackText, value))
            {
                OnPropertyChanged(nameof(HasRecipientFeedback));
            }
        }
    }

    public bool HasRecipientFeedback => !string.IsNullOrWhiteSpace(_recipientFeedbackText);

    public HealthSeverity RecipientFeedbackSeverity
    {
        get => _recipientFeedbackSeverity;
        private set => SetProperty(ref _recipientFeedbackSeverity, value);
    }

    public string RecipientsCountLabel => Recipients.Count switch
    {
        0 => "No recipients added yet",
        1 => "1 recipient configured",
        _ => $"{Recipients.Count} recipients configured"
    };

    public bool HasNoRecipients => Recipients.Count == 0;

    public bool HasConnectAsSecret
    {
        get => _hasConnectAsSecret;
        private set
        {
            if (SetProperty(ref _hasConnectAsSecret, value))
            {
                OnPropertyChanged(nameof(ConnectAsSecretStatusText));
                OnPropertyChanged(nameof(ConnectAsSecretSeverity));
            }
        }
    }

    public string ConnectAsSecretUser => _connectAsSecretUser;
    public string ConnectAsSecretStatusText => HasConnectAsSecret ? $"Saved ({_connectAsSecretUser})" : "Optional (uses AD account)";
    public HealthSeverity ConnectAsSecretSeverity => HasConnectAsSecret ? HealthSeverity.Healthy : HealthSeverity.Unknown;

    // Editable Schedule & Config Properties
    public bool AutomationEnabled
    {
        get => _automationEnabled;
        set { if (SetProperty(ref _automationEnabled, value)) MarkDirty(); }
    }

    public string TargetAccount
    {
        get => _targetAccount;
        set { if (SetProperty(ref _targetAccount, value)) MarkDirty(); }
    }

    public DayOfWeek PreferredRotationDay
    {
        get => _preferredRotationDay;
        set { if (SetProperty(ref _preferredRotationDay, value)) MarkDirty(); }
    }

    public int RotationWindowStartHour
    {
        get => _rotationWindowStartHour;
        set { if (SetProperty(ref _rotationWindowStartHour, value)) MarkDirty(); }
    }

    public int RotationWindowEndHour
    {
        get => _rotationWindowEndHour;
        set { if (SetProperty(ref _rotationWindowEndHour, value)) MarkDirty(); }
    }

    public TimeZoneOption SelectedTimeZone
    {
        get => _selectedTimeZone;
        set { if (value is not null && SetProperty(ref _selectedTimeZone, value)) MarkDirty(); }
    }

    public int RotateDaysAtMost
    {
        get => _rotateDaysAtMost;
        set { if (SetProperty(ref _rotateDaysAtMost, Math.Clamp(value, AutomationConfig.MinRotateWhenDaysLeft, AutomationConfig.MaxRotateWhenDaysLeft))) MarkDirty(); }
    }

    public int EmergencyAlertDays
    {
        get => _emergencyAlertDays;
        set { if (SetProperty(ref _emergencyAlertDays, Math.Clamp(value, 0, 14))) MarkDirty(); }
    }

    public bool NotifyOnMissedWindow
    {
        get => _notifyOnMissedWindow;
        set { if (SetProperty(ref _notifyOnMissedWindow, value)) MarkDirty(); }
    }

    public int CheckIntervalMinutes
    {
        get => _checkIntervalMinutes;
        set { if (SetProperty(ref _checkIntervalMinutes, Math.Clamp(value, 5, 1440))) MarkDirty(); }
    }

    public int MaxParallelServers
    {
        get => _maxParallelServers;
        set { if (SetProperty(ref _maxParallelServers, Math.Clamp(value, 1, 16))) MarkDirty(); }
    }

    public int PostVerificationDelaySeconds
    {
        get => _postVerificationDelaySeconds;
        set { if (SetProperty(ref _postVerificationDelaySeconds, Math.Clamp(value, 0, 300))) MarkDirty(); }
    }

    public int MaxReconciliationAttempts
    {
        get => _maxReconciliationAttempts;
        set { if (SetProperty(ref _maxReconciliationAttempts, Math.Clamp(value, 1, 50))) MarkDirty(); }
    }

    public int AuditRetentionDays
    {
        get => _auditRetentionDays;
        set { if (SetProperty(ref _auditRetentionDays, Math.Clamp(value, 0, 3650))) MarkDirty(); }
    }

    public bool RestartAffectedServices
    {
        get => _restartAffectedServices;
        set { if (SetProperty(ref _restartAffectedServices, value)) MarkDirty(); }
    }

    public bool RetryStoppedAutoServices
    {
        get => _retryStoppedAutoServices;
        set { if (SetProperty(ref _retryStoppedAutoServices, value)) MarkDirty(); }
    }

    public string PreferredDomainController
    {
        get => _preferredDomainController;
        set { if (SetProperty(ref _preferredDomainController, value)) MarkDirty(); }
    }

    // Editable Email Properties
    public bool EmailEnabled
    {
        get => _emailEnabled;
        set { if (SetProperty(ref _emailEnabled, value)) MarkDirty(); }
    }

    public string SmtpHost
    {
        get => _smtpHost;
        set { if (SetProperty(ref _smtpHost, value)) MarkDirty(); }
    }

    public int SmtpPort
    {
        get => _smtpPort;
        set { if (SetProperty(ref _smtpPort, Math.Clamp(value, 1, 65535))) MarkDirty(); }
    }

    public bool UseStartTls
    {
        get => _useStartTls;
        set { if (SetProperty(ref _useStartTls, value)) MarkDirty(); }
    }

    public string FromAddress
    {
        get => _fromAddress;
        set { if (SetProperty(ref _fromAddress, value)) MarkDirty(); }
    }

    public string SmtpUsername
    {
        get => _smtpUsername;
        set { if (SetProperty(ref _smtpUsername, value)) MarkDirty(); }
    }

    public string RecipientsText
    {
        get => _recipientsText;
        set
        {
            if (SetProperty(ref _recipientsText, value))
            {
                SyncRecipientsCollectionFromText(value);
                MarkDirty();
            }
        }
    }

    public bool IncludeNewPasswordInEmail
    {
        get => _includeNewPasswordInEmail;
        set { if (SetProperty(ref _includeNewPasswordInEmail, value)) MarkDirty(); }
    }

    public bool AttachAuditCsv
    {
        get => _attachAuditCsv;
        set { if (SetProperty(ref _attachAuditCsv, value)) MarkDirty(); }
    }

    public bool UpdateCheckEnabled
    {
        get => _updateCheckEnabled;
        set { if (SetProperty(ref _updateCheckEnabled, value)) MarkDirty(); }
    }

    public bool AutoDownloadUpdates
    {
        get => _autoDownloadUpdates;
        set { if (SetProperty(ref _autoDownloadUpdates, value)) MarkDirty(); }
    }

    public string UpdateSourceUrl
    {
        get => _updateSourceUrl;
        set { if (SetProperty(ref _updateSourceUrl, value)) MarkDirty(); }
    }

    public int UpdateCheckIntervalHours
    {
        get => _updateCheckIntervalHours;
        set { if (SetProperty(ref _updateCheckIntervalHours, Math.Clamp(value, 1, 168))) MarkDirty(); }
    }

    public bool UpdateNotifyByEmail
    {
        get => _updateNotifyByEmail;
        set { if (SetProperty(ref _updateNotifyByEmail, value)) MarkDirty(); }
    }

    public bool HasUnsavedChanges
    {
        get => _hasUnsavedChanges;
        private set => SetProperty(ref _hasUnsavedChanges, value);
    }

    public bool IsRunningAction
    {
        get => _isRunningAction;
        private set
        {
            if (SetProperty(ref _isRunningAction, value))
            {
                OnPropertyChanged(nameof(IsNotRunningAction));
                OnPropertyChanged(nameof(CanRunLiveRotation));
                RaiseCommandStates();
            }
        }
    }

    public bool IsNotRunningAction => !IsRunningAction;

    public string ActionOutputText
    {
        get => _actionOutputText;
        private set
        {
            if (SetProperty(ref _actionOutputText, value))
            {
                OnPropertyChanged(nameof(HasActionOutput));
            }
        }
    }

    public bool HasActionOutput => !string.IsNullOrWhiteSpace(_actionOutputText);

    public string ActionStatusBadge
    {
        get => _actionStatusBadge;
        private set => SetProperty(ref _actionStatusBadge, value);
    }

    public void RefreshAll()
    {
        var previousService = _selectedInstance?.ServiceName ?? _serviceName;
        var discovered = VmServiceController.DiscoverInstances();

        Instances.Clear();
        foreach (var item in discovered)
        {
            Instances.Add(item);
        }

        var match = Instances.FirstOrDefault(i => i.ServiceName.Equals(previousService, StringComparison.OrdinalIgnoreCase))
                    ?? Instances.FirstOrDefault();

        _selectedInstance = match;
        OnPropertyChanged(nameof(SelectedInstance));
        if (match is not null)
        {
            _serviceName = match.ServiceName;
            _configFilePath = match.ConfigPath;
            if (string.IsNullOrWhiteSpace(_serviceExePath) || !File.Exists(_serviceExePath))
            {
                _serviceExePath = match.ExePath ?? VmServiceController.DiscoverServiceExecutablePath(null) ?? string.Empty;
            }
        }

        OnPropertyChanged(nameof(ServiceName));
        OnPropertyChanged(nameof(ConfigFilePath));
        OnPropertyChanged(nameof(ServiceExePath));
        OnPropertyChanged(nameof(HasServiceExe));
        OnPropertyChanged(nameof(ServiceExeMissing));

        LoadConfigAndStatus();
    }

    public void AddOrSwitchCustomInstance(string instanceSuffix)
    {
        var clean = instanceSuffix.Trim();
        var svcName = string.IsNullOrWhiteSpace(clean)
            ? VmServiceController.DefaultServiceName
            : $"{VmServiceController.DefaultServiceName}-{clean}";
        var cfgDir = string.IsNullOrWhiteSpace(clean)
            ? AutomationConfig.DefaultBaseDirectory
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), $"SvcPilot-{clean}");
        var cfgPath = Path.Combine(cfgDir, "automation.json");

        var existing = Instances.FirstOrDefault(i => i.ServiceName.Equals(svcName, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            existing = new VmServiceInstanceOption(svcName, $"{svcName} ({cfgDir})", cfgPath, _serviceExePath);
            Instances.Add(existing);
        }

        SelectedInstance = existing;
    }

    public void LoadConfigAndStatus()
    {
        var snap = VmServiceController.QueryStatus(_serviceName, _configFilePath, _serviceExePath);
        if (!string.IsNullOrWhiteSpace(snap.ServiceExePath) && string.IsNullOrWhiteSpace(_serviceExePath))
        {
            _serviceExePath = snap.ServiceExePath;
            OnPropertyChanged(nameof(ServiceExePath));
            OnPropertyChanged(nameof(HasServiceExe));
            OnPropertyChanged(nameof(ServiceExeMissing));
        }

        IsServiceInstalled = snap.IsInstalled;
        IsServiceRunning = snap.IsRunning;
        ServiceStateLabel = snap.ServiceStateLabel;
        ServiceVersionLabel = string.IsNullOrWhiteSpace(snap.ServiceVersion) ? string.Empty : $"v{snap.ServiceVersion}";
        HeartbeatSummary = snap.HeartbeatSummary;
        LastCycleSummary = snap.LastCycleSummary;
        HasIncompleteJob = snap.HasIncompleteJob;
        IncompleteJobSummary = snap.IncompleteJobSummary;
        ConfigWarning = string.IsNullOrWhiteSpace(snap.ConfigParseWarning)
            ? string.Empty
            : $"Could not parse existing automation.json ({snap.ConfigParseWarning}). Click Save Configuration to write a clean file.";

        _adSecretUser = snap.AdSecretUsername;
        HasAdSecret = snap.HasAdSecret;
        OnPropertyChanged(nameof(AdSecretStatusText));

        _smtpSecretUser = snap.SmtpSecretUsername;
        HasSmtpSecret = snap.HasSmtpSecret;
        OnPropertyChanged(nameof(SmtpSecretStatusText));

        _connectAsSecretUser = snap.ConnectAsSecretUsername;
        HasConnectAsSecret = snap.HasConnectAsSecret;
        OnPropertyChanged(nameof(ConnectAsSecretStatusText));

        _syncedEnabledServers = snap.SyncedEnabledServerCount;
        _syncedTotalServers = snap.SyncedTotalServerCount;

        var store = new AutomationConfigStore(_configFilePath);
        store.TryLoad(out var cfg, out _);
        _loadedConfig = cfg;

        _suppressDirtyTracking = true;
        try
        {
            AutomationEnabled = cfg.Enabled;
            var desktopAcct = _getDesktopTargetAccount();
            TargetAccount = !string.IsNullOrWhiteSpace(cfg.TargetAccount)
                ? cfg.TargetAccount
                : (!string.IsNullOrWhiteSpace(desktopAcct) && !desktopAcct.Equals(@"CONTOSO\svc_bi_prod", StringComparison.OrdinalIgnoreCase)
                    ? desktopAcct
                    : string.Empty);
            PreferredRotationDay = cfg.PreferredRotationDay;
            RotationWindowStartHour = Math.Clamp(cfg.RotationWindowStartHour, 0, 23);
            RotationWindowEndHour = Math.Clamp(cfg.RotationWindowEndHour, 0, 23);
            SelectedTimeZone = TimeZoneOptions.FirstOrDefault(t =>
                t.Id.Equals(cfg.TimeZoneId ?? string.Empty, StringComparison.OrdinalIgnoreCase)) ?? TimeZoneOptions[0];
            RotateDaysAtMost = Math.Clamp(cfg.RotateOnPreferredDayWhenDaysLeftAtMost, AutomationConfig.MinRotateWhenDaysLeft, AutomationConfig.MaxRotateWhenDaysLeft);
            EmergencyAlertDays = Math.Clamp(cfg.EmergencyAlertDaysLeftThreshold, 0, 14);
            NotifyOnMissedWindow = cfg.NotifyOnMissedWindow;
            CheckIntervalMinutes = Math.Clamp(cfg.CheckIntervalMinutes, 5, 1440);
            MaxParallelServers = Math.Clamp(cfg.MaxParallelServers, 1, 16);
            PostVerificationDelaySeconds = Math.Clamp(cfg.PostRotationVerificationDelaySeconds, 0, 300);
            MaxReconciliationAttempts = Math.Clamp(cfg.MaxReconciliationAttempts, 1, 50);
            AuditRetentionDays = Math.Clamp(cfg.AuditRetentionDays, 0, 3650);
            RestartAffectedServices = cfg.RestartAffectedServices;
            RetryStoppedAutoServices = cfg.RetryStoppedAutoServicesAfterVerification;
            PreferredDomainController = cfg.PreferredDomainController ?? string.Empty;

            EmailEnabled = cfg.Email.Enabled;
            SmtpHost = cfg.Email.SmtpHost ?? string.Empty;
            SmtpPort = Math.Clamp(cfg.Email.SmtpPort, 1, 65535);
            UseStartTls = cfg.Email.UseStartTls;
            FromAddress = cfg.Email.FromAddress ?? string.Empty;
            SmtpUsername = cfg.Email.SmtpUsername ?? string.Empty;
            RecipientsText = string.Join(Environment.NewLine, cfg.Email.ToAddresses ?? new List<string>());
            SyncRecipientsCollectionFromText(RecipientsText);
            IncludeNewPasswordInEmail = cfg.Email.IncludeNewPasswordInEmail;
            AttachAuditCsv = cfg.Email.AttachAuditCsv;

            var upd = cfg.UpdateCheck ?? new UpdateCheckConfig();
            UpdateCheckEnabled = upd.Enabled;
            AutoDownloadUpdates = upd.AutoDownloadInBackground;
            UpdateSourceUrl = string.IsNullOrWhiteSpace(upd.SourceUrlOrPath)
                ? UpdateCheckConfig.DefaultGitHubLatestUrl
                : upd.SourceUrlOrPath;
            UpdateCheckIntervalHours = Math.Clamp(upd.CheckIntervalHours, 1, 168);
            UpdateNotifyByEmail = upd.NotifyByEmail;
        }
        finally
        {
            _suppressDirtyTracking = false;
        }

        HasUnsavedChanges = false;
        OnPropertyChanged(nameof(SyncedServersSummary));
        RaiseCommandStates();
    }

    public bool SaveConfiguration(bool showBanner = false)
    {
        try
        {
            var store = new AutomationConfigStore(_configFilePath);
            var cfg = BuildConfigFromForm();
            store.Save(cfg);
            _loadedConfig = cfg;
            HasUnsavedChanges = false;
            ConfigWarning = string.Empty;

            var msg = $"Saved VM automation configuration cleanly to {store.FilePath}.";
            _setGlobalStatus(msg);
            _logActivity(msg);
            if (showBanner)
            {
                ActionStatusBadge = "Saved";
                ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            }

            return true;
        }
        catch (Exception ex)
        {
            var err = $"Could not save automation.json (run SvcPilot as Administrator if editing ProgramData): {ex.Message}";
            _setGlobalStatus(err);
            ActionStatusBadge = "Error";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] ERROR: {err}";
            return false;
        }
    }

    public void SyncServersFromDesktopProfile()
    {
        var desktopServers = _getDesktopServers();
        if (desktopServers.Count == 0)
        {
            ActionStatusBadge = "Warning";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] No servers found in the current Desktop Servers tab. Add servers in the Servers tab first.";
            return;
        }

        try
        {
            var targetPath = _loadedConfig.ServerInventoryPath;
            var store = new ServerInventoryStore(targetPath);
            store.Save(desktopServers);

            _syncedTotalServers = desktopServers.Count;
            _syncedEnabledServers = desktopServers.Count(s => s.Enabled);
            OnPropertyChanged(nameof(SyncedServersSummary));

            var msg = $"Synced {_syncedEnabledServers} enabled ({_syncedTotalServers} total) server(s) with Wave assignments to {targetPath}.";
            _setGlobalStatus(msg);
            _logActivity(msg);
            ActionStatusBadge = "Synced";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] {msg}";
        }
        catch (Exception ex)
        {
            var err = $"Could not write servers.json (run SvcPilot as Administrator): {ex.Message}";
            ActionStatusBadge = "Error";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] ERROR: {err}";
        }
    }

    public (bool Success, string Message) SaveVaultSecret(string slotName, string username, char[] passwordChars)
    {
        try
        {
            var vault = new MachineVaultStore(_loadedConfig.VaultFilePath);
            vault.SetSecret(slotName, username, passwordChars);

            // Auto-sync matching form fields so admins never hit blank SmtpUsername or stale TargetAccount
            var autoSyncedConfig = false;
            if (slotName == MachineVaultStore.SlotAdAccount)
            {
                AdVerifyBadgeText = string.Empty;
                AdVerifyTooltip = string.Empty;
                AdVerifyErrorText = string.Empty;
                if (!string.IsNullOrWhiteSpace(username) &&
                    !TargetAccount.Trim().Equals(username.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    TargetAccount = username.Trim();
                    autoSyncedConfig = true;
                }
            }
            else if (slotName == MachineVaultStore.SlotSmtpAuth)
            {
                SmtpVerifyBadgeText = string.Empty;
                SmtpVerifyTooltip = string.Empty;
                SmtpVerifyErrorText = string.Empty;
                if (!string.IsNullOrWhiteSpace(username) &&
                    !SmtpUsername.Trim().Equals(username.Trim(), StringComparison.OrdinalIgnoreCase))
                {
                    SmtpUsername = username.Trim();
                    autoSyncedConfig = true;
                }

                if (string.IsNullOrWhiteSpace(FromAddress) && RecipientListParser.IsValidEmail(username))
                {
                    FromAddress = username.Trim();
                    autoSyncedConfig = true;
                }
            }

            if (autoSyncedConfig)
            {
                SaveConfiguration(showBanner: false);
            }

            LoadConfigAndStatus();
            var msg = $"Saved encrypted '{slotName}' secret for '{username}' into {_loadedConfig.VaultFilePath}.";
            _setGlobalStatus(msg);
            _logActivity(msg);
            ActionStatusBadge = "Vault Updated";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            return (true, msg);
        }
        catch (Exception ex)
        {
            var err = $"Could not save vault secret (run SvcPilot as Administrator): {ex.Message}";
            ActionStatusBadge = "Error";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] ERROR: {err}";
            return (false, err);
        }
        finally
        {
            Array.Clear(passwordChars, 0, passwordChars.Length);
        }
    }

    public (bool Success, string Message) RemoveVaultSecret(string slotName)
    {
        try
        {
            var vault = new MachineVaultStore(_loadedConfig.VaultFilePath);
            vault.RemoveSecret(slotName);
            LoadConfigAndStatus();
            var msg = $"Removed secret slot '{slotName}' from {_loadedConfig.VaultFilePath}.";
            _setGlobalStatus(msg);
            _logActivity(msg);
            ActionStatusBadge = "Vault Updated";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            return (true, msg);
        }
        catch (Exception ex)
        {
            var err = $"Could not remove vault secret: {ex.Message}";
            ActionStatusBadge = "Error";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] ERROR: {err}";
            return (false, err);
        }
    }

    public async Task<(bool Success, string Output)> RevealVaultedAdPasswordAsync()
    {
        if (!HasServiceExe)
        {
            return (false, "SvcPilot.Service.exe path is not configured.");
        }

        IsRunningAction = true;
        try
        {
            var args = $"--reveal-ad-password --config \"{_configFilePath}\" --service-name \"{_serviceName}\"";
            var (code, output) = await VmServiceController.RunServiceCliAsync(_serviceExePath, args);
            return (code == 0, output.Trim());
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    public void AddRecipientsFromInput()
    {
        var result = RecipientListParser.ParseManualInput(NewRecipientInput, Recipients);
        ApplyRecipientImportResult(result, clearManualInput: result.AddedEmails.Count > 0 || result.DuplicateCount > 0);
    }

    public void ImportRecipientsFromCsvFile(string filePath)
    {
        try
        {
            var content = File.ReadAllText(filePath);
            var result = RecipientListParser.ParseCsvContent(content, Recipients);
            ApplyRecipientImportResult(result, clearManualInput: false, sourceName: Path.GetFileName(filePath));
        }
        catch (Exception ex)
        {
            RecipientFeedbackSeverity = HealthSeverity.Critical;
            RecipientFeedbackText = $"Could not read CSV file: {ex.Message}";
        }
    }

    public void RemoveRecipient(string email)
    {
        var existing = Recipients.FirstOrDefault(r => r.Equals(email, StringComparison.OrdinalIgnoreCase));
        if (existing is null)
        {
            return;
        }

        Recipients.Remove(existing);
        SyncRecipientsTextFromCollection();
        RecipientFeedbackText = string.Empty;
        MarkDirty();
    }

    private void ApplyRecipientImportResult(RecipientImportResult result, bool clearManualInput, string? sourceName = null)
    {
        if (result.AddedEmails.Count == 0 && result.DuplicateCount == 0 && result.InvalidEntries.Count == 0)
        {
            RecipientFeedbackSeverity = HealthSeverity.Warning;
            RecipientFeedbackText = sourceName is null
                ? "Enter an email address (e.g., it-admin@company.com)."
                : $"No email addresses found in '{sourceName}'.";
            return;
        }

        foreach (var email in result.AddedEmails)
        {
            Recipients.Add(email);
        }

        if (result.AddedEmails.Count > 0)
        {
            SyncRecipientsTextFromCollection();
            MarkDirty();
        }

        if (clearManualInput && result.InvalidEntries.Count == 0)
        {
            NewRecipientInput = string.Empty;
        }

        var parts = new List<string>();
        if (result.AddedEmails.Count > 0)
        {
            parts.Add(sourceName is null
                ? $"Added {result.AddedEmails.Count} recipient(s)"
                : $"Imported {result.AddedEmails.Count} recipient(s) from {sourceName}");
        }

        if (result.DuplicateCount > 0)
        {
            parts.Add($"{result.DuplicateCount} duplicate(s) skipped");
        }

        if (result.InvalidEntries.Count > 0)
        {
            var sampleInvalid = string.Join(", ", result.InvalidEntries.Take(3));
            parts.Add($"invalid: {sampleInvalid}{(result.InvalidEntries.Count > 3 ? ", ..." : "")}");
        }

        RecipientFeedbackSeverity = result.InvalidEntries.Count > 0
            ? (result.AddedEmails.Count > 0 ? HealthSeverity.Warning : HealthSeverity.Critical)
            : HealthSeverity.Healthy;
        RecipientFeedbackText = string.Join(" · ", parts);
    }

    private void SyncRecipientsCollectionFromText(string? raw)
    {
        var parsed = VmServiceController.ParseRecipientLines(raw);
        Recipients.Clear();
        foreach (var addr in parsed)
        {
            Recipients.Add(addr);
        }

        OnPropertyChanged(nameof(RecipientsCountLabel));
        OnPropertyChanged(nameof(HasNoRecipients));
    }

    private void SyncRecipientsTextFromCollection()
    {
        _recipientsText = string.Join(Environment.NewLine, Recipients);
        OnPropertyChanged(nameof(RecipientsText));
        OnPropertyChanged(nameof(RecipientsCountLabel));
        OnPropertyChanged(nameof(HasNoRecipients));
    }

    private async Task VerifyAdAuthAsync()
    {
        if (HasUnsavedChanges && !SaveConfiguration(showBanner: false))
        {
            AdVerifySeverity = HealthSeverity.Critical;
            AdVerifyBadgeText = "Save required";
            AdVerifyErrorText = "Run as Administrator to save changes before verifying.";
            return;
        }

        IsRunningAction = true;
        AdVerifySeverity = HealthSeverity.Unknown;
        AdVerifyBadgeText = "Checking...";
        AdVerifyTooltip = string.Empty;
        AdVerifyErrorText = string.Empty;
        try
        {
            var args = $"--verify-ad-auth --config \"{_configFilePath}\" --service-name \"{_serviceName}\"";
            var (exitCode, output) = await VmServiceController.RunServiceCliAsync(_serviceExePath, args);
            var cleanLine = ExtractFirstNonEmptyLine(output);
            AdVerifyTooltip = cleanLine;

            if (exitCode == 0)
            {
                AdVerifySeverity = HealthSeverity.Healthy;
                AdVerifyBadgeText = BuildCompactAdBadge(cleanLine);
                AdVerifyErrorText = string.Empty;
            }
            else
            {
                AdVerifySeverity = HealthSeverity.Critical;
                AdVerifyBadgeText = "Failed";
                AdVerifyErrorText = StripPrefix(cleanLine, "FAILED:");
            }

            _setGlobalStatus(string.IsNullOrWhiteSpace(cleanLine) ? AdVerifyBadgeText : cleanLine);
            _logActivity($"AD Verification: {cleanLine}");
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    private async Task VerifySmtpAuthAsync()
    {
        // Silently sync SmtpUsername from saved vault slot if left blank
        if (string.IsNullOrWhiteSpace(SmtpUsername) && HasSmtpSecret && !string.IsNullOrWhiteSpace(SmtpSecretUser))
        {
            SmtpUsername = SmtpSecretUser;
        }

        if (HasUnsavedChanges && !SaveConfiguration(showBanner: false))
        {
            SmtpVerifySeverity = HealthSeverity.Critical;
            SmtpVerifyBadgeText = "Save required";
            SmtpVerifyErrorText = "Run as Administrator to save changes before verifying.";
            return;
        }

        IsRunningAction = true;
        SmtpVerifySeverity = HealthSeverity.Unknown;
        SmtpVerifyBadgeText = "Checking...";
        SmtpVerifyTooltip = string.Empty;
        SmtpVerifyErrorText = string.Empty;
        try
        {
            var args = $"--verify-smtp-auth --config \"{_configFilePath}\" --service-name \"{_serviceName}\"";
            var (exitCode, output) = await VmServiceController.RunServiceCliAsync(_serviceExePath, args);
            var cleanLine = ExtractFirstNonEmptyLine(output);
            SmtpVerifyTooltip = cleanLine;

            if (exitCode == 0)
            {
                SmtpVerifySeverity = HealthSeverity.Healthy;
                SmtpVerifyBadgeText = "✓ Connected";
                SmtpVerifyErrorText = string.Empty;
            }
            else
            {
                SmtpVerifySeverity = HealthSeverity.Critical;
                SmtpVerifyBadgeText = "Failed";
                SmtpVerifyErrorText = StripPrefix(cleanLine, "FAILED:");
            }

            _setGlobalStatus(string.IsNullOrWhiteSpace(cleanLine) ? SmtpVerifyBadgeText : cleanLine);
            _logActivity($"SMTP Verification: {cleanLine}");
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    private async Task RunInlineTestEmailAsync()
    {
        if (string.IsNullOrWhiteSpace(SmtpUsername) && HasSmtpSecret && !string.IsNullOrWhiteSpace(SmtpSecretUser))
        {
            SmtpUsername = SmtpSecretUser;
        }

        if (HasUnsavedChanges && !SaveConfiguration(showBanner: false))
        {
            TestEmailSeverity = HealthSeverity.Critical;
            TestEmailBadgeText = "Save required";
            TestEmailErrorText = "Run as Administrator to save changes before sending.";
            return;
        }

        IsRunningAction = true;
        TestEmailSeverity = HealthSeverity.Unknown;
        TestEmailBadgeText = "Sending...";
        TestEmailTooltip = string.Empty;
        TestEmailErrorText = string.Empty;
        try
        {
            var args = $"--test-email --config \"{_configFilePath}\" --service-name \"{_serviceName}\"";
            var (exitCode, output) = await VmServiceController.RunServiceCliAsync(_serviceExePath, args);
            var cleanLine = ExtractFirstNonEmptyLine(output);
            TestEmailTooltip = cleanLine;

            if (exitCode == 0)
            {
                TestEmailSeverity = HealthSeverity.Healthy;
                TestEmailBadgeText = "✓ Sent";
                TestEmailErrorText = string.Empty;
            }
            else
            {
                TestEmailSeverity = HealthSeverity.Critical;
                TestEmailBadgeText = "Failed";
                TestEmailErrorText = cleanLine;
            }

            ActionStatusBadge = exitCode == 0 ? "Test Email: Sent" : "Test Email: Failed";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] {cleanLine}";
            _setGlobalStatus(cleanLine);
            _logActivity($"Test Email: {cleanLine}");
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    private static string BuildCompactAdBadge(string line)
    {
        var daysMatch = System.Text.RegularExpressions.Regex.Match(line ?? string.Empty, @"\((\d+d left)\)");
        if (daysMatch.Success)
        {
            return $"✓ Verified · {daysMatch.Groups[1].Value}";
        }

        if (line is not null && line.Contains("never expires", StringComparison.OrdinalIgnoreCase))
        {
            return "✓ Verified · Never expires";
        }

        return "✓ Verified";
    }

    private static string StripPrefix(string text, string prefix)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return "Verification failed.";
        }

        return text.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? text[prefix.Length..].Trim()
            : text.Trim();
    }

    private static string ExtractFirstNonEmptyLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        foreach (var line in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = line.Trim();
            if (!string.IsNullOrWhiteSpace(trimmed))
            {
                return trimmed;
            }
        }

        return string.Empty;
    }

    private async Task ControlServiceAsync(string action)
    {
        IsRunningAction = true;
        ActionStatusBadge = $"{action}ing...";
        try
        {
            var (ok, msg) = await VmServiceController.ControlServiceAsync(_serviceName, action);
            ActionStatusBadge = ok ? "OK" : "Error";
            ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] {msg}";
            _setGlobalStatus(msg);
            _logActivity(msg);
            LoadConfigAndStatus();
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    private async Task InstallOrUpgradeServiceAsync()
    {
        if (HasUnsavedChanges)
        {
            SaveConfiguration(showBanner: false);
        }

        IsRunningAction = true;
        ActionStatusBadge = "Installing...";
        var sb = new StringBuilder();
        ActionOutputText = $"[{DateTime.Now:HH:mm:ss}] Installing / upgrading '{_serviceName}'...\n";

        try
        {
            var (ok, _) = await VmServiceController.InstallOrUpgradeServiceAsync(
                _serviceExePath,
                _serviceName,
                _configFilePath,
                line => AppendOutputThreadSafe(sb, line));

            ActionStatusBadge = ok ? "Installed & Running" : "Install Failed";
            _setGlobalStatus(ok ? $"Service '{_serviceName}' installed and running." : $"Service '{_serviceName}' installation failed.");
            RefreshAll();
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    private async Task RunCliCheckAsync(string label, string flagArgs)
    {
        if (HasUnsavedChanges && !SaveConfiguration(showBanner: false))
        {
            return;
        }

        IsRunningAction = true;
        IsDiagnosticsExpanded = true;
        ActionStatusBadge = $"Running {label}...";
        var sb = new StringBuilder();
        sb.AppendLine($"[{DateTime.Now:HH:mm:ss}] Running {label}...");
        ActionOutputText = sb.ToString();

        try
        {
            var args = $"{flagArgs} --config \"{_configFilePath}\" --service-name \"{_serviceName}\"";
            var (exitCode, _) = await VmServiceController.RunServiceCliAsync(
                _serviceExePath,
                args,
                line => AppendOutputThreadSafe(sb, line));

            ActionStatusBadge = exitCode == 0 ? $"{label}: Passed" : $"{label}: Attention (exit {exitCode})";
            _setGlobalStatus(ActionStatusBadge);
            _logActivity($"VM Automation — {ActionStatusBadge}");
            LoadConfigAndStatus();
            _onStagedUpdateChanged?.Invoke();
        }
        catch (Exception ex)
        {
            AppendOutputThreadSafe(sb, $"ERROR: {ex.Message}");
            ActionStatusBadge = "Error";
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    /// <summary>
    /// Executes a full live rotation via <c>SvcPilot.Service.exe --force-rotate</c> (AD password change,
    /// wave rollout, machine vault update, 60s verification, and IT email report) while keeping
    /// <c>SvcPilot.exe</c> 100% offline.
    /// </summary>
    public async Task<(bool Succeeded, string Summary)> RunLiveRotationAsync()
    {
        if (HasUnsavedChanges && !SaveConfiguration(showBanner: false))
        {
            return (false, "Run as Administrator to save configuration changes before rotating.");
        }

        IsRunningAction = true;
        IsDiagnosticsExpanded = true;
        ActionStatusBadge = "Rotating now...";
        var sb = new StringBuilder();
        sb.AppendLine($"[{DateTime.Now:HH:mm:ss}] Starting full live rotation (--force-rotate)...");
        ActionOutputText = sb.ToString();

        try
        {
            var args = $"--force-rotate --config \"{_configFilePath}\" --service-name \"{_serviceName}\"";
            var (exitCode, fullOutput) = await VmServiceController.RunServiceCliAsync(
                _serviceExePath,
                args,
                line => AppendOutputThreadSafe(sb, line));

            var summaryLine = fullOutput
                .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                .Select(l => l.Trim())
                .FirstOrDefault(l => l.StartsWith("Summary", StringComparison.OrdinalIgnoreCase))
                ?? (exitCode == 0 ? "Rotation completed successfully." : $"Rotation finished with exit code {exitCode}.");

            ActionStatusBadge = exitCode == 0 ? "Rotation: Succeeded" : $"Rotation: Attention (exit {exitCode})";
            _setGlobalStatus(summaryLine);
            _logActivity($"VM Automation — {summaryLine}");
            LoadConfigAndStatus();

            if (_onLiveRotationSucceeded is not null && !string.IsNullOrWhiteSpace(_loadedConfig.TargetAccount))
            {
                try
                {
                    await _onLiveRotationSucceeded(_loadedConfig.TargetAccount, _loadedConfig.VaultFilePath);
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(AutomationViewModel), "Post-rotation desktop credential sync failed", ex);
                }
            }

            return (exitCode == 0, summaryLine);
        }
        catch (Exception ex)
        {
            AppendOutputThreadSafe(sb, $"ERROR: {ex.Message}");
            ActionStatusBadge = "Rotation: Error";
            return (false, ex.Message);
        }
        finally
        {
            IsRunningAction = false;
        }
    }

    /// <summary>
    /// Keeps <c>vault.dpapi</c> in sync when an admin updates or rotates the same AD account manually
    /// from the Desktop Services tab.
    /// </summary>
    public (bool Synced, string Message) TrySyncVaultAfterManualBatch(string rotatedAccount, ReadOnlySpan<char> newPasswordChars)
    {
        if (string.IsNullOrWhiteSpace(rotatedAccount) || newPasswordChars.IsEmpty)
        {
            return (false, string.Empty);
        }

        if (!_getIsElevated())
        {
            return IsServiceInstalled
                ? (false, "ACTION REQUIRED: Not running as Administrator — machine vault (vault.dpapi) was NOT updated. Run SvcPilot as Administrator and update 'Set AD Password' in VM Automation.")
                : (false, string.Empty);
        }

        var vaultPath = _loadedConfig.VaultFilePath;
        if (string.IsNullOrWhiteSpace(vaultPath) || !File.Exists(_configFilePath))
        {
            return (false, string.Empty);
        }

        var matchesConfiguredTarget =
            (!string.IsNullOrWhiteSpace(_loadedConfig.TargetAccount) &&
             AccountMatcher.Matches(_loadedConfig.TargetAccount, rotatedAccount)) ||
            (HasAdSecret && AccountMatcher.Matches(_adSecretUser, rotatedAccount));

        if (!matchesConfiguredTarget)
        {
            return (false, string.Empty);
        }

        try
        {
            var vault = new MachineVaultStore(vaultPath);
            var effectiveUser = !string.IsNullOrWhiteSpace(_loadedConfig.TargetAccount)
                ? _loadedConfig.TargetAccount.Trim()
                : rotatedAccount.Trim();
            vault.SetSecret(MachineVaultStore.SlotAdAccount, effectiveUser, newPasswordChars);

            if (vault.TryGetSecret(MachineVaultStore.SlotConnectAs, out var connectUser, out var connectPwd))
            {
                Array.Clear(connectPwd, 0, connectPwd.Length);
                if (AccountMatcher.Matches(connectUser, rotatedAccount))
                {
                    vault.SetSecret(MachineVaultStore.SlotConnectAs, connectUser, newPasswordChars);
                }
            }

            LoadConfigAndStatus();
            _logActivity($"Synced updated password for '{effectiveUser}' into machine vault ({vaultPath}).");
            return (true, $"Machine vault updated for '{effectiveUser}'.");
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(AutomationViewModel), "Could not sync machine vault after manual batch", ex);
            return (false, $"Could not update machine vault: {ex.Message}");
        }
    }

    /// <summary>
    /// Relays a non-sensitive batch report JSON to <c>SvcPilot.Service.exe --send-batch-report</c>
    /// so IT email alerts work after manual desktop runs while keeping <c>SvcPilot.exe</c> 100% offline.
    /// </summary>
    public async Task<(bool Sent, string Message)> SendManualBatchReportAsync(AutomationRunReport report)
    {
        if (!CanRelayBatchEmailReport)
        {
            return (false, "Service email notifications are not configured.");
        }

        if (HasUnsavedChanges && _getIsElevated())
        {
            SaveConfiguration(showBanner: false);
        }

        var tempPath = Path.Combine(Path.GetTempPath(), $"svcpilot-batch-report-{Guid.NewGuid():N}.json");
        try
        {
            var json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
            await File.WriteAllTextAsync(tempPath, json, Encoding.UTF8);

            var args = $"--send-batch-report \"{tempPath}\" --config \"{_configFilePath}\" --service-name \"{_serviceName}\"";
            var (exitCode, output) = await VmServiceController.RunServiceCliAsync(_serviceExePath, args);
            var line = ExtractFirstNonEmptyLine(output);

            if (exitCode == 0)
            {
                var clean = StripPrefix(line, "SENT:");
                _logActivity($"Batch email report: {clean}");
                return (true, clean);
            }

            var err = StripPrefix(line, "FAILED:");
            _logActivity($"Batch email report failed: {err}");
            return (false, err);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(AutomationViewModel), "Could not relay batch email report via SvcPilot.Service.exe", ex);
            return (false, ex.Message);
        }
        finally
        {
            try { if (File.Exists(tempPath)) File.Delete(tempPath); } catch { }
        }
    }

    private void AppendOutputThreadSafe(StringBuilder sb, string line)
    {
        lock (sb)
        {
            sb.AppendLine(line);
        }

        var snapshot = sb.ToString();
        var disp = Application.Current?.Dispatcher;
        if (disp is not null && !disp.CheckAccess())
        {
            disp.BeginInvoke(() => ActionOutputText = snapshot);
        }
        else
        {
            ActionOutputText = snapshot;
        }
    }

    private AutomationConfig BuildConfigFromForm()
    {
        var baseCfg = AutomationConfigStore.CreateDefaultForConfigPath(_configFilePath);
        return new AutomationConfig
        {
            Enabled = AutomationEnabled,
            IsDemoMode = false,
            TargetAccount = TargetAccount.Trim(),
            ServerInventoryPath = string.IsNullOrWhiteSpace(_loadedConfig.ServerInventoryPath) ? baseCfg.ServerInventoryPath : _loadedConfig.ServerInventoryPath,
            VaultFilePath = string.IsNullOrWhiteSpace(_loadedConfig.VaultFilePath) ? baseCfg.VaultFilePath : _loadedConfig.VaultFilePath,
            AuditLogDirectory = string.IsNullOrWhiteSpace(_loadedConfig.AuditLogDirectory) ? baseCfg.AuditLogDirectory : _loadedConfig.AuditLogDirectory,
            StateFilePath = string.IsNullOrWhiteSpace(_loadedConfig.StateFilePath) ? baseCfg.StateFilePath : _loadedConfig.StateFilePath,
            ActiveJobFilePath = string.IsNullOrWhiteSpace(_loadedConfig.ActiveJobFilePath) ? baseCfg.ActiveJobFilePath : _loadedConfig.ActiveJobFilePath,
            JobHistoryFilePath = string.IsNullOrWhiteSpace(_loadedConfig.JobHistoryFilePath) ? baseCfg.JobHistoryFilePath : _loadedConfig.JobHistoryFilePath,
            HealthFilePath = string.IsNullOrWhiteSpace(_loadedConfig.HealthFilePath) ? baseCfg.HealthFilePath : _loadedConfig.HealthFilePath,
            UpdateStateFilePath = string.IsNullOrWhiteSpace(_loadedConfig.UpdateStateFilePath) ? baseCfg.UpdateStateFilePath : _loadedConfig.UpdateStateFilePath,
            TimeZoneId = SelectedTimeZone.Id,
            PreferredDomainController = PreferredDomainController.Trim(),
            PreferredRotationDay = PreferredRotationDay,
            RotationWindowStartHour = RotationWindowStartHour,
            RotationWindowEndHour = RotationWindowEndHour,
            RotateOnPreferredDayWhenDaysLeftAtMost = RotateDaysAtMost,
            EmergencyAlertDaysLeftThreshold = EmergencyAlertDays,
            NotifyOnMissedWindow = NotifyOnMissedWindow,
            CheckIntervalMinutes = CheckIntervalMinutes,
            MinimumHoursBetweenRotations = _loadedConfig.MinimumHoursBetweenRotations,
            MaxParallelServers = MaxParallelServers,
            MaxReconciliationAttempts = MaxReconciliationAttempts,
            AuditRetentionDays = AuditRetentionDays,
            RestartAffectedServices = RestartAffectedServices,
            PostRotationVerificationDelaySeconds = PostVerificationDelaySeconds,
            RetryStoppedAutoServicesAfterVerification = RetryStoppedAutoServices,
            TeamLockMode = _loadedConfig.TeamLockMode,
            TeamLockCoordinatorServer = _loadedConfig.TeamLockCoordinatorServer,
            TeamLockSharedFolder = _loadedConfig.TeamLockSharedFolder,
            TeamLockTtlMinutes = _loadedConfig.TeamLockTtlMinutes,
            Resilience = _loadedConfig.Resilience ?? new BatchResilienceOptions(),
            Email = new EmailNotificationConfig
            {
                Enabled = EmailEnabled,
                SmtpHost = SmtpHost.Trim(),
                SmtpPort = SmtpPort,
                UseStartTls = UseStartTls,
                FromAddress = FromAddress.Trim(),
                ToAddresses = VmServiceController.ParseRecipientLines(RecipientsText),
                SmtpUsername = SmtpUsername.Trim(),
                IncludeNewPasswordInEmail = IncludeNewPasswordInEmail,
                AttachAuditCsv = AttachAuditCsv
            },
            UpdateCheck = new UpdateCheckConfig
            {
                Enabled = UpdateCheckEnabled,
                AutoDownloadInBackground = AutoDownloadUpdates,
                SourceUrlOrPath = string.IsNullOrWhiteSpace(UpdateSourceUrl)
                    ? UpdateCheckConfig.DefaultGitHubLatestUrl
                    : UpdateSourceUrl.Trim(),
                CheckIntervalHours = UpdateCheckIntervalHours,
                NotifyByEmail = UpdateNotifyByEmail,
                IncludePrereleases = _loadedConfig.UpdateCheck?.IncludePrereleases ?? false,
                TrustedPublisherThumbprints = _loadedConfig.UpdateCheck?.TrustedPublisherThumbprints?.ToList() ?? new List<string>(),
                RequireSignedInstaller = _loadedConfig.UpdateCheck?.RequireSignedInstaller ?? false
            }
        };
    }

    private void OpenDataFolder()
    {
        var dir = Path.GetDirectoryName(_configFilePath) ?? AutomationConfig.DefaultBaseDirectory;
        OpenDirectoryInExplorer(dir);
    }

    private void OpenLogsFolder()
    {
        var dir = _loadedConfig.AuditLogDirectory;
        OpenDirectoryInExplorer(dir);
    }

    private static void OpenDirectoryInExplorer(string dir)
    {
        try
        {
            Directory.CreateDirectory(dir);
            Process.Start(new ProcessStartInfo { FileName = dir, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(AutomationViewModel), $"Could not open folder '{dir}'", ex);
        }
    }

    private void MarkDirty()
    {
        if (!_suppressDirtyTracking)
        {
            HasUnsavedChanges = true;
        }
    }

    private void RaiseCommandStates()
    {
        RefreshCommand.RaiseCanExecuteChanged();
        SaveConfigCommand.RaiseCanExecuteChanged();
        SyncServersCommand.RaiseCanExecuteChanged();
        StartServiceCommand.RaiseCanExecuteChanged();
        StopServiceCommand.RaiseCanExecuteChanged();
        RestartServiceCommand.RaiseCanExecuteChanged();
        InstallOrUpgradeServiceCommand.RaiseCanExecuteChanged();
        RunPreflightCommand.RaiseCanExecuteChanged();
        RunTestEmailCommand.RaiseCanExecuteChanged();
        VerifyAdAuthCommand.RaiseCanExecuteChanged();
        VerifySmtpAuthCommand.RaiseCanExecuteChanged();
        AddRecipientCommand.RaiseCanExecuteChanged();
        RunDemoRotationCommand.RaiseCanExecuteChanged();
        RunHealthCommand.RaiseCanExecuteChanged();
        RunCheckUpdateCommand.RaiseCanExecuteChanged();
    }
}
