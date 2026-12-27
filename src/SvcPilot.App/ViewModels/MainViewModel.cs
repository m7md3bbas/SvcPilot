using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Windows.Data;
using System.Windows.Threading;
using SvcPilot.Core.Models;
using SvcPilot.Core.Services;

namespace SvcPilot.App.ViewModels;

public sealed class MainViewModel : ViewModelBase, IDisposable
{
    private const int MaxConcurrentServerScans = 6;

    private readonly IServiceScanner _liveScanner;
    private readonly IServiceCredentialUpdater _liveUpdater;
    private readonly IActiveDirectoryService _liveAd;
    private readonly DemoBackendProvider _demoBackend;
    private readonly SettingsStore _settingsStore;
    private readonly ProfileStore _profileStore;
    private readonly ServerInventoryMerger _serverMerger;
    private readonly StartupRegistrationService _startupService;
    private readonly Func<string, ServerInventoryStore> _inventoryStoreFactory;
    private readonly Func<string, IProtectedCredentialStore> _credentialStoreFactory;
    private readonly Func<string, IPerServerCredentialStore> _perServerCredentialStoreFactory;
    private readonly RemoteCredentialSession _remoteSession = new();
    private readonly AdHealthCacheService _adHealthCache = new();

    private ServerInventoryStore _inventoryStore;
    private IProtectedCredentialStore _credentialStore;
    private IPerServerCredentialStore _perServerCredentialStore;
    private ProfileCatalog _profileCatalog;
    private ConnectionProfile _activeProfile;

    private readonly Dictionary<string, ServiceRowViewModel> _serviceIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _serverHostIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly DispatcherTimer? _searchDebounceTimer;
    private readonly DispatcherTimer? _stagedUpdatePollTimer;

    private StagedUpdateRecord? _stagedUpdate;
    private bool _isUpdateBannerDismissed;

    private AppSettings _settings;
    private CancellationTokenSource? _scanCts;
    private bool _suppressSelectionCallbacks;
    private bool _isBusy;
    private bool _isScanning;
    private bool _isBatchRunning;
    private bool _hasCompletedScan;
    private bool _isRemoteCredentialRemembered;
    private string _statusMessage = "Ready.";
    private string _activeLocksStatusText = "Click 'Check Active Locks' to inspect live team leases.";
    private string _searchText = string.Empty;
    private string _appliedSearchText = string.Empty;
    private string[] _appliedSearchTerms = Array.Empty<string>();
    private ServerFilterOption? _selectedServerFilter;
    private NavSection _activeNavSection = NavSection.Services;
    private ServiceFilterMode _activeServiceFilter = ServiceFilterMode.All;
    private ServerRowViewModel? _selectedServer;
    private ServiceRowViewModel? _selectedService;
    private string? _lastAuditFilePath;

    // O(1) cached summary counters
    private int _runningCount;
    private int _sqlServicesCount;
    private int _stoppedAutoAlertCount;
    private int _selectedCount;
    private string? _primaryDiscoveredAccount;

    private AccountHealthInfo _adHealth = new()
    {
        StatusMessage = "Click Scan to check Active Directory account health and password expiration."
    };

    public MainViewModel()
        : this(
            new WmiServiceScanner(),
            new WmiServiceUpdater(),
            new ActiveDirectoryService(),
            new DemoBackendProvider(),
            new SettingsStore(),
            new ServerInventoryStore(),
            new ServerInventoryMerger(),
            new StartupRegistrationService(),
            new ProtectedCredentialStore(),
            new ProfileStore(),
            useDebounceTimer: true)
    {
    }

    public MainViewModel(
        IServiceScanner liveScanner,
        IServiceCredentialUpdater liveUpdater,
        IActiveDirectoryService liveAd,
        DemoBackendProvider demoBackend,
        SettingsStore settingsStore,
        ServerInventoryStore inventoryStore,
        ServerInventoryMerger serverMerger,
        StartupRegistrationService startupService,
        IProtectedCredentialStore credentialStore,
        ProfileStore? profileStore = null,
        bool useDebounceTimer = false)
    {
        _liveScanner = liveScanner;
        _liveUpdater = liveUpdater;
        _liveAd = liveAd;
        _demoBackend = demoBackend;
        _settingsStore = settingsStore;
        _profileStore = profileStore ?? new ProfileStore(Path.GetDirectoryName(settingsStore.FilePath));
        _serverMerger = serverMerger;
        _startupService = startupService;

        _inventoryStoreFactory = profileId =>
            profileId.Equals(ConnectionProfile.DefaultProfileId, StringComparison.OrdinalIgnoreCase)
                ? inventoryStore
                : new ServerInventoryStore(_profileStore.GetServerInventoryPath(profileId));

        _credentialStoreFactory = profileId =>
            profileId.Equals(ConnectionProfile.DefaultProfileId, StringComparison.OrdinalIgnoreCase)
                ? credentialStore
                : new ProtectedCredentialStore(_profileStore.GetCredentialStorePath(profileId));

        _perServerCredentialStoreFactory = profileId =>
            new PerServerCredentialStore(_profileStore.GetPerServerCredentialStorePath(profileId));

        _settings = _settingsStore.Load();
        _settings.RunAtWindowsStartup = _startupService.IsEnabled();

        _profileCatalog = _profileStore.Load(_settings);
        _activeProfile = _profileCatalog.Profiles.First(p =>
            p.Id.Equals(_profileCatalog.ActiveProfileId, StringComparison.OrdinalIgnoreCase));

        _inventoryStore = _inventoryStoreFactory(_activeProfile.Id);
        _credentialStore = _credentialStoreFactory(_activeProfile.Id);
        _perServerCredentialStore = _perServerCredentialStoreFactory(_activeProfile.Id);

        if (!_settings.IsDemoMode)
        {
            _settings.TargetAccount = _activeProfile.TargetAccount;
            _settings.ScanAllCustomDomainAccounts = _activeProfile.ScanAllCustomDomainAccounts;
        }

        Profiles = new ObservableCollection<ConnectionProfile>(_profileCatalog.Profiles);
        Servers = new ObservableCollection<ServerRowViewModel>();
        ServerFilterOptions = new ObservableCollection<ServerFilterOption>();
        CoordinatorServerSuggestions = new ObservableCollection<string>();
        ActiveTeamLocks = new ObservableCollection<ActiveLockRowViewModel>();
        Services = new BulkObservableCollection<ServiceRowViewModel>();
        ActivityLog = new ObservableCollection<string>();

        TeamLockModeOptions =
        [
            new TeamLockModeOption(
                TeamLockMode.LocalOnly,
                "Local Machine Only (Single Admin)",
                "Uses an always-on Windows named mutex on this PC. Zero writes to remote servers or shares."),
            new TeamLockModeOption(
                TeamLockMode.TargetServerWmi,
                "Server WMI Locks — No File Share Needed (Recommended for Teams)",
                "Stores temporary TTL lease locks in HKLM\\SOFTWARE\\SvcPilot\\Locks directly on each target server over WMI/RPC + Connect As. Add an optional Coordinator Server for AD-account-wide locking."),
            new TeamLockModeOption(
                TeamLockMode.SharedFolder,
                "Shared Network Folder (SMB / UNC)",
                "Uses strictly atomic lock files on a shared Windows network folder (e.g., \\\\FILESERVER\\TeamShare\\SvcPilotLocks) for both AD account and per-server locks.")
        ];
        TeamLockTtlOptions = [5, 10, 15, 20, 30];
        ServerWaveOptions =
        [
            new WaveOption(1, "Wave 1 (DB)", "Runs first — SQL Server & core infrastructure"),
            new WaveOption(2, "Wave 2 (App)", "Runs after Wave 1 is healthy — Dynamics AX, SSRS, BI apps"),
            new WaveOption(3, "Wave 3 (Edge)", "Runs after Wave 2 is healthy — edge, tax, web & worker nodes")
        ];

        FilteredServices = CollectionViewSource.GetDefaultView(Services);
        FilteredServices.Filter = FilterServiceRow;

        if (useDebounceTimer)
        {
            _searchDebounceTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromMilliseconds(150)
            };
            _searchDebounceTimer.Tick += (_, _) =>
            {
                _searchDebounceTimer.Stop();
                _appliedSearchText = _searchText;
                _appliedSearchTerms = ServiceMetrics.ParseSearchTerms(_appliedSearchText);
                RefreshFilteredView();
            };

            _stagedUpdatePollTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(60)
            };
            _stagedUpdatePollTimer.Tick += (_, _) => RefreshStagedUpdateStatus();
            _stagedUpdatePollTimer.Start();
        }

        IsElevated = CheckIsElevated();

        Automation = new AutomationViewModel(
            getDesktopServers: () => Servers.Select(s => s.Model).ToList(),
            getDesktopTargetAccount: () => TargetAccount,
            getIsElevated: () => IsElevated,
            setGlobalStatus: msg => StatusMessage = msg,
            logActivity: LogActivity,
            onStagedUpdateChanged: RefreshStagedUpdateStatus,
            onLiveRotationSucceeded: SyncDesktopCredentialsFromVaultAfterRotationAsync,
            getDesktopServices: () => Services.Select(s => s.Model).ToList(),
            getServicePolicyNoticeDismissed: () => _settings.DismissedServicePolicyNotice,
            markServicePolicyNoticeDismissed: () =>
            {
                if (!_settings.DismissedServicePolicyNotice)
                {
                    _settings.DismissedServicePolicyNotice = true;
                    SaveSettings();
                }
            });
        Automation.RefreshSidebarIndicators();

        // Restore opt-in Windows DPAPI remembered Connect As credentials for the active profile
        LoadRememberedCredentialsForActiveProfile();

        ScanCommand = new AsyncRelayCommand(ScanAllAsync, () => !IsBusy);
        CancelScanCommand = new RelayCommand(CancelActiveScan, () => IsScanning);
        ScanSelectedServerCommand = new AsyncRelayCommand(() => ScanSingleServerAsync(SelectedServer), () => SelectedServer is not null && !IsBusy);
        RefreshAdHealthCommand = new AsyncRelayCommand(() => RefreshAdHealthAsync(forceLive: true), () => !IsBusy);
        StartStoppedAutoCommand = new AsyncRelayCommand(StartStoppedAutoServicesAsync, () => !IsBusy && StoppedAutoAlertCount > 0);
        RefreshActiveLocksCommand = new AsyncRelayCommand(RefreshActiveLocksAsync, () => !IsBusy && IsTeamLockDistributed);
        RemoveServerCommand = new RelayCommand(RemoveSelectedServer, () => SelectedServer is not null && !IsBusy);
        AutoAssignWavesCommand = new RelayCommand(AutoAssignServerWaves, () => !IsBusy && Services.Count > 0);
        DeleteProfileCommand = new RelayCommand(DeleteActiveProfile, () => CanDeleteActiveProfile);
        SelectAllVisibleCommand = new RelayCommand(() => SetSelectionOnVisible(true), () => !IsBusy);
        ClearSelectionCommand = new RelayCommand(() => SetSelectionOnAll(false), () => !IsBusy);
        SelectStoppedCommand = new RelayCommand(SelectStoppedServices, () => !IsBusy);
        SelectSqlCommand = new RelayCommand(SelectSqlServices, () => !IsBusy);
        ExportScanCsvCommand = new RelayCommand(ExportScanCsv, () => Services.Count > 0);
        OpenAuditFolderCommand = new RelayCommand(OpenAuditFolder);
        OpenDiagnosticsLogCommand = new RelayCommand(OpenDiagnosticsLog);
        ClearSearchCommand = new RelayCommand(ClearAllFilters);
        OpenGitHubReleasesCommand = new RelayCommand(OpenGitHubReleases);
        DismissUpdateBannerCommand = new RelayCommand(() =>
        {
            _isUpdateBannerDismissed = true;
            OnPropertyChanged(nameof(ShowUpdateReadyBanner));
        });
        NavigateCommand = new RelayCommand(param =>
        {
            if (param is NavSection section)
            {
                ActiveNavSection = section;
            }
            else if (param is string s && Enum.TryParse<NavSection>(s, ignoreCase: true, out var parsed))
            {
                ActiveNavSection = parsed;
            }
        });
        SetServiceFilterCommand = new RelayCommand(param =>
        {
            if (param is ServiceFilterMode mode)
            {
                ActiveServiceFilter = mode;
            }
            else if (param is string s && Enum.TryParse<ServiceFilterMode>(s, ignoreCase: true, out var parsed))
            {
                ActiveServiceFilter = parsed;
            }
        });
        ToggleDemoModeCommand = new RelayCommand(() => IsDemoMode = !IsDemoMode, () => !IsBusy);

        LoadServersForCurrentMode();
        RefreshStagedUpdateStatus();
    }

    public event EventHandler<string>? StartupAlertRaised;

    public ObservableCollection<ConnectionProfile> Profiles { get; }
    public ObservableCollection<ServerRowViewModel> Servers { get; }
    public ObservableCollection<ServerFilterOption> ServerFilterOptions { get; }
    public ObservableCollection<string> CoordinatorServerSuggestions { get; }
    public ObservableCollection<ActiveLockRowViewModel> ActiveTeamLocks { get; }
    public IReadOnlyList<TeamLockModeOption> TeamLockModeOptions { get; }
    public IReadOnlyList<int> TeamLockTtlOptions { get; }
    public IReadOnlyList<WaveOption> ServerWaveOptions { get; }
    public BulkObservableCollection<ServiceRowViewModel> Services { get; }
    public ICollectionView FilteredServices { get; }
    public ObservableCollection<string> ActivityLog { get; }
    public AutomationViewModel Automation { get; }

    public string AppVersionLabel { get; } =
        $"v{typeof(MainViewModel).Assembly.GetName().Version?.ToString(3) ?? "2.2.0"}";

    public StagedUpdateRecord? StagedUpdate => _stagedUpdate;
    public bool HasStagedUpdate => _stagedUpdate is not null;
    public bool ShowUpdateReadyBanner => _stagedUpdate is not null && !_isUpdateBannerDismissed;
    public string StagedUpdateTitle => _stagedUpdate is null ? string.Empty : $"Update ready: v{_stagedUpdate.Version}";
    public string StagedUpdateTooltip => _stagedUpdate is null
        ? string.Empty
        : $"SvcPilot v{_stagedUpdate.Version} is downloaded and SHA-256 verified.\nClick 'Restart to Update' to apply silently and reload (or close SvcPilot to apply when elevated).";

    public RelayCommand DismissUpdateBannerCommand { get; }

    public void RefreshStagedUpdateStatus()
    {
        var installedVer = typeof(MainViewModel).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        var found = StagedUpdateManager.TryGetReadyStagedUpdate(installedVer);

        var previousVersion = _stagedUpdate?.Version;
        _stagedUpdate = found;

        // If a newer staged version arrived after user dismissed an earlier one, show the banner again
        if (found is not null && !string.Equals(previousVersion, found.Version, StringComparison.OrdinalIgnoreCase))
        {
            _isUpdateBannerDismissed = false;
        }

        OnPropertyChanged(nameof(StagedUpdate));
        OnPropertyChanged(nameof(HasStagedUpdate));
        OnPropertyChanged(nameof(ShowUpdateReadyBanner));
        OnPropertyChanged(nameof(StagedUpdateTitle));
        OnPropertyChanged(nameof(StagedUpdateTooltip));
    }

    public ConnectionProfile SelectedProfile
    {
        get => _activeProfile;
        set
        {
            if (value is null || ReferenceEquals(value, _activeProfile) ||
                value.Id.Equals(_activeProfile.Id, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (IsBusy || IsDemoMode)
            {
                OnPropertyChanged();
                return;
            }

            SwitchProfile(value);
        }
    }

    public bool IsLiveMode => !IsDemoMode;
    public bool CanManageProfiles => !IsDemoMode && !IsBusy;
    public bool CanDeleteActiveProfile => CanManageProfiles && !_activeProfile.IsDefault;
    public string ActiveProfileSubtitle => string.IsNullOrWhiteSpace(_activeProfile.Description)
        ? (_activeProfile.IsDefault ? "Primary office / LAN servers" : "Isolated network profile")
        : _activeProfile.Description;

    public bool IsElevated { get; }
    public bool IsNotElevated => !IsElevated;
    public string ElevationLabel => IsElevated ? "Administrator" : "Standard User";

    public RemoteCredentialSession RemoteSession => _remoteSession;
    public bool HasRemoteCredentials => _remoteSession.HasCredentials;
    public bool IsRemoteCredentialRemembered => _isRemoteCredentialRemembered;
    public string ConnectAsLabel => _remoteSession.HasCredentials ? _remoteSession.Username : "Windows Login";
    public string ConnectAsSubtitle => !_remoteSession.HasCredentials
        ? "Click to Connect As..."
        : _isRemoteCredentialRemembered
            ? "Remembered (DPAPI encrypted)"
            : "Session-only remote auth";

    public AsyncRelayCommand ScanCommand { get; }
    public RelayCommand CancelScanCommand { get; }
    public AsyncRelayCommand ScanSelectedServerCommand { get; }
    public AsyncRelayCommand RefreshAdHealthCommand { get; }
    public AsyncRelayCommand StartStoppedAutoCommand { get; }
    public AsyncRelayCommand RefreshActiveLocksCommand { get; }
    public RelayCommand RemoveServerCommand { get; }
    public RelayCommand AutoAssignWavesCommand { get; }
    public RelayCommand DeleteProfileCommand { get; }
    public RelayCommand SelectAllVisibleCommand { get; }
    public RelayCommand ClearSelectionCommand { get; }
    public RelayCommand SelectStoppedCommand { get; }
    public RelayCommand SelectSqlCommand { get; }
    public RelayCommand ExportScanCsvCommand { get; }
    public RelayCommand OpenAuditFolderCommand { get; }
    public RelayCommand OpenDiagnosticsLogCommand { get; }
    public RelayCommand ClearSearchCommand { get; }
    public RelayCommand OpenGitHubReleasesCommand { get; }
    public RelayCommand NavigateCommand { get; }
    public RelayCommand SetServiceFilterCommand { get; }
    public RelayCommand ToggleDemoModeCommand { get; }

    public NavSection ActiveNavSection
    {
        get => _activeNavSection;
        set
        {
            if (SetProperty(ref _activeNavSection, value))
            {
                OnPropertyChanged(nameof(IsServicesView));
                OnPropertyChanged(nameof(IsServersView));
                OnPropertyChanged(nameof(IsActivityView));
                OnPropertyChanged(nameof(IsAutomationView));
                OnPropertyChanged(nameof(IsSettingsView));

                if (value == NavSection.Automation)
                {
                    Automation.RefreshAll();
                }
            }
        }
    }

    public bool IsServicesView => _activeNavSection == NavSection.Services;
    public bool IsServersView => _activeNavSection == NavSection.Servers;
    public bool IsActivityView => _activeNavSection == NavSection.Activity;
    public bool IsAutomationView => _activeNavSection == NavSection.Automation;
    public bool IsSettingsView => _activeNavSection == NavSection.Settings;

    public ServiceFilterMode ActiveServiceFilter
    {
        get => _activeServiceFilter;
        set
        {
            if (SetProperty(ref _activeServiceFilter, value))
            {
                OnPropertyChanged(nameof(IsFilterAll));
                OnPropertyChanged(nameof(IsFilterStopped));
                OnPropertyChanged(nameof(IsFilterSql));
                OnPropertyChanged(nameof(IsFilterRunning));
                RefreshFilteredView();
            }
        }
    }

    public ServerFilterOption? SelectedServerFilter
    {
        get => _selectedServerFilter;
        set
        {
            if (SetProperty(ref _selectedServerFilter, value))
            {
                RefreshFilteredView();
            }
        }
    }

    public bool HasSearchText => !string.IsNullOrWhiteSpace(_searchText);

    public int VisibleServicesCount
    {
        get
        {
            var count = 0;
            foreach (var _ in FilteredServices)
            {
                count++;
            }

            return count;
        }
    }

    public bool IsFiltered =>
        !string.IsNullOrWhiteSpace(_appliedSearchText) ||
        _activeServiceFilter != ServiceFilterMode.All ||
        !string.IsNullOrWhiteSpace(_selectedServerFilter?.Hostname);

    public string FilterStatusText => Services.Count == 0 || !IsFiltered
        ? string.Empty
        : $"Showing {VisibleServicesCount} of {Services.Count}";

    public bool IsFilterAll => _activeServiceFilter == ServiceFilterMode.All;
    public bool IsFilterStopped => _activeServiceFilter == ServiceFilterMode.StoppedAlerts;
    public bool IsFilterSql => _activeServiceFilter == ServiceFilterMode.Sql;
    public bool IsFilterRunning => _activeServiceFilter == ServiceFilterMode.Running;

    public string AuditLogDirectory => _settings.AuditLogDirectory;
    public int ServersCount => Servers.Count;
    public int EnabledServersCount => Servers.Count(s => s.Enabled);
    public bool HasSelection => _selectedCount > 0;
    public bool HasNoServices => Services.Count == 0 && !IsBusy;
    public string ServicesHeaderSuffix => IsScanning
        ? " enabled server(s) — scanning..."
        : " enabled server(s) ready";
    public string EmptyStateTitle => _hasCompletedScan
        ? "No matching services found"
        : "Ready to scan";
    public string EmptyStateDescription => _hasCompletedScan
        ? "No services matched the current account filter on the scanned server(s). Check your target account, enable 'All domain accounts', or check the Servers tab for connection errors."
        : EnabledServersCount > 0
            ? $"{EnabledServersCount} enabled server(s) loaded in {(IsDemoMode ? "Demo Mode" : $"profile '{_activeProfile.Name}'")}. Click Scan Servers to inspect all, or open Servers to scan one at a time."
            : "Add servers in the Servers tab and click Scan, or switch to Demo Mode to explore with sample Windows and SQL Server services.";

    public bool AllVisibleSelected
    {
        get
        {
            var hasAny = false;
            foreach (ServiceRowViewModel row in FilteredServices)
            {
                hasAny = true;
                if (!row.IsSelected)
                {
                    return false;
                }
            }

            return hasAny;
        }
        set
        {
            SetSelectionOnVisible(value);
            OnPropertyChanged();
        }
    }

    public bool IsDemoMode
    {
        get => _settings.IsDemoMode;
        set
        {
            if (_settings.IsDemoMode == value)
            {
                return;
            }

            _settings.IsDemoMode = value;
            if (value)
            {
                if (string.IsNullOrWhiteSpace(_settings.TargetAccount))
                {
                    _settings.TargetAccount = @"CONTOSO\svc_bi_prod";
                    OnPropertyChanged(nameof(TargetAccount));
                }

                _settings.ScanAllCustomDomainAccounts = false;
                OnPropertyChanged(nameof(ScanAllCustomDomainAccounts));
            }
            else
            {
                _settings.TargetAccount = _activeProfile.TargetAccount;
                _settings.ScanAllCustomDomainAccounts = _activeProfile.ScanAllCustomDomainAccounts;
                OnPropertyChanged(nameof(TargetAccount));
                OnPropertyChanged(nameof(ScanAllCustomDomainAccounts));
            }

            if (!value && _demoBackend.IsScaleStressMode)
            {
                _demoBackend.ResetToStandardDemo();
                OnPropertyChanged(nameof(IsDemoStressLabActive));
            }

            SaveSettings();
            _adHealthCache.Clear();
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsLiveMode));
            OnPropertyChanged(nameof(CanManageProfiles));
            OnPropertyChanged(nameof(CanDeleteActiveProfile));
            OnPropertyChanged(nameof(ModeBadgeText));
            OnPropertyChanged(nameof(ModeSubtitle));
            LoadServersForCurrentMode(preserveExistingStatuses: false);
            _hasCompletedScan = false;
            ClearServices();
            RecomputeSummaryCounters();
            NotifyEmptyStateProperties();
            RaiseAllCommandStates();
            LogActivity(value
                ? "Switched to DEMO MODE (safe simulated lab data — no real servers are touched)."
                : $"Switched to LIVE MODE — profile '{_activeProfile.Name}' (connects to real Windows/SQL servers & Active Directory).");
            if (value)
            {
                RunSafeAsync(ScanAllAsync, "ModeSwitchScan");
            }
            else
            {
                StatusMessage = EnabledServersCount > 0
                    ? $"Switched to Live Mode — profile '{_activeProfile.Name}' ({EnabledServersCount} enabled server(s)). Click Scan when ready."
                    : $"Switched to Live Mode — profile '{_activeProfile.Name}'. Add servers in the Servers tab to begin.";
            }
        }
    }

    public string ModeBadgeText => IsDemoMode ? "Demo Mode" : "Live Mode";
    public string ModeSubtitle => IsDemoMode
        ? (_demoBackend.IsScaleStressMode ? "50-Server Stress Lab (1,000 svcs)" : "Simulated Contoso lab")
        : $"Profile: {_activeProfile.Name}";

    public bool IsDemoStressLabActive
    {
        get => _demoBackend.IsScaleStressMode;
        set
        {
            if (!IsDemoMode || IsBusy || _demoBackend.IsScaleStressMode == value)
            {
                OnPropertyChanged();
                return;
            }

            if (value)
            {
                _demoBackend.LoadScaleTestDataset(serverCount: 50, servicesPerServer: 20);
                _settings.ScanAllCustomDomainAccounts = true;
                OnPropertyChanged(nameof(ScanAllCustomDomainAccounts));
                LogActivity("Loaded 50-Server Stress Lab (50 servers × 20 services = 1,000 simulated services).");
            }
            else
            {
                _demoBackend.ResetToStandardDemo();
                _settings.TargetAccount = @"CONTOSO\svc_bi_prod";
                _settings.ScanAllCustomDomainAccounts = false;
                OnPropertyChanged(nameof(TargetAccount));
                OnPropertyChanged(nameof(ScanAllCustomDomainAccounts));
                LogActivity("Switched back to standard 3-server Contoso Demo Lab.");
            }

            OnPropertyChanged();
            OnPropertyChanged(nameof(ModeSubtitle));
            LoadServersForCurrentMode(preserveExistingStatuses: false);
            ClearServices();
            RecomputeSummaryCounters();
            RunSafeAsync(ScanAllAsync, "StressLabScan");
        }
    }

    public string TargetAccount
    {
        get => _settings.TargetAccount;
        set
        {
            if (_settings.TargetAccount == value)
            {
                return;
            }

            _settings.TargetAccount = value;
            if (!IsDemoMode)
            {
                _activeProfile.TargetAccount = value?.Trim() ?? string.Empty;
                SaveProfileCatalog();
            }

            SaveSettings();
            OnPropertyChanged();
        }
    }

    public bool ScanAllCustomDomainAccounts
    {
        get => _settings.ScanAllCustomDomainAccounts;
        set
        {
            if (_settings.ScanAllCustomDomainAccounts == value)
            {
                return;
            }

            _settings.ScanAllCustomDomainAccounts = value;
            if (!IsDemoMode)
            {
                _activeProfile.ScanAllCustomDomainAccounts = value;
                SaveProfileCatalog();
            }

            SaveSettings();
            OnPropertyChanged();
        }
    }

    public bool AutoScanOnStartup
    {
        get => _settings.AutoScanOnStartup;
        set
        {
            if (_settings.AutoScanOnStartup == value)
            {
                return;
            }

            _settings.AutoScanOnStartup = value;
            SaveSettings();
            OnPropertyChanged();
        }
    }

    public bool RunAtWindowsStartup
    {
        get => _settings.RunAtWindowsStartup;
        set
        {
            if (_settings.RunAtWindowsStartup == value)
            {
                return;
            }

            try
            {
                _startupService.SetEnabled(value);
                _settings.RunAtWindowsStartup = value;
                SaveSettings();
                OnPropertyChanged();
                LogActivity(value
                    ? "Enabled automatic launch at Windows login (--startup health check mode)."
                    : "Disabled automatic launch at Windows login.");
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(MainViewModel), "Failed toggling Windows startup registration", ex);
                StatusMessage = $"Could not update Windows Startup registry key: {ex.Message}";
                LogActivity(StatusMessage);
            }
        }
    }

    public bool AlwaysRunAsAdministrator
    {
        get => _settings.AlwaysRunAsAdministrator;
        set
        {
            if (_settings.AlwaysRunAsAdministrator == value)
            {
                return;
            }

            _settings.AlwaysRunAsAdministrator = value;
            SaveSettings();
            OnPropertyChanged();
            LogActivity(value
                ? "Enabled auto-elevation to Administrator on manual launch."
                : "Disabled auto-elevation on launch.");
        }
    }

    public TeamLockModeOption SelectedTeamLockMode
    {
        get => TeamLockModeOptions.FirstOrDefault(o => o.Mode == _settings.TeamLockMode) ?? TeamLockModeOptions[0];
        set
        {
            if (value is null || _settings.TeamLockMode == value.Mode)
            {
                return;
            }

            _settings.TeamLockMode = value.Mode;
            SaveSettings();
            ActiveTeamLocks.Clear();
            ActiveLocksStatusText = IsTeamLockDistributed
                ? "Click 'Check Active Locks' to inspect live team leases."
                : "Distributed team locking is off (local machine mutex remains active).";
            OnPropertyChanged();
            OnPropertyChanged(nameof(TeamLockModeDescription));
            OnPropertyChanged(nameof(IsTeamLockDistributed));
            OnPropertyChanged(nameof(IsTeamLockWmiMode));
            OnPropertyChanged(nameof(IsTeamLockSharedFolderMode));
            OnPropertyChanged(nameof(HasActiveTeamLocks));
            RefreshActiveLocksCommand.RaiseCanExecuteChanged();
            LogActivity($"Team locking mode changed to: {value.Title}");
        }
    }

    public string TeamLockModeDescription => SelectedTeamLockMode.Description;
    public bool IsTeamLockDistributed => _settings.TeamLockMode != TeamLockMode.LocalOnly;
    public bool IsTeamLockWmiMode => _settings.TeamLockMode == TeamLockMode.TargetServerWmi;
    public bool IsTeamLockSharedFolderMode => _settings.TeamLockMode == TeamLockMode.SharedFolder;
    public bool HasActiveTeamLocks => ActiveTeamLocks.Count > 0;

    public string TeamLockCoordinatorServer
    {
        get => _settings.TeamLockCoordinatorServer;
        set
        {
            var normalized = value?.Trim() ?? string.Empty;
            if (string.Equals(_settings.TeamLockCoordinatorServer, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _settings.TeamLockCoordinatorServer = normalized;
            SaveSettings();
            OnPropertyChanged();
        }
    }

    public string TeamLockSharedFolder
    {
        get => _settings.TeamLockSharedFolder;
        set
        {
            var normalized = value?.Trim() ?? string.Empty;
            if (string.Equals(_settings.TeamLockSharedFolder, normalized, StringComparison.Ordinal))
            {
                return;
            }

            _settings.TeamLockSharedFolder = normalized;
            SaveSettings();
            OnPropertyChanged();
        }
    }

    public int TeamLockTtlMinutes
    {
        get => _settings.TeamLockTtlMinutes;
        set
        {
            var clamped = Math.Clamp(value, 2, 60);
            if (_settings.TeamLockTtlMinutes == clamped)
            {
                return;
            }

            _settings.TeamLockTtlMinutes = clamped;
            SaveSettings();
            OnPropertyChanged();
        }
    }

    public string ActiveLocksStatusText
    {
        get => _activeLocksStatusText;
        private set => SetProperty(ref _activeLocksStatusText, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(IsNotBusy));
                OnPropertyChanged(nameof(HasNoServices));
                OnPropertyChanged(nameof(CanManageProfiles));
                OnPropertyChanged(nameof(CanDeleteActiveProfile));
                RaiseAllCommandStates();
            }
        }
    }

    public bool IsNotBusy => !IsBusy;

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                OnPropertyChanged(nameof(ServicesHeaderSuffix));
                CancelScanCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsBatchRunning
    {
        get => _isBatchRunning;
        private set => SetProperty(ref _isBatchRunning, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (SetProperty(ref _searchText, value))
            {
                OnPropertyChanged(nameof(HasSearchText));
                if (_searchDebounceTimer is not null)
                {
                    _searchDebounceTimer.Stop();
                    _searchDebounceTimer.Start();
                }
                else
                {
                    _appliedSearchText = _searchText;
                    _appliedSearchTerms = ServiceMetrics.ParseSearchTerms(_appliedSearchText);
                    RefreshFilteredView();
                }
            }
        }
    }

    public ServerRowViewModel? SelectedServer
    {
        get => _selectedServer;
        set
        {
            if (SetProperty(ref _selectedServer, value))
            {
                RemoveServerCommand.RaiseCanExecuteChanged();
                ScanSelectedServerCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ServiceRowViewModel? SelectedService
    {
        get => _selectedService;
        set
        {
            if (SetProperty(ref _selectedService, value) &&
                value is not null &&
                !string.IsNullOrWhiteSpace(value.AccountName) &&
                !AccountMatcher.Matches(AdHealth.AccountInput, value.AccountName))
            {
                var acct = value.AccountName;
                RunSafeAsync(() => InspectAccountHealthAsync(acct, forceLive: false), "InspectRowAccount");
            }
        }
    }

    public AccountHealthInfo AdHealth
    {
        get => _adHealth;
        private set
        {
            if (SetProperty(ref _adHealth, value))
            {
                OnPropertyChanged(nameof(AdHealthSeverity));
                OnPropertyChanged(nameof(AdHealthHeadline));
                OnPropertyChanged(nameof(AdHealthMeta));
                OnPropertyChanged(nameof(AdHealthChipText));
                OnPropertyChanged(nameof(AdHealthTooltip));
            }
        }
    }

    public HealthSeverity AdHealthSeverity => AdHealth.GetSeverity(_settings.PasswordExpiryWarningDays);

    public string AdHealthHeadline => string.IsNullOrWhiteSpace(AdHealth.StatusMessage)
        ? "No Active Directory health data yet."
        : AdHealth.StatusMessage;

    public string AdHealthMeta
    {
        get
        {
            if (!AdHealth.IsFound)
            {
                return string.IsNullOrWhiteSpace(AdHealth.AccountInput)
                    ? "Run a scan or click any service row to inspect its Active Directory password expiry."
                    : $"Account '{AdHealth.AccountInput}' could not be verified in Active Directory.";
            }

            var expiry = AdHealth.PasswordNeverExpires
                ? "Never Expires"
                : AdHealth.PasswordExpiresOn is DateTime exp
                    ? $"{exp:yyyy-MM-dd} ({AdHealth.DaysUntilPasswordExpires}d left)"
                    : "Unknown";

            var locked = AdHealth.IsLockedOut ? "LOCKED OUT" : "Unlocked";
            var enabled = AdHealth.IsEnabled ? "Enabled" : "Disabled";
            var lastLogon = AdHealth.LastLogon is DateTime ll ? $"  |  Last Logon: {ll:yyyy-MM-dd HH:mm}" : string.Empty;
            var lastBad = AdHealth.LastBadPasswordAttempt is DateTime lb ? $"  |  Last Bad Pwd: {lb:yyyy-MM-dd HH:mm}" : string.Empty;

            return $"Account: {AdHealth.AccountInput}  |  State: {enabled} / {locked}  |  Password Expiry: {expiry}  |  Bad Logons: {AdHealth.BadLogonCount}{lastLogon}{lastBad}";
        }
    }

    public string AdHealthChipText
    {
        get
        {
            if (string.IsNullOrWhiteSpace(AdHealth.AccountInput))
            {
                return "AD Health: Click Scan";
            }

            var (_, shortUser) = AccountMatcher.ParseAccount(AdHealth.AccountInput);
            var label = string.IsNullOrWhiteSpace(shortUser) ? AdHealth.AccountInput : shortUser;

            if (!AdHealth.IsFound) return $"AD ({label}): Unavailable";
            if (AdHealth.IsLockedOut) return $"AD ({label}): LOCKED OUT";
            if (!AdHealth.IsEnabled) return $"AD ({label}): DISABLED";
            if (AdHealth.IsGmsa) return $"AD ({label}): Managed (gMSA)";
            if (AdHealth.PasswordNeverExpires) return $"AD ({label}): Never expires";

            if (AdHealth.PasswordExpiresOn is DateTime exp && AdHealth.DaysUntilPasswordExpires is int days)
            {
                return days <= 0
                    ? $"AD ({label}): EXPIRED ({exp:yyyy-MM-dd})"
                    : $"AD ({label}): {days}d left ({exp:yyyy-MM-dd})";
            }

            return $"AD ({label}): Healthy";
        }
    }

    public string AdHealthTooltip =>
        $"{AdHealthHeadline}\n{AdHealthMeta}\n\nTip: Click this badge to force a fresh Active Directory lookup.";

    public int TotalServicesCount => Services.Count;
    public int RunningCount => _runningCount;
    public int SqlServicesCount => _sqlServicesCount;
    public int StoppedAutoAlertCount => _stoppedAutoAlertCount;
    public bool HasStoppedAutoAlerts => _stoppedAutoAlertCount > 0;
    public int SelectedCount => _selectedCount;

    public string? LastAuditFilePath
    {
        get => _lastAuditFilePath;
        private set => SetProperty(ref _lastAuditFilePath, value);
    }

    public IReadOnlyList<ServiceItem> GetSelectedServiceItems()
    {
        var selected = new List<ServiceItem>(_selectedCount);
        foreach (var row in Services)
        {
            if (row.IsSelected)
            {
                selected.Add(row.Model);
            }
        }

        return selected;
    }

    public void SetRemoteCredentials(string username, char[] passwordChars, bool rememberMe, bool autoScan = true)
    {
        _remoteSession.Set(username, passwordChars);
        _adHealthCache.Clear();

        if (rememberMe)
        {
            try
            {
                _credentialStore.Save(_remoteSession.Username, _remoteSession.Password.Span);
                _isRemoteCredentialRemembered = true;
            }
            catch (Exception ex)
            {
                _isRemoteCredentialRemembered = false;
                AppDiagnostics.Warn(nameof(MainViewModel), "Failed saving DPAPI remembered credentials", ex);
                LogActivity($"Warning: could not persist DPAPI credentials (kept in memory for session only): {ex.Message}");
            }
        }
        else
        {
            _credentialStore.Clear();
            _isRemoteCredentialRemembered = false;
        }

        NotifyRemoteCredentialProperties();
        LogActivity(_isRemoteCredentialRemembered
            ? $"Remote connection credentials set to '{_remoteSession.Username}' (remembered via Windows DPAPI)."
            : $"Remote connection credentials set to '{_remoteSession.Username}' (in-memory session only).");

        if (autoScan)
        {
            RunSafeAsync(ScanAllAsync, "ConnectAsAutoScan");
        }
    }

    public void ClearRemoteCredentials()
    {
        _remoteSession.ClearProfileDefault();
        _credentialStore.Clear();
        _isRemoteCredentialRemembered = false;
        _adHealthCache.Clear();
        NotifyRemoteCredentialProperties();
        LogActivity("Cleared profile default Connect As credentials (reverted to Windows login; any per-server overrides remain active).");
    }

    public void SetServerCredentials(
        ServerRowViewModel serverRow,
        string username,
        char[] passwordChars,
        bool rememberMe,
        bool autoScanServer = true)
    {
        if (serverRow is null || string.IsNullOrWhiteSpace(username) || passwordChars.Length == 0)
        {
            return;
        }

        var host = serverRow.Hostname.Trim();
        var cleanUser = username.Trim();
        _remoteSession.SetServerOverride(host, cleanUser, passwordChars);

        var remembered = false;
        if (rememberMe)
        {
            try
            {
                var (_, resolvedPwd) = _remoteSession.ResolveForServer(host);
                _perServerCredentialStore.SaveServer(host, cleanUser, resolvedPwd.Span);
                remembered = true;
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(MainViewModel), $"Failed saving DPAPI per-server credentials for '{host}'", ex);
                LogActivity($"Warning: could not persist DPAPI login for {serverRow.EffectiveLabel} (session-only): {ex.Message}");
            }
        }
        else
        {
            _perServerCredentialStore.RemoveServer(host);
        }

        serverRow.CustomAuthUsername = cleanUser;
        serverRow.IsCustomAuthRemembered = remembered;
        LogActivity(remembered
            ? $"Set dedicated login '{cleanUser}' for {serverRow.EffectiveLabel} (remembered via Windows DPAPI)."
            : $"Set dedicated login '{cleanUser}' for {serverRow.EffectiveLabel} (session-only).");

        if (autoScanServer && !IsBusy)
        {
            RunSafeAsync(() => ScanSingleServerAsync(serverRow), "PerServerLoginScan");
        }
    }

    public void ClearServerCredentials(ServerRowViewModel serverRow)
    {
        if (serverRow is null)
        {
            return;
        }

        var host = serverRow.Hostname.Trim();
        _remoteSession.ClearServerOverride(host);
        _perServerCredentialStore.RemoveServer(host);
        serverRow.CustomAuthUsername = string.Empty;
        serverRow.IsCustomAuthRemembered = false;
        LogActivity($"Cleared dedicated login for {serverRow.EffectiveLabel}; reverted to Profile Default.");
    }

    public void Dispose()
    {
        _searchDebounceTimer?.Stop();
        _stagedUpdatePollTimer?.Stop();
        _scanCts?.Cancel();
        _scanCts?.Dispose();
        _adHealthCache.Dispose();
        ClearServices();
        _remoteSession.Dispose();
    }

    public async Task InitializeAsync(bool launchedAtWindowsStartup)
    {
        LogActivity(launchedAtWindowsStartup
            ? "Launched via Windows Startup (--startup). Running initial health scan..."
            : $"Initialized SvcPilot ({ModeBadgeText}).");

        if (AutoScanOnStartup || launchedAtWindowsStartup)
        {
            await ScanAllAsync();

            if (launchedAtWindowsStartup && _settings.AlertOnStoppedAutoServices && _stoppedAutoAlertCount > 0)
            {
                var stoppedNames = Services
                    .Where(s => s.IsStoppedAutoAlert)
                    .Select(s => $"• {s.ServerDisplayPrimary} ({s.ServerName}) — {s.DisplayName} ({s.ServiceName})")
                    .ToList();

                var summary = $"Startup Service Check Alert:\n\n{_stoppedAutoAlertCount} Automatic service(s) are NOT running:\n"
                    + string.Join("\n", stoppedNames)
                    + "\n\nTip: Verify the account password/lockout state before starting them.";

                StartupAlertRaised?.Invoke(this, summary);
            }
        }
        else
        {
            StatusMessage = EnabledServersCount > 0
                ? $"Ready — {EnabledServersCount} enabled server(s) loaded. Click Scan to inspect all, or scan individual servers in Servers."
                : "Ready — add servers in the Servers tab or switch to Demo Mode.";
        }
    }

    public Task ScanAllAsync()
    {
        var enabledServers = Servers.Where(s => s.Enabled).ToList();
        if (enabledServers.Count == 0)
        {
            StatusMessage = "Add or enable at least one server in the Servers tab first.";
            return Task.CompletedTask;
        }

        return ScanServersCoreAsync(enabledServers, clearUnrelatedServices: true);
    }

    public Task ScanSingleServerAsync(ServerRowViewModel? serverRow)
    {
        if (serverRow is null)
        {
            return Task.CompletedTask;
        }

        if (!serverRow.Enabled)
        {
            serverRow.Enabled = true;
        }

        return ScanServersCoreAsync([serverRow], clearUnrelatedServices: false);
    }

    private void CancelActiveScan()
    {
        if (_scanCts is not null && !_scanCts.IsCancellationRequested)
        {
            StatusMessage = "Canceling scan...";
            _scanCts.Cancel();
        }
    }

    private async Task ScanServersCoreAsync(
        IReadOnlyList<ServerRowViewModel> targetServers,
        bool clearUnrelatedServices)
    {
        if (IsBusy || targetServers.Count == 0)
        {
            return;
        }

        if (!ScanAllCustomDomainAccounts && string.IsNullOrWhiteSpace(TargetAccount))
        {
            StatusMessage = "Enter a target account (e.g., DOMAIN\\svc_account) or check 'All domain accounts'.";
            return;
        }

        _scanCts?.Cancel();
        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        IsBusy = true;
        IsScanning = true;
        try
        {
            StatusMessage = targetServers.Count == 1
                ? $"Scanning {targetServers[0].EffectiveLabel}..."
                : $"Scanning {targetServers.Count} server(s) (up to {MaxConcurrentServerScans} in parallel)...";

            if (clearUnrelatedServices)
            {
                ClearServices();
                RecomputeSummaryCounters();
            }

            var scanner = GetScanner();

            using var throttle = new SemaphoreSlim(MaxConcurrentServerScans);
            var tasks = targetServers.Select(async srvRow =>
            {
                await throttle.WaitAsync(ct);
                try
                {
                    srvRow.IsScanning = true;
                    srvRow.ScanStatus = "Scanning...";
                    srvRow.HasError = false;
                    var (remoteUser, remotePwd) = _remoteSession.ResolveForServer(srvRow.Hostname);
                    var result = await scanner.ScanServerAsync(
                        srvRow.Model,
                        TargetAccount,
                        ScanAllCustomDomainAccounts,
                        remoteUser,
                        remotePwd,
                        ct);
                    return (srvRow, result);
                }
                finally
                {
                    srvRow.IsScanning = false;
                    throttle.Release();
                }
            }).ToList();

            var results = await Task.WhenAll(tasks);

            var reachableCount = 0;
            var scannedHosts = new HashSet<string>(
                targetServers.Select(s => s.Hostname),
                StringComparer.OrdinalIgnoreCase);

            var freshRowsForScanned = new List<ServiceRowViewModel>();

            foreach (var (srvRow, scanResult) in results)
            {
                if (scanResult.Reachable)
                {
                    reachableCount++;
                    srvRow.MatchedCount = scanResult.Services.Count;
                    srvRow.HasError = false;
                    srvRow.ScanStatus = $"Online • {scanResult.Services.Count} matched ({scanResult.DurationMs} ms)";

                    foreach (var svc in scanResult.Services)
                    {
                        var row = new ServiceRowViewModel(svc);
                        row.PropertyChanged += OnServiceRowPropertyChanged;
                        freshRowsForScanned.Add(row);
                    }
                }
                else
                {
                    srvRow.MatchedCount = 0;
                    srvRow.HasError = true;
                    srvRow.ScanStatus = $"Error: {scanResult.ErrorMessage}";
                    LogActivity($"[SCAN ERROR] {srvRow.EffectiveLabel}: {scanResult.ErrorMessage}");
                }
            }

            if (clearUnrelatedServices)
            {
                foreach (var row in freshRowsForScanned)
                {
                    _serviceIndex[row.Model.UniqueKey] = row;
                }

                Services.ReplaceAll(freshRowsForScanned);
            }
            else
            {
                // Isolated merge: preserve every unrelated server's rows, selections, and notes intact
                var mergedRows = new List<ServiceRowViewModel>(Services.Count + freshRowsForScanned.Count);
                foreach (var existing in Services)
                {
                    if (scannedHosts.Contains(existing.ServerName))
                    {
                        existing.PropertyChanged -= OnServiceRowPropertyChanged;
                        _serviceIndex.Remove(existing.Model.UniqueKey);
                        if (ReferenceEquals(_selectedService, existing))
                        {
                            _selectedService = null;
                        }
                    }
                    else
                    {
                        mergedRows.Add(existing);
                    }
                }

                foreach (var fresh in freshRowsForScanned)
                {
                    _serviceIndex[fresh.Model.UniqueKey] = fresh;
                    mergedRows.Add(fresh);
                }

                Services.ReplaceAll(mergedRows);
            }

            _hasCompletedScan = true;
            RebuildServerFilterOptions();
            RecomputeSummaryCounters();
            NotifyEmptyStateProperties();
            RefreshFilteredView();

            var adAccountToInspect = !ScanAllCustomDomainAccounts && !string.IsNullOrWhiteSpace(TargetAccount)
                ? TargetAccount
                : _primaryDiscoveredAccount;

            if (!string.IsNullOrWhiteSpace(adAccountToInspect) &&
                (clearUnrelatedServices || !AdHealth.IsFound))
            {
                await InspectAccountHealthAsync(adAccountToInspect, forceLive: false, ct);
            }

            StatusMessage = targetServers.Count == 1
                ? reachableCount == 1
                    ? $"Scanned {targetServers[0].EffectiveLabel}: {freshRowsForScanned.Count} matched ({Services.Count} total service(s))."
                    : $"Scan failed for {targetServers[0].EffectiveLabel}: {targetServers[0].ScanStatus}"
                : $"Scan complete: {Services.Count} service(s) across {reachableCount}/{targetServers.Count} reachable server(s) " +
                  $"({_sqlServicesCount} SQL Server, {_stoppedAutoAlertCount} Stopped Auto alerts).";
            LogActivity(StatusMessage);
        }
        catch (OperationCanceledException)
        {
            foreach (var srvRow in targetServers)
            {
                srvRow.IsScanning = false;
                if (srvRow.ScanStatus == "Scanning...")
                {
                    srvRow.ScanStatus = "Scan canceled";
                }
            }

            StatusMessage = "Scan canceled.";
            LogActivity("Scan canceled by user.");
        }
        finally
        {
            IsScanning = false;
            IsBusy = false;
        }
    }

    public async Task RefreshAdHealthAsync(bool forceLive = true)
    {
        if (IsBusy)
        {
            return;
        }

        var accountToCheck = ResolveAdAccountToInspect();
        if (string.IsNullOrWhiteSpace(accountToCheck))
        {
            StatusMessage = "Run a scan or enter a target domain account to inspect Active Directory health.";
            return;
        }

        IsBusy = true;
        try
        {
            await InspectAccountHealthAsync(accountToCheck, forceLive);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public string? LastManualVaultSyncNote { get; private set; }
    public bool LastManualVaultSyncRequiredWarning { get; private set; }
    public string? LastManualEmailReportNote { get; private set; }

    public async Task<BatchUpdateReport> RunBatchUpdateAsync(
        BatchUpdateRequest request,
        bool sendServiceEmailReport = false)
    {
        IsBusy = true;
        IsBatchRunning = !request.DryRun;
        LastManualVaultSyncNote = null;
        LastManualVaultSyncRequiredWarning = false;
        LastManualEmailReportNote = null;

        char[]? passwordCopy = (!request.DryRun && !IsDemoMode && request.PasswordChars.Length > 0)
            ? request.PasswordChars.ToArray()
            : null;
        var fallbackTargetAcct = !string.IsNullOrWhiteSpace(request.TargetAccountOverride)
            ? request.TargetAccountOverride.Trim()
            : request.SelectedServices.FirstOrDefault(s => !s.IsGmsaAccount)?.AccountName ?? TargetAccount;

        try
        {
            var lockManager = BatchLockManagerFactory.Create(_settings, IsDemoMode);
            var orchestrator = new BatchOrchestrator(GetAdService(), GetUpdater(), lockManager: lockManager);
            var progress = new Progress<string>(msg =>
            {
                StatusMessage = msg;
                LogActivity(msg);
            });

            BatchUpdateReport report;
            using (request)
            {
                report = await orchestrator.ExecuteBatchAsync(request, progress);
            }

            foreach (var outcome in report.Outcomes)
            {
                var key = ServiceItem.BuildUniqueKey(outcome.ServerName, outcome.ServiceName);
                if (_serviceIndex.TryGetValue(key, out var row))
                {
                    row.State = outcome.AfterState;
                    if (!outcome.WasDryRun && outcome.Success && !string.IsNullOrWhiteSpace(outcome.AccountUsed))
                    {
                        row.AccountName = outcome.AccountUsed;
                    }

                    row.LastActionSuccess = outcome.Skipped ? null : outcome.Success;
                    row.LastActionResult = outcome.WasDryRun
                        ? $"[Dry-Run] {outcome.Message}"
                        : outcome.Skipped || outcome.CircuitBreakerHalted
                            ? outcome.Message
                            : $"{outcome.BeforeState} → {outcome.AfterState}: {outcome.Message}";
                }
            }

            try
            {
                LastAuditFilePath = AuditLogger.ExportBatchReportCsv(report, _settings.AuditLogDirectory);
                LogActivity($"Audit log saved: {LastAuditFilePath}");
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(MainViewModel), "Failed exporting batch audit CSV", ex);
                LogActivity($"Warning: could not export audit CSV: {ex.Message}");
            }

            var effectiveAcct = report.Outcomes.FirstOrDefault(o => !o.Skipped && !string.IsNullOrWhiteSpace(o.AccountUsed))?.AccountUsed
                ?? fallbackTargetAcct;

            var passwordConfirmed = !report.WasDryRun &&
                                    !report.LockBlocked &&
                                    !IsDemoMode &&
                                    passwordCopy is { Length: > 0 } &&
                                    ((report.AdPasswordChangePerformed && report.AdPasswordChangeSucceeded) ||
                                     (!report.AdPasswordChangePerformed && report.AdValidationPerformed && report.AdValidationPassed && report.SucceededCount > 0));

            var vaultSynced = false;
            if (passwordConfirmed && !string.IsNullOrWhiteSpace(effectiveAcct))
            {
                _adHealthCache.Clear();

                // Update in-memory + remembered Connect As DPAPI credentials if they match the rotated/updated account
                _remoteSession.UpdateMatchingPasswords(effectiveAcct, passwordCopy!);
                RefreshRememberedCredentialsForAccount(effectiveAcct);

                // Sync encrypted machine vault (vault.dpapi) if this VM manages the same AD account
                var (synced, syncMsg) = Automation.TrySyncVaultAfterManualBatch(effectiveAcct, passwordCopy!);
                vaultSynced = synced;
                if (!string.IsNullOrWhiteSpace(syncMsg))
                {
                    LastManualVaultSyncNote = syncMsg;
                    LastManualVaultSyncRequiredWarning = !synced;
                }

                await InspectAccountHealthAsync(effectiveAcct, forceLive: true);
                NotifyRemoteCredentialProperties();
            }

            if (sendServiceEmailReport && !report.WasDryRun && !report.LockBlocked && !IsDemoMode)
            {
                var autoReport = EmailReportFormatter.BuildFromManualBatchReport(
                    report,
                    effectiveAcct ?? string.Empty,
                    Servers.Select(s => s.Model).ToList(),
                    LastAuditFilePath,
                    AdHealth,
                    vaultSynced);

                var (sent, mailMsg) = await Automation.SendManualBatchReportAsync(autoReport);
                LastManualEmailReportNote = sent ? $"Sent ({mailMsg})" : $"Failed ({mailMsg})";
            }

            RecomputeSummaryCounters();
            FilteredServices.Refresh();
            var skippedPart = report.SkippedCount > 0 ? $", {report.SkippedCount} skipped (gMSA)" : string.Empty;
            var retryPart = report.TotalRetryCount > 0 ? $", {report.TotalRetryCount} retry(s)" : string.Empty;
            var breakerPart = report.CircuitBreakerTripped ? " — Circuit Breaker tripped!" : string.Empty;
            StatusMessage = report.LockBlocked
                ? report.LockStatusMessage
                : report.WasDryRun
                    ? $"Dry-Run complete: {report.SucceededCount}/{report.TotalTargeted} eligible service(s) previewed{skippedPart}."
                    : $"Batch finished: {report.SucceededCount}/{report.TotalTargeted} succeeded{skippedPart}, {report.FailedCount} failed{retryPart}, {report.RegressionCount} regression(s){breakerPart}.";

            return report;
        }
        finally
        {
            if (passwordCopy is not null)
            {
                Array.Clear(passwordCopy, 0, passwordCopy.Length);
            }

            IsBatchRunning = false;
            IsBusy = false;
        }
    }

    private void RefreshRememberedCredentialsForAccount(string accountName)
    {
        if (_isRemoteCredentialRemembered &&
            _remoteSession.HasCredentials &&
            AccountMatcher.Matches(_remoteSession.Username, accountName))
        {
            try
            {
                _credentialStore.Save(_remoteSession.Username, _remoteSession.Password.Span);
            }
            catch (Exception ex)
            {
                AppDiagnostics.Warn(nameof(MainViewModel), "Could not refresh saved DPAPI credential after rotation", ex);
            }
        }

        foreach (var srvRow in Servers)
        {
            if (srvRow.IsCustomAuthRemembered &&
                srvRow.HasCustomAuth &&
                AccountMatcher.Matches(srvRow.CustomAuthUsername, accountName))
            {
                try
                {
                    var (ovUser, ovPwd) = _remoteSession.ResolveForServer(srvRow.Hostname);
                    if (!string.IsNullOrWhiteSpace(ovUser) && !ovPwd.IsEmpty)
                    {
                        _perServerCredentialStore.SaveServer(srvRow.Hostname, ovUser, ovPwd.Span);
                    }
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(MainViewModel), $"Could not refresh per-server DPAPI login for '{srvRow.Hostname}' after rotation", ex);
                }
            }
        }
    }

    private async Task SyncDesktopCredentialsFromVaultAfterRotationAsync(string rotatedAccount, string vaultFilePath)
    {
        if (string.IsNullOrWhiteSpace(rotatedAccount) || string.IsNullOrWhiteSpace(vaultFilePath))
        {
            return;
        }

        try
        {
            var vault = new MachineVaultStore(vaultFilePath, applyStrictAdminAcls: false);
            if (vault.TryGetSecret(MachineVaultStore.SlotAdAccount, out var vaultedUser, out var pwdChars) &&
                pwdChars.Length > 0)
            {
                try
                {
                    if (AccountMatcher.Matches(vaultedUser, rotatedAccount))
                    {
                        _remoteSession.UpdateMatchingPasswords(rotatedAccount, pwdChars);
                        RefreshRememberedCredentialsForAccount(rotatedAccount);
                        NotifyRemoteCredentialProperties();
                    }
                }
                finally
                {
                    Array.Clear(pwdChars, 0, pwdChars.Length);
                }
            }
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MainViewModel), "Could not sync desktop credentials from vault after live rotation", ex);
        }

        _adHealthCache.Clear();
        await InspectAccountHealthAsync(rotatedAccount, forceLive: true);
    }

    public async Task StartStoppedAutoServicesAsync()
    {
        if (IsBusy)
        {
            return;
        }

        var stoppedAutos = Services.Where(s => s.IsStoppedAutoAlert).ToList();
        if (stoppedAutos.Count == 0)
        {
            StatusMessage = "No stopped Automatic services found.";
            return;
        }

        if (AdHealth.IsFound && AdHealth.IsLockedOut)
        {
            StatusMessage = "BLOCKED: Target AD account is LOCKED OUT. Unlock the account and update credentials before starting services.";
            LogActivity(StatusMessage);
            return;
        }

        IsBusy = true;
        try
        {
            var updater = GetUpdater();
            var started = 0;
            var failed = 0;

            foreach (var row in stoppedAutos)
            {
                StatusMessage = $"Starting {row.DisplayName} on {row.ServerDisplayPrimary}...";
                try
                {
                    var (remoteUser, remotePwd) = _remoteSession.ResolveForServer(row.ServerName);
                    var (ok, afterState, msg) = await updater.StartServiceAsync(row.Model, remoteUser, remotePwd);
                    row.State = afterState;
                    row.LastActionSuccess = ok;
                    row.LastActionResult = msg;

                    if (ok) started++; else failed++;
                    LogActivity($"[START] {row.ServerDisplayPrimary} ({row.ServerName}) -> {row.ServiceName}: {msg}");
                }
                catch (Exception ex)
                {
                    AppDiagnostics.Warn(nameof(MainViewModel), $"StartServiceAsync fault on '{row.ServerName}' / '{row.ServiceName}'", ex);
                    row.LastActionSuccess = false;
                    row.LastActionResult = $"Start error: {ex.Message}";
                    failed++;
                    LogActivity($"[START ERROR] {row.ServerDisplayPrimary} ({row.ServerName}) -> {row.ServiceName}: {ex.Message}");
                }
            }

            RecomputeSummaryCounters();
            FilteredServices.Refresh();
            StatusMessage = $"Start Stopped Auto Services finished: {started} started, {failed} failed.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task AddServerAsync(TargetServer server, bool autoScanIsolated = true)
    {
        if (string.IsNullOrWhiteSpace(server.Hostname) || IsBusy)
        {
            return;
        }

        ServerRowViewModel? addedOrUpdatedRow = null;
        IsBusy = true;
        try
        {
            var existingSnapshot = Servers.Select(s => s.Model).ToList();
            var mergeResult = await Task.Run(() =>
                _serverMerger.ApplyImport(existingSnapshot, [server], ServerImportMode.MergeAndUpdate));

            // Preserve existing servers' scan statuses instead of wiping them back to "Not scanned"
            ApplyServerList(mergeResult.ResultingServers, preserveExistingStatuses: true);
            SaveServersIfLiveMode();

            addedOrUpdatedRow = Servers.FirstOrDefault(s =>
                s.Hostname.Equals(server.Hostname.Trim(), StringComparison.OrdinalIgnoreCase));

            StatusMessage = mergeResult.UpdatedCount > 0
                ? $"Updated existing server entry: {server.EffectiveLabel}" +
                  (mergeResult.DuplicateAliasesCollapsed > 0 ? " (merged IP/hostname alias)." : ".")
                : $"Added server: {server.EffectiveLabel}";
            LogActivity(StatusMessage);
        }
        finally
        {
            IsBusy = false;
        }

        // Automatically scan ONLY the newly added/updated server in isolation
        if (autoScanIsolated &&
            addedOrUpdatedRow is not null &&
            addedOrUpdatedRow.Enabled &&
            (ScanAllCustomDomainAccounts || !string.IsNullOrWhiteSpace(TargetAccount)))
        {
            await ScanServersCoreAsync([addedOrUpdatedRow], clearUnrelatedServices: false);
        }
    }

    public async Task<ServerMergeResult> ImportServersFromFileAsync(
        string filePath,
        ServerImportMode mode,
        bool autoScanImported = true)
    {
        ServerMergeResult mergeResult;
        List<ServerRowViewModel> rowsToScan;

        IsBusy = true;
        try
        {
            var imported = await Task.Run(() => ServerInventoryStore.ImportFromFile(filePath));
            var incomingHostSet = new HashSet<string>(
                imported.Select(i => i.Hostname.Trim()),
                StringComparer.OrdinalIgnoreCase);

            var existingSnapshot = Servers.Select(s => s.Model).ToList();
            mergeResult = await Task.Run(() =>
                _serverMerger.ApplyImport(existingSnapshot, imported, mode));

            ApplyServerList(mergeResult.ResultingServers, preserveExistingStatuses: mode == ServerImportMode.MergeAndUpdate);
            SaveServersIfLiveMode();

            if (mode == ServerImportMode.ReplaceAll)
            {
                _hasCompletedScan = false;
                ClearServices();
                RecomputeSummaryCounters();
                NotifyEmptyStateProperties();
                rowsToScan = Servers.Where(s => s.Enabled).ToList();
            }
            else
            {
                rowsToScan = Servers
                    .Where(s => s.Enabled && incomingHostSet.Contains(s.Hostname))
                    .ToList();
            }

            StatusMessage = mode == ServerImportMode.ReplaceAll
                ? $"Replaced server list with {mergeResult.ResultingServers.Count} unique server(s) from {Path.GetFileName(filePath)}."
                : $"Imported from {Path.GetFileName(filePath)}: {mergeResult.AddedCount} added, {mergeResult.UpdatedCount} replaced/updated" +
                  (mergeResult.DuplicateAliasesCollapsed > 0 ? $" ({mergeResult.DuplicateAliasesCollapsed} IP/hostname duplicate(s) collapsed)." : ".");

            LogActivity(StatusMessage);
        }
        finally
        {
            IsBusy = false;
        }

        if (autoScanImported &&
            rowsToScan.Count > 0 &&
            (ScanAllCustomDomainAccounts || !string.IsNullOrWhiteSpace(TargetAccount)))
        {
            await ScanServersCoreAsync(rowsToScan, clearUnrelatedServices: mode == ServerImportMode.ReplaceAll);
        }

        return mergeResult;
    }

    private void ApplyServerList(IEnumerable<TargetServer> newServers, bool preserveExistingStatuses = true)
    {
        var previousStates = preserveExistingStatuses
            ? Servers.ToDictionary(
                s => s.Hostname.Trim(),
                s => (s.ScanStatus, s.HasError, s.MatchedCount),
                StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, (string ScanStatus, bool HasError, int MatchedCount)>(StringComparer.OrdinalIgnoreCase);

        foreach (var existing in Servers)
        {
            existing.PropertyChanged -= OnServerRowPropertyChanged;
        }

        Servers.Clear();
        _serverHostIndex.Clear();

        foreach (var srv in newServers)
        {
            var host = srv.Hostname.Trim();
            if (!_serverHostIndex.Add(host))
            {
                continue;
            }

            var row = new ServerRowViewModel(srv);
            if (_remoteSession.TryGetServerOverrideUsername(host, out var overrideUser))
            {
                row.CustomAuthUsername = overrideUser;
                row.IsCustomAuthRemembered = _perServerCredentialStore.HasSavedServer(host);
            }

            if (previousStates.TryGetValue(host, out var prev))
            {
                row.ScanStatus = prev.ScanStatus;
                row.HasError = prev.HasError;
                row.MatchedCount = prev.MatchedCount;
            }

            row.PropertyChanged += OnServerRowPropertyChanged;
            Servers.Add(row);
        }

        SelectedServer = null;
        RebuildCoordinatorSuggestions();
        NotifyServerCounters();
    }

    private void RebuildCoordinatorSuggestions()
    {
        CoordinatorServerSuggestions.Clear();
        foreach (var srv in Servers)
        {
            if (!string.IsNullOrWhiteSpace(srv.Hostname))
            {
                CoordinatorServerSuggestions.Add(srv.Hostname);
            }
        }
    }

    public async Task RefreshActiveLocksAsync()
    {
        if (IsBusy)
        {
            return;
        }

        if (IsDemoMode)
        {
            ActiveTeamLocks.Clear();
            OnPropertyChanged(nameof(HasActiveTeamLocks));
            ActiveLocksStatusText = "Demo Mode uses a local simulated lock only — switch to Live Mode to inspect remote team locks.";
            return;
        }

        if (!IsTeamLockDistributed)
        {
            ActiveTeamLocks.Clear();
            OnPropertyChanged(nameof(HasActiveTeamLocks));
            ActiveLocksStatusText = "Distributed team locking is off (Local Machine Only).";
            return;
        }

        IsBusy = true;
        try
        {
            ActiveLocksStatusText = "Checking active team locks...";
            var lockManager = BatchLockManagerFactory.Create(_settings, isDemoMode: false);
            var hosts = Servers.Where(s => s.Enabled).Select(s => s.Hostname).ToList();
            var accounts = Services
                .Select(s => s.AccountName)
                .Where(a => !string.IsNullOrWhiteSpace(a))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            var inspected = await lockManager.InspectLocksAsync(hosts, accounts, _remoteSession);

            ActiveTeamLocks.Clear();
            foreach (var lease in inspected.ActiveLeases)
            {
                ActiveTeamLocks.Add(new ActiveLockRowViewModel(lease));
            }

            OnPropertyChanged(nameof(HasActiveTeamLocks));

            if (ActiveTeamLocks.Count == 0)
            {
                ActiveLocksStatusText = inspected.Warnings.Count > 0
                    ? $"No active locks found ({inspected.Warnings.Count} server warning(s) — check Activity Log)."
                    : $"No active team locks detected across {lockManager.ProviderName}.";
            }
            else
            {
                ActiveLocksStatusText = $"{ActiveTeamLocks.Count} active team lock(s) currently held.";
            }

            foreach (var w in inspected.Warnings)
            {
                LogActivity($"[LOCK INSPECT] {w}");
            }

            StatusMessage = ActiveLocksStatusText;
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MainViewModel), "Failed inspecting active team locks", ex);
            ActiveLocksStatusText = $"Could not inspect team locks: {ex.Message}";
            StatusMessage = ActiveLocksStatusText;
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task<(bool Success, string Message)> ForceUnlockLeaseAsync(ActiveLockRowViewModel row)
    {
        if (IsBusy || IsDemoMode)
        {
            return (false, "Cannot force unlock while busy or in Demo Mode.");
        }

        IsBusy = true;
        try
        {
            var lockManager = BatchLockManagerFactory.Create(_settings, isDemoMode: false);
            var (ok, msg) = await lockManager.ForceUnlockAsync(row.Model, _remoteSession);
            LogActivity($"[FORCE UNLOCK] {msg}");
            StatusMessage = msg;

            if (ok)
            {
                ActiveTeamLocks.Remove(row);
                OnPropertyChanged(nameof(HasActiveTeamLocks));
                ActiveLocksStatusText = ActiveTeamLocks.Count == 0
                    ? "Lock removed. No active team locks remaining."
                    : $"{ActiveTeamLocks.Count} active team lock(s) remaining.";
            }

            return (ok, msg);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public ConnectionProfile? CreateProfile(string name, string? description = null)
    {
        if (IsBusy || IsDemoMode || string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        var created = _profileStore.CreateProfile(name, description);
        _profileCatalog.Profiles.Add(created);
        Profiles.Add(created);
        SwitchProfile(created);
        LogActivity($"[PROFILE] Created network profile '{created.Name}'. Add servers and Connect As credentials for this network.");
        return created;
    }

    public void DeleteActiveProfile()
    {
        if (!CanDeleteActiveProfile)
        {
            return;
        }

        var toRemove = _activeProfile;
        var defaultProfile = _profileCatalog.Profiles.First(p => p.IsDefault);

        _remoteSession.Clear();
        _credentialStore.Clear();
        _perServerCredentialStore.ClearAll();
        _profileStore.DeleteProfileData(toRemove.Id);

        _profileCatalog.Profiles.Remove(toRemove);
        Profiles.Remove(toRemove);
        SwitchProfile(defaultProfile);
        LogActivity($"[PROFILE] Deleted profile '{toRemove.Name}' and its isolated credentials/server list.");
    }

    private void SwitchProfile(ConnectionProfile targetProfile)
    {
        _scanCts?.Cancel();
        _activeProfile = targetProfile;
        _profileCatalog.ActiveProfileId = targetProfile.Id;
        SaveProfileCatalog();

        _remoteSession.Clear();
        _isRemoteCredentialRemembered = false;
        _adHealthCache.Clear();
        ActiveTeamLocks.Clear();
        OnPropertyChanged(nameof(HasActiveTeamLocks));

        _inventoryStore = _inventoryStoreFactory(targetProfile.Id);
        _credentialStore = _credentialStoreFactory(targetProfile.Id);
        _perServerCredentialStore = _perServerCredentialStoreFactory(targetProfile.Id);

        _settings.TargetAccount = targetProfile.TargetAccount;
        _settings.ScanAllCustomDomainAccounts = targetProfile.ScanAllCustomDomainAccounts;
        SaveSettings();

        LoadRememberedCredentialsForActiveProfile();
        NotifyRemoteCredentialProperties();

        _hasCompletedScan = false;
        ClearServices();
        LoadServersForCurrentMode(preserveExistingStatuses: false);
        RecomputeSummaryCounters();
        NotifyEmptyStateProperties();
        RefreshFilteredView();

        AdHealth = new AccountHealthInfo
        {
            StatusMessage = "Click Scan to check Active Directory account health and password expiration."
        };

        OnPropertyChanged(nameof(SelectedProfile));
        OnPropertyChanged(nameof(ActiveProfileSubtitle));
        OnPropertyChanged(nameof(CanDeleteActiveProfile));
        OnPropertyChanged(nameof(ModeSubtitle));
        OnPropertyChanged(nameof(TargetAccount));
        OnPropertyChanged(nameof(ScanAllCustomDomainAccounts));
        RaiseAllCommandStates();

        StatusMessage = $"Switched to profile '{targetProfile.Name}' ({Servers.Count} server(s)). Click Scan when connected.";
        LogActivity($"[PROFILE] {StatusMessage}");
    }

    private void LoadRememberedCredentialsForActiveProfile()
    {
        if (_credentialStore.TryLoad(out var savedUser, out var savedPwd))
        {
            _remoteSession.Set(savedUser, savedPwd);
            _isRemoteCredentialRemembered = true;
            LogActivity($"Loaded remembered Connect As credentials for '{savedUser}' in profile '{_activeProfile.Name}' (Windows DPAPI).");
        }
        else
        {
            _isRemoteCredentialRemembered = false;
        }

        var perServerSaved = _perServerCredentialStore.LoadAll();
        foreach (var (host, (user, pwd)) in perServerSaved)
        {
            _remoteSession.SetServerOverride(host, user, pwd);
        }

        if (perServerSaved.Count > 0)
        {
            LogActivity($"Loaded {perServerSaved.Count} remembered per-server login override(s) in profile '{_activeProfile.Name}' (Windows DPAPI).");
        }
    }

    private void SaveProfileCatalog()
    {
        try
        {
            _profileStore.Save(_profileCatalog);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MainViewModel), "Could not persist profiles.json", ex);
        }
    }

    private void RemoveSelectedServer()
    {
        if (SelectedServer is null)
        {
            return;
        }

        var name = SelectedServer.Hostname;
        SelectedServer.PropertyChanged -= OnServerRowPropertyChanged;
        Servers.Remove(SelectedServer);
        _serverHostIndex.Remove(name);
        _remoteSession.ClearServerOverride(name);
        _perServerCredentialStore.RemoveServer(name);
        SelectedServer = null;
        SaveServersIfLiveMode();

        // Remove stale/ghost services belonging to the removed server immediately
        RemoveServicesForServer(name);
        RebuildCoordinatorSuggestions();
        NotifyServerCounters();
        StatusMessage = $"Removed server '{name}' and cleared its services from the view.";
        LogActivity(StatusMessage);
    }

    private void RemoveServicesForServer(string hostname)
    {
        if (string.IsNullOrWhiteSpace(hostname) || Services.Count == 0)
        {
            RebuildServerFilterOptions();
            return;
        }

        var kept = new List<ServiceRowViewModel>(Services.Count);
        var removedAny = false;

        foreach (var row in Services)
        {
            if (row.ServerName.Equals(hostname, StringComparison.OrdinalIgnoreCase))
            {
                row.PropertyChanged -= OnServiceRowPropertyChanged;
                _serviceIndex.Remove(row.Model.UniqueKey);
                if (ReferenceEquals(_selectedService, row))
                {
                    _selectedService = null;
                }

                removedAny = true;
            }
            else
            {
                kept.Add(row);
            }
        }

        if (removedAny)
        {
            Services.ReplaceAll(kept);
            RebuildServerFilterOptions();
            RecomputeSummaryCounters();
            NotifyEmptyStateProperties();
            RefreshFilteredView();
        }
        else
        {
            RebuildServerFilterOptions();
        }
    }

    private string? ResolveAdAccountToInspect()
    {
        if (!ScanAllCustomDomainAccounts && !string.IsNullOrWhiteSpace(TargetAccount))
        {
            return TargetAccount;
        }

        if (_selectedService is not null && !string.IsNullOrWhiteSpace(_selectedService.AccountName))
        {
            return _selectedService.AccountName;
        }

        if (!string.IsNullOrWhiteSpace(_primaryDiscoveredAccount))
        {
            return _primaryDiscoveredAccount;
        }

        return string.IsNullOrWhiteSpace(TargetAccount) ? null : TargetAccount;
    }

    private async Task InspectAccountHealthAsync(
        string accountName,
        bool forceLive,
        CancellationToken cancellationToken = default)
    {
        var dirUser = _remoteSession.HasCredentials ? _remoteSession.Username : null;
        var dirPwd = _remoteSession.HasCredentials ? _remoteSession.Password : ReadOnlyMemory<char>.Empty;

        var health = await _adHealthCache.GetHealthAsync(
            GetAdService(),
            accountName,
            dirUser,
            dirPwd,
            forceLive,
            cancellationToken);

        if (health is not null)
        {
            AdHealth = health;
            LogActivity($"[AD HEALTH] {health.AccountInput}: {health.StatusMessage}");
        }
    }

    private async void RunSafeAsync(Func<Task> action, string context)
    {
        try
        {
            await action();
        }
        catch (OperationCanceledException)
        {
            // Expected cancellation
        }
        catch (Exception ex)
        {
            AppDiagnostics.Error(nameof(MainViewModel), $"Unhandled async error in {context}", ex);
            StatusMessage = $"Operation error ({context}): {ex.Message}";
            LogActivity(StatusMessage);
        }
    }

    private void LoadServersForCurrentMode(bool preserveExistingStatuses = false)
    {
        var source = IsDemoMode
            ? _demoBackend.GetActiveDemoServers()
            : _inventoryStore.Load();

        // Only auto-seed Local Machine into the default profile (keep custom VPN/site profiles cleanly empty)
        if (!IsDemoMode && source.Count == 0 && _activeProfile.IsDefault)
        {
            source.Add(new TargetServer
            {
                Hostname = Environment.MachineName,
                DisplayName = "Local Machine",
                EnvironmentTag = "Local",
                Enabled = true
            });
        }

        ApplyServerList(source, preserveExistingStatuses);
        RebuildServerFilterOptions();
    }

    private void ClearServices()
    {
        foreach (var existing in Services)
        {
            existing.PropertyChanged -= OnServiceRowPropertyChanged;
        }

        _serviceIndex.Clear();
        _selectedService = null;
        Services.ReplaceAll(Array.Empty<ServiceRowViewModel>());
    }

    private void SaveServersIfLiveMode()
    {
        if (!IsDemoMode)
        {
            _inventoryStore.Save(Servers.Select(s => s.Model));
        }
    }

    private void SaveSettings() => _settingsStore.Save(_settings);

    private void OnServerRowPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ServerRowViewModel.ExecutionWave) && sender is ServerRowViewModel waveRow)
        {
            SaveServersIfLiveMode();
            foreach (var svcRow in Services)
            {
                if (svcRow.ServerName.Equals(waveRow.Hostname, StringComparison.OrdinalIgnoreCase))
                {
                    svcRow.Model.ServerExecutionWave = waveRow.ExecutionWave;
                }
            }

            LogActivity($"Updated {waveRow.EffectiveLabel} to {TargetServer.GetWaveLabel(waveRow.ExecutionWave)}.");
            return;
        }

        if (e.PropertyName == nameof(ServerRowViewModel.Enabled) && sender is ServerRowViewModel row)
        {
            SaveServersIfLiveMode();
            OnPropertyChanged(nameof(EnabledServersCount));
            NotifyEmptyStateProperties();

            if (!row.Enabled)
            {
                RemoveServicesForServer(row.Hostname);
                row.MatchedCount = 0;
                row.ScanStatus = "Disabled";
                row.HasError = false;
            }
            else if (row.ScanStatus == "Disabled")
            {
                row.ScanStatus = "Not scanned";
            }
        }
    }

    private void OnServiceRowPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_suppressSelectionCallbacks)
        {
            return;
        }

        if (e.PropertyName == nameof(ServiceRowViewModel.IsSelected) && sender is ServiceRowViewModel row)
        {
            _selectedCount += row.IsSelected ? 1 : -1;
            if (_selectedCount < 0) _selectedCount = 0;

            OnPropertyChanged(nameof(SelectedCount));
            OnPropertyChanged(nameof(HasSelection));
            OnPropertyChanged(nameof(AllVisibleSelected));
        }
    }

    private bool FilterServiceRow(object obj) =>
        obj is ServiceRowViewModel row &&
        ServiceMetrics.MatchesFilterWithTerms(
            row.Model,
            _activeServiceFilter,
            _appliedSearchTerms.AsSpan(),
            _selectedServerFilter?.Hostname);

    private void RefreshFilteredView()
    {
        FilteredServices.Refresh();
        OnPropertyChanged(nameof(VisibleServicesCount));
        OnPropertyChanged(nameof(IsFiltered));
        OnPropertyChanged(nameof(FilterStatusText));
        OnPropertyChanged(nameof(AllVisibleSelected));
    }

    private void ClearAllFilters()
    {
        _searchDebounceTimer?.Stop();
        _searchText = string.Empty;
        _appliedSearchText = string.Empty;
        _appliedSearchTerms = Array.Empty<string>();
        OnPropertyChanged(nameof(SearchText));
        OnPropertyChanged(nameof(HasSearchText));
        RefreshFilteredView();
    }

    private void RebuildServerFilterOptions()
    {
        var previousHost = _selectedServerFilter?.Hostname ?? string.Empty;
        ServerFilterOptions.Clear();

        var allOption = new ServerFilterOption(string.Empty, $"All servers ({ServersCount})");
        ServerFilterOptions.Add(allOption);

        var distinctServers = Services
            .Select(s => (s.ServerName, s.ServerDisplayPrimary))
            .DistinctBy(x => x.ServerName, StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x.ServerDisplayPrimary, StringComparer.OrdinalIgnoreCase);

        ServerFilterOption? restored = null;
        foreach (var (host, label) in distinctServers)
        {
            var display = label.Equals(host, StringComparison.OrdinalIgnoreCase)
                ? host
                : $"{label} ({host})";
            var opt = new ServerFilterOption(host, display);
            ServerFilterOptions.Add(opt);
            if (!string.IsNullOrEmpty(previousHost) &&
                host.Equals(previousHost, StringComparison.OrdinalIgnoreCase))
            {
                restored = opt;
            }
        }

        _selectedServerFilter = restored ?? allOption;
        OnPropertyChanged(nameof(SelectedServerFilter));
    }

    private void OpenGitHubReleases()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "https://github.com/m7md3bbas/SvcPilot/releases",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MainViewModel), "Could not open GitHub Releases URL", ex);
        }
    }

    private void SetSelectionOnVisible(bool selected)
    {
        _suppressSelectionCallbacks = true;
        try
        {
            foreach (ServiceRowViewModel row in FilteredServices)
            {
                row.IsSelected = selected;
            }

            RecountSelectedFast();
        }
        finally
        {
            _suppressSelectionCallbacks = false;
        }

        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(AllVisibleSelected));
    }

    private void SetSelectionOnAll(bool selected)
    {
        _suppressSelectionCallbacks = true;
        try
        {
            foreach (var row in Services)
            {
                row.IsSelected = selected;
            }

            _selectedCount = selected ? Services.Count : 0;
        }
        finally
        {
            _suppressSelectionCallbacks = false;
        }

        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(AllVisibleSelected));
    }

    private void SelectStoppedServices()
    {
        _suppressSelectionCallbacks = true;
        try
        {
            var count = 0;
            foreach (var row in Services)
            {
                var shouldSelect = !row.State.Equals("Running", StringComparison.OrdinalIgnoreCase);
                row.IsSelected = shouldSelect;
                if (shouldSelect) count++;
            }

            _selectedCount = count;
        }
        finally
        {
            _suppressSelectionCallbacks = false;
        }

        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(AllVisibleSelected));
    }

    private void SelectSqlServices()
    {
        _suppressSelectionCallbacks = true;
        try
        {
            var count = 0;
            foreach (var row in Services)
            {
                var shouldSelect = row.Kind == ServiceKind.SqlServerService;
                row.IsSelected = shouldSelect;
                if (shouldSelect) count++;
            }

            _selectedCount = count;
        }
        finally
        {
            _suppressSelectionCallbacks = false;
        }

        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(AllVisibleSelected));
    }

    private void RecountSelectedFast()
    {
        var count = 0;
        foreach (var row in Services)
        {
            if (row.IsSelected) count++;
        }

        _selectedCount = count;
    }

    private void ExportScanCsv()
    {
        try
        {
            var path = AuditLogger.ExportScanSnapshotCsv(
                Services.Select(s => s.Model),
                _settings.AuditLogDirectory);
            LastAuditFilePath = path;
            StatusMessage = $"Exported scan snapshot to: {path}";
            LogActivity(StatusMessage);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MainViewModel), "Failed exporting scan CSV", ex);
            StatusMessage = $"Export failed: {ex.Message}";
        }
    }

    private void OpenAuditFolder()
    {
        try
        {
            Directory.CreateDirectory(_settings.AuditLogDirectory);
            Process.Start(new ProcessStartInfo
            {
                FileName = _settings.AuditLogDirectory,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MainViewModel), "Could not open audit directory", ex);
            StatusMessage = $"Could not open folder: {ex.Message}";
        }
    }

    private void OpenDiagnosticsLog()
    {
        try
        {
            var dir = Path.GetDirectoryName(AppDiagnostics.LogFilePath);
            if (!string.IsNullOrWhiteSpace(dir))
            {
                Directory.CreateDirectory(dir);
            }

            Process.Start(new ProcessStartInfo
            {
                FileName = File.Exists(AppDiagnostics.LogFilePath) ? AppDiagnostics.LogFilePath : dir!,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            StatusMessage = $"Could not open diagnostics log: {ex.Message}";
        }
    }

    private void RecomputeSummaryCounters()
    {
        var summary = ServiceMetrics.ComputeSummary(Services.Select(r => r.Model));
        _runningCount = summary.Running;
        _sqlServicesCount = summary.SqlServices;
        _stoppedAutoAlertCount = summary.StoppedAutoAlerts;
        _primaryDiscoveredAccount = summary.PrimaryDomainAccount;
        RecountSelectedFast();

        OnPropertyChanged(nameof(TotalServicesCount));
        OnPropertyChanged(nameof(RunningCount));
        OnPropertyChanged(nameof(SqlServicesCount));
        OnPropertyChanged(nameof(StoppedAutoAlertCount));
        OnPropertyChanged(nameof(HasStoppedAutoAlerts));
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(HasNoServices));
        OnPropertyChanged(nameof(AllVisibleSelected));
        OnPropertyChanged(nameof(VisibleServicesCount));
        OnPropertyChanged(nameof(IsFiltered));
        OnPropertyChanged(nameof(FilterStatusText));
        OnPropertyChanged(nameof(ModeSubtitle));
        RaiseAllCommandStates();
    }

    private void NotifyServerCounters()
    {
        OnPropertyChanged(nameof(ServersCount));
        OnPropertyChanged(nameof(EnabledServersCount));
        NotifyEmptyStateProperties();
    }

    private void NotifyEmptyStateProperties()
    {
        OnPropertyChanged(nameof(EmptyStateTitle));
        OnPropertyChanged(nameof(EmptyStateDescription));
    }

    private void NotifyRemoteCredentialProperties()
    {
        OnPropertyChanged(nameof(HasRemoteCredentials));
        OnPropertyChanged(nameof(IsRemoteCredentialRemembered));
        OnPropertyChanged(nameof(ConnectAsLabel));
        OnPropertyChanged(nameof(ConnectAsSubtitle));
    }

    private void AutoAssignServerWaves()
    {
        if (Services.Count == 0 || Servers.Count == 0)
        {
            StatusMessage = "Scan servers first so SvcPilot can detect SQL, ERP, and application roles.";
            return;
        }

        var byHost = Services
            .Select(s => s.Model)
            .GroupBy(s => s.ServerName.Trim(), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);

        var updated = 0;
        var w1 = 0;
        var w2 = 0;
        var w3 = 0;
        var skipped = 0;

        foreach (var row in Servers)
        {
            if (!byHost.TryGetValue(row.Hostname.Trim(), out var hostServices) || hostServices.Count == 0)
            {
                skipped++;
                continue;
            }

            var recommended = WaveAutoClassifier.ClassifyServerWave(hostServices);
            if (row.ExecutionWave != recommended)
            {
                row.ExecutionWave = recommended;
                updated++;
            }

            switch (recommended)
            {
                case 1: w1++; break;
                case 2: w2++; break;
                default: w3++; break;
            }
        }

        var summary = $"Auto-assigned waves ({updated} changed): {w1} Wave 1 (DB), {w2} Wave 2 (App), {w3} Wave 3 (Edge)" +
                      (skipped > 0 ? $" · {skipped} unscanned skipped." : ".");
        StatusMessage = summary;
        LogActivity(summary);
    }

    private void RaiseAllCommandStates()
    {
        ScanCommand.RaiseCanExecuteChanged();
        CancelScanCommand.RaiseCanExecuteChanged();
        ScanSelectedServerCommand.RaiseCanExecuteChanged();
        RefreshAdHealthCommand.RaiseCanExecuteChanged();
        StartStoppedAutoCommand.RaiseCanExecuteChanged();
        RefreshActiveLocksCommand.RaiseCanExecuteChanged();
        RemoveServerCommand.RaiseCanExecuteChanged();
        AutoAssignWavesCommand.RaiseCanExecuteChanged();
        DeleteProfileCommand.RaiseCanExecuteChanged();
        SelectAllVisibleCommand.RaiseCanExecuteChanged();
        ClearSelectionCommand.RaiseCanExecuteChanged();
        SelectStoppedCommand.RaiseCanExecuteChanged();
        SelectSqlCommand.RaiseCanExecuteChanged();
        ToggleDemoModeCommand.RaiseCanExecuteChanged();
        ExportScanCsvCommand.RaiseCanExecuteChanged();
    }

    private void LogActivity(string message)
    {
        ActivityLog.Insert(0, $"[{DateTime.Now:HH:mm:ss}] {message}");
        while (ActivityLog.Count > 150)
        {
            ActivityLog.RemoveAt(ActivityLog.Count - 1);
        }
    }

    private IServiceScanner GetScanner() => IsDemoMode ? _demoBackend : _liveScanner;
    private IServiceCredentialUpdater GetUpdater() => IsDemoMode ? _demoBackend : _liveUpdater;
    private IActiveDirectoryService GetAdService() => IsDemoMode ? _demoBackend : _liveAd;

    private static bool CheckIsElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch (Exception ex)
        {
            AppDiagnostics.Warn(nameof(MainViewModel), "Could not determine Windows elevation state", ex);
            return false;
        }
    }
}
