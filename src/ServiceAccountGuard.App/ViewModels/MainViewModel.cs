using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Windows.Data;
using System.Windows.Threading;
using ServiceAccountGuard.Core.Models;
using ServiceAccountGuard.Core.Services;

namespace ServiceAccountGuard.App.ViewModels;

public sealed class MainViewModel : ViewModelBase, IDisposable
{
    private const int MaxConcurrentServerScans = 6;
    private static readonly TimeSpan AdHealthCacheTtl = TimeSpan.FromMinutes(2);

    private readonly SettingsStore _settingsStore = new();
    private readonly ServerInventoryStore _inventoryStore = new();
    private readonly ServerInventoryMerger _serverMerger = new();
    private readonly StartupRegistrationService _startupService = new();
    private readonly RemoteCredentialSession _remoteSession = new();

    private readonly DemoBackendProvider _demoBackend = new();
    private readonly WmiServiceScanner _liveScanner = new();
    private readonly WmiServiceUpdater _liveUpdater = new();
    private readonly ActiveDirectoryService _liveAd = new();

    private readonly Dictionary<string, ServiceRowViewModel> _serviceIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _serverHostIndex = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (AccountHealthInfo Info, DateTime CachedAt)> _adHealthCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly DispatcherTimer _searchDebounceTimer;

    private AppSettings _settings;
    private CancellationTokenSource? _scanCts;
    private bool _suppressSelectionCallbacks;
    private bool _isBusy;
    private string _statusMessage = "Ready.";
    private string _searchText = string.Empty;
    private string _appliedSearchText = string.Empty;
    private string _activeNavSection = "Services";
    private string _activeServiceFilter = "All";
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
    {
        _settings = _settingsStore.Load();
        _settings.RunAtWindowsStartup = _startupService.IsEnabled();

        Servers = new ObservableCollection<ServerRowViewModel>();
        Services = new BulkObservableCollection<ServiceRowViewModel>();
        ActivityLog = new ObservableCollection<string>();

        FilteredServices = CollectionViewSource.GetDefaultView(Services);
        FilteredServices.Filter = FilterServiceRow;

        _searchDebounceTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromMilliseconds(150)
        };
        _searchDebounceTimer.Tick += (_, _) =>
        {
            _searchDebounceTimer.Stop();
            _appliedSearchText = _searchText;
            FilteredServices.Refresh();
            OnPropertyChanged(nameof(AllVisibleSelected));
        };

        IsElevated = CheckIsElevated();

        ScanCommand = new AsyncRelayCommand(ScanAllAsync, () => !IsBusy);
        RefreshAdHealthCommand = new AsyncRelayCommand(() => RefreshAdHealthAsync(forceLive: true), () => !IsBusy);
        StartStoppedAutoCommand = new AsyncRelayCommand(StartStoppedAutoServicesAsync, () => !IsBusy && StoppedAutoAlertCount > 0);
        RemoveServerCommand = new RelayCommand(RemoveSelectedServer, () => SelectedServer is not null && !IsBusy);
        SelectAllVisibleCommand = new RelayCommand(() => SetSelectionOnVisible(true), () => !IsBusy);
        ClearSelectionCommand = new RelayCommand(() => SetSelectionOnAll(false), () => !IsBusy);
        SelectStoppedCommand = new RelayCommand(SelectStoppedServices, () => !IsBusy);
        SelectSqlCommand = new RelayCommand(SelectSqlServices, () => !IsBusy);
        ExportScanCsvCommand = new RelayCommand(ExportScanCsv, () => Services.Count > 0);
        OpenAuditFolderCommand = new RelayCommand(OpenAuditFolder);
        NavigateCommand = new RelayCommand(param =>
        {
            if (param is string section)
            {
                ActiveNavSection = section;
            }
        });
        SetServiceFilterCommand = new RelayCommand(param =>
        {
            if (param is string filter)
            {
                ActiveServiceFilter = filter;
            }
        });
        ToggleDemoModeCommand = new RelayCommand(() => IsDemoMode = !IsDemoMode, () => !IsBusy);

        LoadServersForCurrentMode();
    }

    public event EventHandler<string>? StartupAlertRaised;

    public ObservableCollection<ServerRowViewModel> Servers { get; }
    public BulkObservableCollection<ServiceRowViewModel> Services { get; }
    public ICollectionView FilteredServices { get; }
    public ObservableCollection<string> ActivityLog { get; }

    public bool IsElevated { get; }
    public bool IsNotElevated => !IsElevated;
    public string ElevationLabel => IsElevated ? "Administrator" : "Standard User";

    public RemoteCredentialSession RemoteSession => _remoteSession;
    public bool HasRemoteCredentials => _remoteSession.HasCredentials;
    public string ConnectAsLabel => _remoteSession.HasCredentials ? _remoteSession.Username : "Windows Login";
    public string ConnectAsSubtitle => _remoteSession.HasCredentials
        ? "Session-only remote auth"
        : "Click to Connect As...";

    public AsyncRelayCommand ScanCommand { get; }
    public AsyncRelayCommand RefreshAdHealthCommand { get; }
    public AsyncRelayCommand StartStoppedAutoCommand { get; }
    public RelayCommand RemoveServerCommand { get; }
    public RelayCommand SelectAllVisibleCommand { get; }
    public RelayCommand ClearSelectionCommand { get; }
    public RelayCommand SelectStoppedCommand { get; }
    public RelayCommand SelectSqlCommand { get; }
    public RelayCommand ExportScanCsvCommand { get; }
    public RelayCommand OpenAuditFolderCommand { get; }
    public RelayCommand NavigateCommand { get; }
    public RelayCommand SetServiceFilterCommand { get; }
    public RelayCommand ToggleDemoModeCommand { get; }

    public string ActiveNavSection
    {
        get => _activeNavSection;
        set
        {
            if (SetProperty(ref _activeNavSection, value))
            {
                OnPropertyChanged(nameof(IsServicesView));
                OnPropertyChanged(nameof(IsServersView));
                OnPropertyChanged(nameof(IsActivityView));
                OnPropertyChanged(nameof(IsSettingsView));
            }
        }
    }

    public bool IsServicesView => ActiveNavSection == "Services";
    public bool IsServersView => ActiveNavSection == "Servers";
    public bool IsActivityView => ActiveNavSection == "Activity";
    public bool IsSettingsView => ActiveNavSection == "Settings";

    public string ActiveServiceFilter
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
                FilteredServices.Refresh();
                OnPropertyChanged(nameof(AllVisibleSelected));
            }
        }
    }

    public bool IsFilterAll => ActiveServiceFilter == "All";
    public bool IsFilterStopped => ActiveServiceFilter == "StoppedAlerts";
    public bool IsFilterSql => ActiveServiceFilter == "Sql";
    public bool IsFilterRunning => ActiveServiceFilter == "Running";

    public string AuditLogDirectory => _settings.AuditLogDirectory;
    public int ServersCount => Servers.Count;
    public int EnabledServersCount => Servers.Count(s => s.Enabled);
    public bool HasSelection => _selectedCount > 0;
    public bool HasNoServices => Services.Count == 0 && !IsBusy;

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
            else if (_settings.TargetAccount.Equals(@"CONTOSO\svc_bi_prod", StringComparison.OrdinalIgnoreCase))
            {
                _settings.TargetAccount = string.Empty;
                OnPropertyChanged(nameof(TargetAccount));
                _settings.ScanAllCustomDomainAccounts = true;
                OnPropertyChanged(nameof(ScanAllCustomDomainAccounts));
            }

            SaveSettings();
            _adHealthCache.Clear();
            OnPropertyChanged();
            OnPropertyChanged(nameof(ModeBadgeText));
            OnPropertyChanged(nameof(ModeSubtitle));
            LoadServersForCurrentMode();
            ClearServices();
            RecomputeSummaryCounters();
            LogActivity(value
                ? "Switched to DEMO MODE (safe simulated lab data — no real servers are touched)."
                : "Switched to LIVE MODE (connects to real Windows/SQL servers & Active Directory).");
            _ = ScanAllAsync();
        }
    }

    public string ModeBadgeText => IsDemoMode ? "Demo Mode" : "Live Mode";
    public string ModeSubtitle => IsDemoMode ? "Simulated Contoso lab" : "Connected to Windows / AD";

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
                StatusMessage = $"Could not update Windows Startup registry key: {ex.Message}";
                LogActivity(StatusMessage);
            }
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                OnPropertyChanged(nameof(HasNoServices));
                RaiseAllCommandStates();
            }
        }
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
                // Debounce rapid keystrokes for smooth UI response across large inventories
                _searchDebounceTimer.Stop();
                _searchDebounceTimer.Start();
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
                _ = InspectAccountHealthAsync(value.AccountName, forceLive: false);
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

            return $"Account: {AdHealth.AccountInput}  |  State: {enabled} / {locked}  |  Password Expiry: {expiry}  |  Bad Logons: {AdHealth.BadLogonCount}";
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

            if (!AdHealth.IsFound)
            {
                return $"AD ({label}): Unavailable";
            }

            if (AdHealth.IsLockedOut) return $"AD ({label}): LOCKED OUT";
            if (!AdHealth.IsEnabled) return $"AD ({label}): DISABLED";
            if (AdHealth.IsGmsa) return $"AD ({label}): Managed (gMSA)";

            if (AdHealth.PasswordNeverExpires)
            {
                return $"AD ({label}): Never expires";
            }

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

    public string StoppedAlertBannerText => _stoppedAutoAlertCount == 1
        ? "1 Automatic service is currently STOPPED. Check credentials before restarting to avoid AD account lockout."
        : $"{_stoppedAutoAlertCount} Automatic services are currently STOPPED. Check credentials before restarting to avoid AD account lockout.";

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

    public void SetRemoteCredentials(string username, char[] passwordChars)
    {
        _remoteSession.Set(username, passwordChars);
        _adHealthCache.Clear();
        NotifyRemoteCredentialProperties();
        LogActivity($"Remote connection credentials set to '{_remoteSession.Username}' (in-memory session only).");
        _ = ScanAllAsync();
    }

    public void ClearRemoteCredentials()
    {
        _remoteSession.Clear();
        _adHealthCache.Clear();
        NotifyRemoteCredentialProperties();
        LogActivity("Cleared remote connection credentials; reverted to current Windows login.");
    }

    public void Dispose()
    {
        _searchDebounceTimer.Stop();
        _scanCts?.Cancel();
        _scanCts?.Dispose();
        ClearServices();
        _remoteSession.Dispose();
    }

    public async Task InitializeAsync(bool launchedAtWindowsStartup)
    {
        LogActivity(launchedAtWindowsStartup
            ? "Launched via Windows Startup (--startup). Running initial health scan..."
            : $"Initialized ServiceAccountGuard ({ModeBadgeText}).");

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
    }

    public async Task ScanAllAsync()
    {
        if (IsBusy)
        {
            return;
        }

        if (!ScanAllCustomDomainAccounts && string.IsNullOrWhiteSpace(TargetAccount))
        {
            StatusMessage = "Enter a target account (e.g., DOMAIN\\svc_account) or check 'All domain accounts'.";
            return;
        }

        var enabledServers = Servers.Where(s => s.Enabled).ToList();
        if (enabledServers.Count == 0)
        {
            StatusMessage = "Add or enable at least one server in the Servers tab first.";
            return;
        }

        _scanCts?.Cancel();
        _scanCts?.Dispose();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        IsBusy = true;
        try
        {
            StatusMessage = $"Scanning {enabledServers.Count} server(s) (up to {MaxConcurrentServerScans} in parallel)...";
            ClearServices();
            RecomputeSummaryCounters();

            var scanner = GetScanner();
            var remoteUser = _remoteSession.HasCredentials ? _remoteSession.Username : null;
            var remotePwd = _remoteSession.HasCredentials ? _remoteSession.Password : ReadOnlyMemory<char>.Empty;

            using var throttle = new SemaphoreSlim(MaxConcurrentServerScans);
            var tasks = enabledServers.Select(async srvRow =>
            {
                await throttle.WaitAsync(ct);
                try
                {
                    srvRow.ScanStatus = "Scanning...";
                    srvRow.HasError = false;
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
                    throttle.Release();
                }
            }).ToList();

            var results = await Task.WhenAll(tasks);

            var reachableCount = 0;
            var newRows = new List<ServiceRowViewModel>();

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
                        newRows.Add(row);
                        _serviceIndex[svc.UniqueKey] = row;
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

            // Single bulk UI Reset notification for silky-smooth rendering
            Services.ReplaceAll(newRows);
            RecomputeSummaryCounters();
            FilteredServices.Refresh();

            // Smart AD Health check: inspect explicit TargetAccount, or automatically inspect
            // the primary discovered domain account when "All domain accounts" is enabled.
            var adAccountToInspect = !ScanAllCustomDomainAccounts && !string.IsNullOrWhiteSpace(TargetAccount)
                ? TargetAccount
                : _primaryDiscoveredAccount;

            if (!string.IsNullOrWhiteSpace(adAccountToInspect))
            {
                await InspectAccountHealthAsync(adAccountToInspect, forceLive: false, ct);
            }

            StatusMessage =
                $"Scan complete: {Services.Count} service(s) across {reachableCount}/{enabledServers.Count} reachable server(s) " +
                $"({_sqlServicesCount} SQL Server, {_stoppedAutoAlertCount} Stopped Auto alerts).";
            LogActivity(StatusMessage);
        }
        catch (OperationCanceledException)
        {
            StatusMessage = "Scan canceled.";
        }
        finally
        {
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

    public async Task<BatchUpdateReport> RunBatchUpdateAsync(BatchUpdateRequest request)
    {
        IsBusy = true;
        try
        {
            var orchestrator = new BatchOrchestrator(GetAdService(), GetUpdater());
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

            // O(1) dictionary lookup per outcome instead of O(M * N) linear search
            foreach (var outcome in report.Outcomes)
            {
                var key = $"{outcome.ServerName}|{outcome.ServiceName}".ToUpperInvariant();
                if (_serviceIndex.TryGetValue(key, out var row))
                {
                    row.State = outcome.AfterState;
                    row.LastActionSuccess = outcome.Success;
                    row.LastActionResult = outcome.WasDryRun
                        ? $"[Dry-Run] {outcome.Message}"
                        : $"{outcome.BeforeState} → {outcome.AfterState}: {outcome.Message}";
                }
            }

            // Export audit log (never includes passwords)
            try
            {
                LastAuditFilePath = AuditLogger.ExportBatchReportCsv(report, _settings.AuditLogDirectory);
                LogActivity($"Audit log saved: {LastAuditFilePath}");
            }
            catch (Exception ex)
            {
                LogActivity($"Warning: could not export audit CSV: {ex.Message}");
            }

            // If AD password was rotated, bust cache and refresh AD expiry pill immediately
            if (report.AdPasswordChangePerformed && report.AdPasswordChangeSucceeded)
            {
                _adHealthCache.Clear();
                var rotatedAcct = report.Outcomes.FirstOrDefault()?.AccountUsed;
                if (!string.IsNullOrWhiteSpace(rotatedAcct))
                {
                    await InspectAccountHealthAsync(rotatedAcct, forceLive: true);
                }

                NotifyRemoteCredentialProperties();
            }

            RecomputeSummaryCounters();
            FilteredServices.Refresh();
            StatusMessage = report.WasDryRun
                ? $"Dry-Run complete: {report.SucceededCount}/{report.TotalTargeted} eligible service(s) previewed."
                : $"Batch finished: {report.SucceededCount}/{report.TotalTargeted} succeeded, {report.FailedCount} failed, {report.RegressionCount} state regression(s).";

            return report;
        }
        finally
        {
            IsBusy = false;
        }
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
            var remoteUser = _remoteSession.HasCredentials ? _remoteSession.Username : null;
            var remotePwd = _remoteSession.HasCredentials ? _remoteSession.Password : ReadOnlyMemory<char>.Empty;
            var started = 0;
            var failed = 0;

            foreach (var row in stoppedAutos)
            {
                StatusMessage = $"Starting {row.DisplayName} on {row.ServerDisplayPrimary}...";
                var (ok, afterState, msg) = await updater.StartServiceAsync(row.Model, remoteUser, remotePwd);
                row.State = afterState;
                row.LastActionSuccess = ok;
                row.LastActionResult = msg;

                if (ok) started++; else failed++;
                LogActivity($"[START] {row.ServerDisplayPrimary} ({row.ServerName}) -> {row.ServiceName}: {msg}");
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

    public async Task AddServerAsync(TargetServer server)
    {
        if (string.IsNullOrWhiteSpace(server.Hostname))
        {
            return;
        }

        IsBusy = true;
        try
        {
            var existingSnapshot = Servers.Select(s => s.Model).ToList();
            var mergeResult = await Task.Run(() =>
                _serverMerger.ApplyImport(existingSnapshot, [server], ServerImportMode.MergeAndUpdate));

            ApplyServerList(mergeResult.ResultingServers);
            SaveServersIfLiveMode();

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
    }

    public async Task<ServerMergeResult> ImportServersFromFileAsync(string filePath, ServerImportMode mode)
    {
        IsBusy = true;
        try
        {
            var imported = await Task.Run(() => ServerInventoryStore.ImportFromFile(filePath));
            var existingSnapshot = Servers.Select(s => s.Model).ToList();
            var mergeResult = await Task.Run(() =>
                _serverMerger.ApplyImport(existingSnapshot, imported, mode));

            ApplyServerList(mergeResult.ResultingServers);
            SaveServersIfLiveMode();

            StatusMessage = mode == ServerImportMode.ReplaceAll
                ? $"Replaced server list with {mergeResult.ResultingServers.Count} unique server(s) from {Path.GetFileName(filePath)}."
                : $"Imported from {Path.GetFileName(filePath)}: {mergeResult.AddedCount} added, {mergeResult.UpdatedCount} replaced/updated" +
                  (mergeResult.DuplicateAliasesCollapsed > 0 ? $" ({mergeResult.DuplicateAliasesCollapsed} IP/hostname duplicate(s) collapsed)." : ".");

            LogActivity(StatusMessage);
            return mergeResult;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ApplyServerList(IEnumerable<TargetServer> newServers)
    {
        foreach (var existing in Servers)
        {
            existing.PropertyChanged -= OnServerRowPropertyChanged;
        }

        Servers.Clear();
        _serverHostIndex.Clear();

        foreach (var srv in newServers)
        {
            if (!_serverHostIndex.Add(srv.Hostname.Trim()))
            {
                continue;
            }

            var row = new ServerRowViewModel(srv);
            row.PropertyChanged += OnServerRowPropertyChanged;
            Servers.Add(row);
        }

        SelectedServer = null;
        NotifyServerCounters();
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
        SelectedServer = null;
        SaveServersIfLiveMode();
        NotifyServerCounters();
        LogActivity($"Removed server: {name}");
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
        var normalized = accountName.Trim();
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return;
        }

        if (!forceLive &&
            _adHealthCache.TryGetValue(normalized, out var cached) &&
            (DateTime.UtcNow - cached.CachedAt) < AdHealthCacheTtl)
        {
            AdHealth = cached.Info;
            return;
        }

        var dirUser = _remoteSession.HasCredentials ? _remoteSession.Username : null;
        var dirPwd = _remoteSession.HasCredentials ? _remoteSession.Password : ReadOnlyMemory<char>.Empty;

        var health = await GetAdService().GetAccountHealthAsync(normalized, dirUser, dirPwd, cancellationToken);
        _adHealthCache[normalized] = (health, DateTime.UtcNow);
        AdHealth = health;
        LogActivity($"[AD HEALTH] {health.AccountInput}: {health.StatusMessage}");
    }

    private void LoadServersForCurrentMode()
    {
        foreach (var existing in Servers)
        {
            existing.PropertyChanged -= OnServerRowPropertyChanged;
        }

        Servers.Clear();
        _serverHostIndex.Clear();

        var source = IsDemoMode
            ? DemoBackendProvider.CreateDemoServers()
            : _inventoryStore.Load();

        if (!IsDemoMode && source.Count == 0)
        {
            source.Add(new TargetServer
            {
                Hostname = Environment.MachineName,
                DisplayName = "Local Machine",
                EnvironmentTag = "Local",
                Enabled = true
            });
        }

        foreach (var srv in source)
        {
            if (!_serverHostIndex.Add(srv.Hostname.Trim()))
            {
                continue;
            }

            var row = new ServerRowViewModel(srv);
            row.PropertyChanged += OnServerRowPropertyChanged;
            Servers.Add(row);
        }

        NotifyServerCounters();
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
        if (e.PropertyName == nameof(ServerRowViewModel.Enabled))
        {
            SaveServersIfLiveMode();
            OnPropertyChanged(nameof(EnabledServersCount));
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
            if (_selectedCount < 0)
            {
                _selectedCount = 0;
            }

            OnPropertyChanged(nameof(SelectedCount));
            OnPropertyChanged(nameof(HasSelection));
            OnPropertyChanged(nameof(AllVisibleSelected));
        }
    }

    private bool FilterServiceRow(object obj) =>
        obj is ServiceRowViewModel row &&
        ServiceMetrics.MatchesFilter(row.Model, _activeServiceFilter, _appliedSearchText);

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
            StatusMessage = $"Could not open folder: {ex.Message}";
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
        OnPropertyChanged(nameof(StoppedAlertBannerText));
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(HasNoServices));
        OnPropertyChanged(nameof(AllVisibleSelected));
        OnPropertyChanged(nameof(ModeSubtitle));
        RaiseAllCommandStates();
    }

    private void NotifyServerCounters()
    {
        OnPropertyChanged(nameof(ServersCount));
        OnPropertyChanged(nameof(EnabledServersCount));
    }

    private void NotifyRemoteCredentialProperties()
    {
        OnPropertyChanged(nameof(HasRemoteCredentials));
        OnPropertyChanged(nameof(ConnectAsLabel));
        OnPropertyChanged(nameof(ConnectAsSubtitle));
    }

    private void RaiseAllCommandStates()
    {
        ScanCommand.RaiseCanExecuteChanged();
        RefreshAdHealthCommand.RaiseCanExecuteChanged();
        StartStoppedAutoCommand.RaiseCanExecuteChanged();
        RemoveServerCommand.RaiseCanExecuteChanged();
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
        catch
        {
            return false;
        }
    }
}
