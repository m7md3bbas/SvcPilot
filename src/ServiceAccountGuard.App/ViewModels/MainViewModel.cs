using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Windows.Data;
using ServiceAccountGuard.Core.Models;
using ServiceAccountGuard.Core.Services;

namespace ServiceAccountGuard.App.ViewModels;

public sealed class MainViewModel : ViewModelBase
{
    private readonly SettingsStore _settingsStore = new();
    private readonly ServerInventoryStore _inventoryStore = new();
    private readonly StartupRegistrationService _startupService = new();

    private readonly DemoBackendProvider _demoBackend = new();
    private readonly WmiServiceScanner _liveScanner = new();
    private readonly WmiServiceUpdater _liveUpdater = new();
    private readonly ActiveDirectoryService _liveAd = new();

    private AppSettings _settings;
    private bool _isBusy;
    private string _statusMessage = "Ready.";
    private string _searchText = string.Empty;
    private bool _filterStoppedAlertsOnly;
    private bool _filterSqlOnly;
    private ServerRowViewModel? _selectedServer;
    private AccountHealthInfo _adHealth = new()
    {
        StatusMessage = "Run a scan to inspect Active Directory account health."
    };
    private string? _lastAuditFilePath;

    public MainViewModel()
    {
        _settings = _settingsStore.Load();
        _settings.RunAtWindowsStartup = _startupService.IsEnabled();

        Servers = new ObservableCollection<ServerRowViewModel>();
        Services = new ObservableCollection<ServiceRowViewModel>();
        ActivityLog = new ObservableCollection<string>();

        FilteredServices = CollectionViewSource.GetDefaultView(Services);
        FilteredServices.Filter = FilterServiceRow;

        IsElevated = CheckIsElevated();

        ScanCommand = new AsyncRelayCommand(ScanAllAsync, () => !IsBusy);
        RefreshAdHealthCommand = new AsyncRelayCommand(RefreshAdHealthAsync, () => !IsBusy);
        StartStoppedAutoCommand = new AsyncRelayCommand(StartStoppedAutoServicesAsync, () => !IsBusy && StoppedAutoAlertCount > 0);
        RemoveServerCommand = new RelayCommand(RemoveSelectedServer, () => SelectedServer is not null && !IsBusy);
        SelectAllVisibleCommand = new RelayCommand(() => SetSelectionOnVisible(true), () => !IsBusy);
        ClearSelectionCommand = new RelayCommand(() => SetSelectionOnAll(false), () => !IsBusy);
        SelectStoppedCommand = new RelayCommand(SelectStoppedServices, () => !IsBusy);
        SelectSqlCommand = new RelayCommand(SelectSqlServices, () => !IsBusy);
        ExportScanCsvCommand = new RelayCommand(ExportScanCsv, () => Services.Count > 0);
        OpenAuditFolderCommand = new RelayCommand(OpenAuditFolder);

        LoadServersForCurrentMode();
    }

    public event EventHandler<string>? StartupAlertRaised;

    public ObservableCollection<ServerRowViewModel> Servers { get; }
    public ObservableCollection<ServiceRowViewModel> Services { get; }
    public ICollectionView FilteredServices { get; }
    public ObservableCollection<string> ActivityLog { get; }

    public bool IsElevated { get; }
    public bool IsNotElevated => !IsElevated;
    public string ElevationLabel => IsElevated ? "Administrator" : "Standard User";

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
            OnPropertyChanged();
            OnPropertyChanged(nameof(ModeBadgeText));
            LoadServersForCurrentMode();
            Services.Clear();
            UpdateSummaryCounters();
            LogActivity(value
                ? "Switched to DEMO MODE (safe simulated lab data — no real servers are touched)."
                : "Switched to LIVE MODE (connects to real Windows/SQL servers & Active Directory).");
        }
    }

    public string ModeBadgeText => IsDemoMode ? "Demo Mode (Simulated)" : "Live Mode (Real Windows / AD)";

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
                FilteredServices.Refresh();
            }
        }
    }

    public bool FilterStoppedAlertsOnly
    {
        get => _filterStoppedAlertsOnly;
        set
        {
            if (SetProperty(ref _filterStoppedAlertsOnly, value))
            {
                FilteredServices.Refresh();
            }
        }
    }

    public bool FilterSqlOnly
    {
        get => _filterSqlOnly;
        set
        {
            if (SetProperty(ref _filterSqlOnly, value))
            {
                FilteredServices.Refresh();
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
                return "Target account not verified against AD.";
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

    public int TotalServicesCount => Services.Count;
    public int RunningCount => Services.Count(s => s.State.Equals("Running", StringComparison.OrdinalIgnoreCase));
    public int SqlServicesCount => Services.Count(s => s.Kind == ServiceKind.SqlServerService);
    public int StoppedAutoAlertCount => Services.Count(s => s.IsStoppedAutoAlert);
    public bool HasStoppedAutoAlerts => StoppedAutoAlertCount > 0;
    public int SelectedCount => Services.Count(s => s.IsSelected);

    public string StoppedAlertBannerText => StoppedAutoAlertCount == 1
        ? "1 Automatic service is currently STOPPED. Check credentials before restarting to avoid AD account lockout."
        : $"{StoppedAutoAlertCount} Automatic services are currently STOPPED. Check credentials before restarting to avoid AD account lockout.";

    public string? LastAuditFilePath
    {
        get => _lastAuditFilePath;
        private set => SetProperty(ref _lastAuditFilePath, value);
    }

    public IReadOnlyList<ServiceItem> GetSelectedServiceItems() =>
        Services.Where(s => s.IsSelected).Select(s => s.Model).ToList();

    public async Task InitializeAsync(bool launchedAtWindowsStartup)
    {
        LogActivity(launchedAtWindowsStartup
            ? "Launched via Windows Startup (--startup). Running initial health scan..."
            : $"Initialized ServiceAccountGuard ({ModeBadgeText}).");

        if (AutoScanOnStartup || launchedAtWindowsStartup)
        {
            await ScanAllAsync();

            if (launchedAtWindowsStartup && _settings.AlertOnStoppedAutoServices && StoppedAutoAlertCount > 0)
            {
                var stoppedNames = Services
                    .Where(s => s.IsStoppedAutoAlert)
                    .Select(s => $"• {s.ServerName} — {s.DisplayName} ({s.ServiceName})")
                    .ToList();

                var summary = $"Startup Service Check Alert:\n\n{StoppedAutoAlertCount} Automatic service(s) are NOT running:\n"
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
            StatusMessage = "Enter a target account (e.g., DOMAIN\\svc_account) or enable 'Scan all domain accounts'.";
            return;
        }

        var enabledServers = Servers.Where(s => s.Enabled).ToList();
        if (enabledServers.Count == 0)
        {
            StatusMessage = "Add or enable at least one server in the Server Inventory first.";
            return;
        }

        IsBusy = true;
        try
        {
            StatusMessage = $"Scanning {enabledServers.Count} server(s)...";
            Services.Clear();
            UpdateSummaryCounters();

            if (!string.IsNullOrWhiteSpace(TargetAccount))
            {
                await RefreshAdHealthInternalAsync();
            }

            var scanner = GetScanner();
            var tasks = enabledServers.Select(async srvRow =>
            {
                srvRow.ScanStatus = "Scanning...";
                srvRow.HasError = false;
                var result = await scanner.ScanServerAsync(
                    srvRow.Model,
                    TargetAccount,
                    ScanAllCustomDomainAccounts);
                return (srvRow, result);
            }).ToList();

            var results = await Task.WhenAll(tasks);

            var reachableCount = 0;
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
                        Services.Add(row);
                    }
                }
                else
                {
                    srvRow.MatchedCount = 0;
                    srvRow.HasError = true;
                    srvRow.ScanStatus = $"Error: {scanResult.ErrorMessage}";
                    LogActivity($"[SCAN ERROR] {srvRow.Hostname}: {scanResult.ErrorMessage}");
                }
            }

            FilteredServices.Refresh();
            UpdateSummaryCounters();

            StatusMessage =
                $"Scan complete: {Services.Count} service(s) across {reachableCount}/{enabledServers.Count} reachable server(s) " +
                $"({SqlServicesCount} SQL Server, {StoppedAutoAlertCount} Stopped Auto alerts).";
            LogActivity(StatusMessage);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RefreshAdHealthAsync()
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;
        try
        {
            await RefreshAdHealthInternalAsync();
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

            // Apply outcomes back to the visible rows
            foreach (var outcome in report.Outcomes)
            {
                var row = Services.FirstOrDefault(r =>
                    r.ServerName.Equals(outcome.ServerName, StringComparison.OrdinalIgnoreCase) &&
                    r.ServiceName.Equals(outcome.ServiceName, StringComparison.OrdinalIgnoreCase));

                if (row is not null)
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

            UpdateSummaryCounters();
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
            var started = 0;
            var failed = 0;

            foreach (var row in stoppedAutos)
            {
                StatusMessage = $"Starting {row.DisplayName} on {row.ServerName}...";
                var (ok, afterState, msg) = await updater.StartServiceAsync(row.Model);
                row.State = afterState;
                row.LastActionSuccess = ok;
                row.LastActionResult = msg;

                if (ok)
                {
                    started++;
                }
                else
                {
                    failed++;
                }

                LogActivity($"[START] {row.ServerName} -> {row.ServiceName}: {msg}");
            }

            UpdateSummaryCounters();
            FilteredServices.Refresh();
            StatusMessage = $"Start Stopped Auto Services finished: {started} started, {failed} failed.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public void AddServer(TargetServer server)
    {
        if (string.IsNullOrWhiteSpace(server.Hostname))
        {
            return;
        }

        if (Servers.Any(s => s.Hostname.Equals(server.Hostname.Trim(), StringComparison.OrdinalIgnoreCase)))
        {
            StatusMessage = $"Server '{server.Hostname}' is already in the list.";
            return;
        }

        server.Hostname = server.Hostname.Trim();
        var row = new ServerRowViewModel(server);
        row.PropertyChanged += OnServerRowPropertyChanged;
        Servers.Add(row);
        SaveServersIfLiveMode();
        LogActivity($"Added server: {server.EffectiveLabel}");
    }

    public int ImportServersFromFile(string filePath)
    {
        var imported = ServerInventoryStore.ImportFromFile(filePath);
        var added = 0;
        foreach (var server in imported)
        {
            if (Servers.Any(s => s.Hostname.Equals(server.Hostname, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var row = new ServerRowViewModel(server);
            row.PropertyChanged += OnServerRowPropertyChanged;
            Servers.Add(row);
            added++;
        }

        SaveServersIfLiveMode();
        StatusMessage = $"Imported {added} new server(s) from {Path.GetFileName(filePath)}.";
        LogActivity(StatusMessage);
        return added;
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
        SelectedServer = null;
        SaveServersIfLiveMode();
        LogActivity($"Removed server: {name}");
    }

    private async Task RefreshAdHealthInternalAsync()
    {
        if (string.IsNullOrWhiteSpace(TargetAccount))
        {
            return;
        }

        var health = await GetAdService().GetAccountHealthAsync(TargetAccount);
        AdHealth = health;
        LogActivity($"[AD HEALTH] {health.StatusMessage}");
    }

    private void LoadServersForCurrentMode()
    {
        foreach (var existing in Servers)
        {
            existing.PropertyChanged -= OnServerRowPropertyChanged;
        }

        Servers.Clear();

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
            var row = new ServerRowViewModel(srv);
            row.PropertyChanged += OnServerRowPropertyChanged;
            Servers.Add(row);
        }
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
        }
    }

    private void OnServiceRowPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(ServiceRowViewModel.IsSelected))
        {
            OnPropertyChanged(nameof(SelectedCount));
        }
    }

    private bool FilterServiceRow(object obj)
    {
        if (obj is not ServiceRowViewModel row)
        {
            return false;
        }

        if (FilterStoppedAlertsOnly && !row.IsStoppedAutoAlert)
        {
            return false;
        }

        if (FilterSqlOnly && row.Kind != ServiceKind.SqlServerService)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(SearchText))
        {
            return true;
        }

        var q = SearchText.Trim();
        return row.ServerName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.ServiceName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.AccountName.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.KindLabel.Contains(q, StringComparison.OrdinalIgnoreCase)
            || row.State.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void SetSelectionOnVisible(bool selected)
    {
        foreach (ServiceRowViewModel row in FilteredServices)
        {
            row.IsSelected = selected;
        }

        OnPropertyChanged(nameof(SelectedCount));
    }

    private void SetSelectionOnAll(bool selected)
    {
        foreach (var row in Services)
        {
            row.IsSelected = selected;
        }

        OnPropertyChanged(nameof(SelectedCount));
    }

    private void SelectStoppedServices()
    {
        foreach (var row in Services)
        {
            row.IsSelected = !row.State.Equals("Running", StringComparison.OrdinalIgnoreCase);
        }

        OnPropertyChanged(nameof(SelectedCount));
    }

    private void SelectSqlServices()
    {
        foreach (var row in Services)
        {
            row.IsSelected = row.Kind == ServiceKind.SqlServerService;
        }

        OnPropertyChanged(nameof(SelectedCount));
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

    private void UpdateSummaryCounters()
    {
        OnPropertyChanged(nameof(TotalServicesCount));
        OnPropertyChanged(nameof(RunningCount));
        OnPropertyChanged(nameof(SqlServicesCount));
        OnPropertyChanged(nameof(StoppedAutoAlertCount));
        OnPropertyChanged(nameof(HasStoppedAutoAlerts));
        OnPropertyChanged(nameof(StoppedAlertBannerText));
        OnPropertyChanged(nameof(SelectedCount));
        RaiseAllCommandStates();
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
        ExportScanCsvCommand.RaiseCanExecuteChanged();
    }

    private void LogActivity(string message)
    {
        ActivityLog.Insert(0, $"[{DateTime.Now:HH:mm:ss}] {message}");
        while (ActivityLog.Count > 100)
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
