#if WINDOWS
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;
using Microsoft.Toolkit.Uwp.Notifications;
using WreckItRalph.Common;

namespace WreckItRalph.Tray;

/// <summary>
/// Windows system tray icon service using Windows Forms NotifyIcon.
/// Runs a dedicated STA thread for the Windows message pump.
/// </summary>
public sealed class TrayIconService : ITrayService
{
    private Thread? _messageThread;
    private SynchronizationContext? _syncContext;
    private System.Windows.Forms.NotifyIcon? _notifyIcon;
    private System.Windows.Forms.ContextMenuStrip? _contextMenu;
    private System.Windows.Forms.ToolStripMenuItem? _statusItem;
    private System.Windows.Forms.ToolStripMenuItem? _progressItem;
    private System.Windows.Forms.ToolStripMenuItem? _findingsItem;
    private System.Windows.Forms.ToolStripMenuItem? _phaseItem;
    private bool _disposed;
    private readonly ManualResetEventSlim _initialized = new(false);
    private readonly bool _notificationsEnabled;

    private TrayState _currentState = TrayState.Idle;
    private int _currentIteration;
    private int _maxIterations;
    private double _progressPercentage;
    private int _findingsCount;
    private string? _currentPhase;

    public bool IsEnabled => true;
    public event EventHandler? StopRequested;

    public TrayIconService(bool notificationsEnabled = true)
    {
        _notificationsEnabled = notificationsEnabled;
    }

    public void Initialize()
    {
        if (_messageThread != null)
            return;

        _messageThread = new Thread(MessagePumpThread)
        {
            Name = "Wreck Tray Icon Thread",
            IsBackground = true
        };
        _messageThread.SetApartmentState(ApartmentState.STA);
        _messageThread.Start();

        // Wait for initialization to complete
        _initialized.Wait(TimeSpan.FromSeconds(5));
    }

    private void MessagePumpThread()
    {
        try
        {
            // Initialize Windows Forms on this thread
            System.Windows.Forms.Application.SetHighDpiMode(System.Windows.Forms.HighDpiMode.SystemAware);
            System.Windows.Forms.Application.EnableVisualStyles();

            // Capture the synchronization context
            _syncContext = SynchronizationContext.Current ?? new System.Windows.Forms.WindowsFormsSynchronizationContext();
            SynchronizationContext.SetSynchronizationContext(_syncContext);

            // Create the context menu
            _contextMenu = CreateContextMenu();

            // Create the notify icon
            _notifyIcon = new System.Windows.Forms.NotifyIcon
            {
                Icon = CreateIcon(TrayState.Idle),
                Text = "Wreck-It Ralph - Idle",
                Visible = true,
                ContextMenuStrip = _contextMenu
            };

            // Signal that initialization is complete
            _initialized.Set();

            // Run the message pump
            System.Windows.Forms.Application.Run();
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Tray icon thread error: {ex.Message}");
            _initialized.Set(); // Signal even on error to prevent deadlock
        }
    }

    private System.Windows.Forms.ContextMenuStrip CreateContextMenu()
    {
        var menu = new System.Windows.Forms.ContextMenuStrip();

        // Status header (non-clickable)
        _statusItem = new System.Windows.Forms.ToolStripMenuItem("Wreck-It Ralph - Idle")
        {
            Enabled = false,
            Font = new System.Drawing.Font(menu.Font, System.Drawing.FontStyle.Bold)
        };
        menu.Items.Add(_statusItem);

        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());

        // Progress info
        _progressItem = new System.Windows.Forms.ToolStripMenuItem("Progress: 0%") { Enabled = false };
        menu.Items.Add(_progressItem);

        _phaseItem = new System.Windows.Forms.ToolStripMenuItem("Phase: -") { Enabled = false };
        menu.Items.Add(_phaseItem);

        _findingsItem = new System.Windows.Forms.ToolStripMenuItem("Findings: 0") { Enabled = false };
        menu.Items.Add(_findingsItem);

        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());

        // Actions
        var openReportsItem = new System.Windows.Forms.ToolStripMenuItem("Open Reports Folder");
        openReportsItem.Click += (_, _) => OpenFolder("reports");
        menu.Items.Add(openReportsItem);

        var openLogsItem = new System.Windows.Forms.ToolStripMenuItem("Open Logs Folder");
        openLogsItem.Click += (_, _) => OpenFolder("logs");
        menu.Items.Add(openLogsItem);

        var openFindingsItem = new System.Windows.Forms.ToolStripMenuItem("Open Findings Folder");
        openFindingsItem.Click += (_, _) => OpenFolder("findings");
        menu.Items.Add(openFindingsItem);

        var openWorkingDirItem = new System.Windows.Forms.ToolStripMenuItem("Open Working Directory");
        openWorkingDirItem.Click += (_, _) => OpenWorkingDirectory();
        menu.Items.Add(openWorkingDirItem);

        menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());

        // Stop action
        var stopItem = new System.Windows.Forms.ToolStripMenuItem("Stop Wreck-It Ralph");
        stopItem.Click += (_, _) => OnStopRequested();
        menu.Items.Add(stopItem);

        return menu;
    }

    public void UpdateStatus(TrayUpdateEventArgs args)
    {
        if (_disposed || _syncContext == null)
            return;

        _currentState = args.State;
        _currentIteration = args.CurrentIteration;
        _maxIterations = args.MaxIterations;
        _progressPercentage = args.ProgressPercentage;
        _findingsCount = args.FindingsCount;
        _currentPhase = args.CurrentPhase;

        _syncContext.Post(_ =>
        {
            if (_disposed || _notifyIcon == null)
                return;

            // Update icon
            var oldIcon = _notifyIcon.Icon;
            _notifyIcon.Icon = CreateIcon(args.State);
            oldIcon?.Dispose();

            // Update tooltip
            var stateText = args.State switch
            {
                TrayState.Idle => "Idle",
                TrayState.Running => "Testing",
                TrayState.Complete => "Complete",
                TrayState.Error => "Error",
                TrayState.Blocked => "Blocked",
                _ => "Unknown"
            };

            // Build tooltip: "Wreck - Iter 1/50 - 3 findings\nRECON (8% phases done)"
            var tooltip = $"Wreck - Iter {args.CurrentIteration}/{args.MaxIterations}";
            if (args.FindingsCount > 0)
            {
                tooltip += $" - {args.FindingsCount} findings";
            }
            if (!string.IsNullOrEmpty(args.CurrentPhase))
            {
                var phase = args.CurrentPhase.Length > 20 ? args.CurrentPhase[..17] + "..." : args.CurrentPhase;
                tooltip = $"{tooltip}\n{phase} ({args.ProgressPercentage:F0}% phases done)";
            }

            // NotifyIcon.Text has a 64 char limit, truncate if needed
            _notifyIcon.Text = tooltip.Length > 63 ? tooltip[..60] + "..." : tooltip;

            // Update menu items
            if (_statusItem != null)
            {
                _statusItem.Text = $"Wreck-It Ralph - {stateText}";
            }

            if (_progressItem != null)
            {
                _progressItem.Text = $"Iteration: {args.CurrentIteration}/{args.MaxIterations} ({args.ProgressPercentage:F0}% phases)";
            }

            if (_phaseItem != null)
            {
                _phaseItem.Text = $"Phase: {args.CurrentPhase ?? "-"}";
            }

            if (_findingsItem != null)
            {
                _findingsItem.Text = $"Findings: {args.FindingsCount}";
            }
        }, null);
    }

    public void ShowNotification(string title, string message, TrayNotificationType type)
    {
        if (_disposed || !_notificationsEnabled)
            return;

        try
        {
            // Build and show Windows toast notification
            new ToastContentBuilder()
                .AddText(title)
                .AddText(message)
                .AddAttributionText(type switch
                {
                    TrayNotificationType.Success => "Testing Complete",
                    TrayNotificationType.Error => "Error",
                    TrayNotificationType.Warning => "Warning",
                    _ => "Wreck-It Ralph"
                })
                .Show();
        }
        catch
        {
            // Fall back to balloon tip if toast fails
            _syncContext?.Post(_ =>
            {
                if (_disposed || _notifyIcon == null)
                    return;

                var icon = type switch
                {
                    TrayNotificationType.Info => System.Windows.Forms.ToolTipIcon.Info,
                    TrayNotificationType.Success => System.Windows.Forms.ToolTipIcon.Info,
                    TrayNotificationType.Warning => System.Windows.Forms.ToolTipIcon.Warning,
                    TrayNotificationType.Error => System.Windows.Forms.ToolTipIcon.Error,
                    _ => System.Windows.Forms.ToolTipIcon.None
                };

                _notifyIcon.ShowBalloonTip(3000, title, message, icon);
            }, null);
        }
    }

    private System.Drawing.Icon CreateIcon(TrayState state)
    {
        var color = state switch
        {
            TrayState.Idle => System.Drawing.Color.Gray,
            TrayState.Running => System.Drawing.Color.DodgerBlue,
            TrayState.Complete => System.Drawing.Color.LimeGreen,
            TrayState.Error => System.Drawing.Color.Red,
            TrayState.Blocked => System.Drawing.Color.Gold,
            _ => System.Drawing.Color.Gray
        };

        using var bitmap = new System.Drawing.Bitmap(16, 16);
        using var g = System.Drawing.Graphics.FromImage(bitmap);

        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.AntiAliasGridFit;

        // Clear background
        g.Clear(System.Drawing.Color.Transparent);

        // Draw colored circle
        using var brush = new System.Drawing.SolidBrush(color);
        g.FillEllipse(brush, 1, 1, 13, 13);

        // Draw "W" letter for Wreck
        using var font = new System.Drawing.Font("Arial", 7, System.Drawing.FontStyle.Bold);
        using var whiteBrush = new System.Drawing.SolidBrush(System.Drawing.Color.White);

        var textSize = g.MeasureString("W", font);
        var x = (16 - textSize.Width) / 2;
        var y = (16 - textSize.Height) / 2;
        g.DrawString("W", font, whiteBrush, x, y);

        return System.Drawing.Icon.FromHandle(bitmap.GetHicon());
    }

    private void OpenFolder(string subFolder)
    {
        var path = Path.Combine(Directories.WorkingDir, subFolder);
        if (Directory.Exists(path))
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = path,
                UseShellExecute = true
            });
        }
        else
        {
            // Open working directory if folder doesn't exist
            OpenWorkingDirectory();
        }
    }

    private void OpenWorkingDirectory()
    {
        Process.Start(new ProcessStartInfo
        {
            FileName = Directory.GetCurrentDirectory(),
            UseShellExecute = true
        });
    }

    private void OnStopRequested()
    {
        StopRequested?.Invoke(this, EventArgs.Empty);
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;

        _syncContext?.Post(_ =>
        {
            _notifyIcon?.Dispose();
            _contextMenu?.Dispose();
            System.Windows.Forms.Application.ExitThread();
        }, null);

        // Give the thread time to clean up
        _messageThread?.Join(TimeSpan.FromSeconds(2));
        _initialized.Dispose();
    }
}
#endif
