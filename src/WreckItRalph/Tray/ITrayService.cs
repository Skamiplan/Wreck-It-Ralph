namespace WreckItRalph.Tray;

/// <summary>
/// Interface for system tray services.
/// </summary>
public interface ITrayService : IDisposable
{
    /// <summary>
    /// Whether the tray service is enabled and functional.
    /// </summary>
    bool IsEnabled { get; }

    /// <summary>
    /// Initialize the tray service.
    /// </summary>
    void Initialize();

    /// <summary>
    /// Update the tray icon status.
    /// </summary>
    void UpdateStatus(TrayUpdateEventArgs args);

    /// <summary>
    /// Show a notification to the user.
    /// </summary>
    void ShowNotification(string title, string message, TrayNotificationType type);

    /// <summary>
    /// Event raised when user requests stop from tray menu.
    /// </summary>
    event EventHandler? StopRequested;
}
