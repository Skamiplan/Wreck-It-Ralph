namespace WreckItRalph.Tray;

/// <summary>
/// Represents the current state of Wreck-It Ralph for tray icon display.
/// </summary>
public enum TrayState
{
    /// <summary>
    /// Wreck is idle, not actively testing.
    /// </summary>
    Idle,

    /// <summary>
    /// Wreck is actively running security tests.
    /// </summary>
    Running,

    /// <summary>
    /// Testing is complete.
    /// </summary>
    Complete,

    /// <summary>
    /// An error occurred.
    /// </summary>
    Error,

    /// <summary>
    /// Testing is blocked (e.g., waiting for user input or stuck).
    /// </summary>
    Blocked
}

/// <summary>
/// Notification type for tray notifications.
/// </summary>
public enum TrayNotificationType
{
    Info,
    Success,
    Warning,
    Error
}
