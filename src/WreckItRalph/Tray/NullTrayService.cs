namespace WreckItRalph.Tray;

/// <summary>
/// Null implementation of tray service for when tray is disabled.
/// </summary>
public sealed class NullTrayService : ITrayService
{
    public bool IsEnabled => false;

    public event EventHandler? StopRequested;

    public void Initialize() { }

    public void UpdateStatus(TrayUpdateEventArgs args) { }

    public void ShowNotification(string title, string message, TrayNotificationType type) { }

    public void Dispose() { }

    // Suppress warning about unused event
    private void OnStopRequested() => StopRequested?.Invoke(this, EventArgs.Empty);
}
