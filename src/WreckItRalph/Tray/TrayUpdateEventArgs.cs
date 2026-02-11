namespace WreckItRalph.Tray;

/// <summary>
/// Event args for tray status updates.
/// </summary>
public sealed class TrayUpdateEventArgs
{
    public TrayState State { get; init; }
    public int CurrentIteration { get; init; }
    public int MaxIterations { get; init; }
    public double ProgressPercentage { get; init; }
    public int TasksCompleted { get; init; }
    public int TasksRemaining { get; init; }
    public int FindingsCount { get; init; }
    public string? CurrentActivity { get; init; }
    public string? CurrentPhase { get; init; }
}
