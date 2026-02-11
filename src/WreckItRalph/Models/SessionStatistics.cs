namespace WreckItRalph.Models;

/// <summary>
/// Statistics for a completed security testing session.
/// </summary>
public sealed record SessionStatistics
{
    /// <summary>
    /// Total number of iterations executed.
    /// </summary>
    public int TotalIterations { get; init; }

    /// <summary>
    /// Total duration of the session.
    /// </summary>
    public TimeSpan TotalDuration { get; init; }

    /// <summary>
    /// Reason for session exit.
    /// </summary>
    public string ExitReason { get; init; } = "Unknown";

    /// <summary>
    /// Total findings by severity.
    /// </summary>
    public Dictionary<Severity, int> FindingsBySeverity { get; init; } = new();

    /// <summary>
    /// Total findings by category.
    /// </summary>
    public Dictionary<string, int> FindingsByCategory { get; init; } = new();

    /// <summary>
    /// Coverage summary at end of session.
    /// </summary>
    public CoverageSummary? Coverage { get; init; }

    /// <summary>
    /// Number of blocked operations (scope violations).
    /// </summary>
    public int BlockedOperations { get; init; }

    /// <summary>
    /// Number of verified findings.
    /// </summary>
    public int VerifiedFindings { get; init; }

    /// <summary>
    /// Total number of findings.
    /// </summary>
    public int TotalFindings => FindingsBySeverity.Values.Sum();

    /// <summary>
    /// Average iteration time.
    /// </summary>
    public TimeSpan AverageIterationTime =>
        TotalIterations == 0 ? TimeSpan.Zero :
        TimeSpan.FromTicks(TotalDuration.Ticks / TotalIterations);

    /// <summary>
    /// Critical and high severity findings.
    /// </summary>
    public int CriticalAndHighFindings =>
        FindingsBySeverity.GetValueOrDefault(Severity.Critical, 0) +
        FindingsBySeverity.GetValueOrDefault(Severity.High, 0);
}

/// <summary>
/// Result from a single iteration.
/// </summary>
public sealed record IterationResult
{
    /// <summary>
    /// Iteration number.
    /// </summary>
    public int Iteration { get; init; }

    /// <summary>
    /// Full output from Claude.
    /// </summary>
    public string Output { get; init; } = string.Empty;

    /// <summary>
    /// Parsed status block.
    /// </summary>
    public WreckStatusBlock? Status { get; init; }

    /// <summary>
    /// Duration of this iteration.
    /// </summary>
    public TimeSpan Duration { get; init; }

    /// <summary>
    /// New findings discovered this iteration.
    /// </summary>
    public IReadOnlyList<Finding> NewFindings { get; init; } = Array.Empty<Finding>();

    /// <summary>
    /// Path to log file.
    /// </summary>
    public string LogFilePath { get; init; } = string.Empty;

    /// <summary>
    /// Whether this iteration failed.
    /// </summary>
    public bool Failed { get; init; }
}
