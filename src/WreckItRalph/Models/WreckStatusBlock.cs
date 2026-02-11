namespace WreckItRalph.Models;

/// <summary>
/// Parsed WRECK_STATUS block from Claude's output.
/// </summary>
public sealed record WreckStatusBlock
{
    /// <summary>
    /// Current testing phase.
    /// </summary>
    public TestingPhaseType Phase { get; init; } = TestingPhaseType.Reconnaissance;

    /// <summary>
    /// Current status: IN_PROGRESS, BLOCKED, or COMPLETE.
    /// </summary>
    public string Status { get; init; } = "IN_PROGRESS";

    /// <summary>
    /// Number of new findings discovered this iteration.
    /// </summary>
    public int NewFindingsThisLoop { get; init; }

    /// <summary>
    /// Highest severity finding discovered this iteration.
    /// </summary>
    public Severity HighestSeverity { get; init; } = Severity.Info;

    /// <summary>
    /// Number of endpoints tested this iteration.
    /// </summary>
    public int EndpointsTested { get; init; }

    /// <summary>
    /// Number of new endpoints discovered this iteration.
    /// </summary>
    public int EndpointsDiscovered { get; init; }

    /// <summary>
    /// When true, signals the testing loop should exit.
    /// </summary>
    public bool ExitSignal { get; init; }

    /// <summary>
    /// When true, signals the authenticated session has expired and re-auth is needed.
    /// </summary>
    public bool SessionExpired { get; init; }

    /// <summary>
    /// Recommendation for next steps.
    /// </summary>
    public string Recommendation { get; init; } = string.Empty;

    /// <summary>
    /// Raw status string from the output.
    /// </summary>
    public string RawPhase { get; init; } = string.Empty;
}

/// <summary>
/// Testing phase types.
/// </summary>
public enum TestingPhaseType
{
    Reconnaissance,
    AuthTesting,
    InputValidation,
    AccessControl,
    BusinessLogic,
    CrossOrigin,  // Multi-target: CORS, cross-target auth, API-frontend interaction
    Complete
}

/// <summary>
/// Extension methods for TestingPhaseType.
/// </summary>
public static class TestingPhaseTypeExtensions
{
    /// <summary>
    /// Parses a phase string to enum value.
    /// </summary>
    public static TestingPhaseType Parse(string value) => value.ToUpperInvariant() switch
    {
        "RECONNAISSANCE" or "RECON" => TestingPhaseType.Reconnaissance,
        "AUTH_TESTING" or "AUTH" or "AUTHENTICATION" => TestingPhaseType.AuthTesting,
        "INPUT_VALIDATION" or "INPUT" => TestingPhaseType.InputValidation,
        "ACCESS_CONTROL" or "ACCESS" or "IDOR" => TestingPhaseType.AccessControl,
        "BUSINESS_LOGIC" or "LOGIC" => TestingPhaseType.BusinessLogic,
        "CROSS_ORIGIN" or "CORS" or "CROSS_TARGET" => TestingPhaseType.CrossOrigin,
        "COMPLETE" or "DONE" => TestingPhaseType.Complete,
        _ => TestingPhaseType.Reconnaissance
    };

    /// <summary>
    /// Gets display name for phase.
    /// </summary>
    public static string GetDisplayName(this TestingPhaseType phase) => phase switch
    {
        TestingPhaseType.Reconnaissance => "Reconnaissance",
        TestingPhaseType.AuthTesting => "Authentication Testing",
        TestingPhaseType.InputValidation => "Input Validation",
        TestingPhaseType.AccessControl => "Access Control",
        TestingPhaseType.BusinessLogic => "Business Logic",
        TestingPhaseType.CrossOrigin => "Cross-Origin Testing",
        TestingPhaseType.Complete => "Complete",
        _ => "Unknown"
    };

    /// <summary>
    /// Gets color for phase display.
    /// </summary>
    public static string GetColor(this TestingPhaseType phase) => phase switch
    {
        TestingPhaseType.Reconnaissance => "cyan",
        TestingPhaseType.AuthTesting => "yellow",
        TestingPhaseType.InputValidation => "orange1",
        TestingPhaseType.AccessControl => "magenta",
        TestingPhaseType.BusinessLogic => "blue",
        TestingPhaseType.CrossOrigin => "purple",
        TestingPhaseType.Complete => "green",
        _ => "white"
    };
}
