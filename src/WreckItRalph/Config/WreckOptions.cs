namespace WreckItRalph.Config;

/// <summary>
/// Configuration options for Wreck-It Ralph.
/// </summary>
public sealed class WreckOptions
{
    /// <summary>
    /// Path to the targets file (default: @targets.md).
    /// </summary>
    public string TargetsFile { get; set; } = "@targets.md";

    /// <summary>
    /// Path to the security brief file (default: SECURITY_BRIEF.md).
    /// </summary>
    public string BriefFile { get; set; } = "SECURITY_BRIEF.md";

    /// <summary>
    /// Maximum number of iterations before stopping (default: 50).
    /// </summary>
    public int MaxIterations { get; set; } = 50;

    /// <summary>
    /// Seconds to wait between iterations (default: 5).
    /// </summary>
    public int DelaySeconds { get; set; } = 5;

    /// <summary>
    /// Timeout per iteration in minutes (default: 30).
    /// </summary>
    public int IterationTimeoutMinutes { get; set; } = 30;

    /// <summary>
    /// Maximum requests per minute for rate limiting (default: 30).
    /// </summary>
    public int RateLimitRpm { get; set; } = 30;

    /// <summary>
    /// Enable finding verification (default: true).
    /// </summary>
    public bool VerifyFindings { get; set; } = true;

    /// <summary>
    /// Directory for reports (default: reports).
    /// </summary>
    public string ReportDirectory { get; set; } = "reports";

    /// <summary>
    /// Use cmd.exe to avoid Bun crashes (no streaming output).
    /// </summary>
    public bool SafeMode { get; set; } = false;

    /// <summary>
    /// Maximum retries per iteration on failure (default: 3).
    /// </summary>
    public int MaxRetries { get; set; } = 3;

    /// <summary>
    /// Initial delay between retries in seconds (default: 5).
    /// </summary>
    public int RetryDelaySeconds { get; set; } = 5;

    /// <summary>
    /// Enable health checks before each iteration (default: true).
    /// </summary>
    public bool HealthCheckEnabled { get; set; } = true;

    /// <summary>
    /// Timeout for health check in seconds (default: 10).
    /// </summary>
    public int HealthCheckTimeoutSeconds { get; set; } = 10;

    /// <summary>
    /// Model to use for Claude.
    /// </summary>
    public string? Model { get; set; }

    /// <summary>
    /// API key for the model provider.
    /// </summary>
    public string? ApiKey { get; set; }

    /// <summary>
    /// Auth token for the model provider.
    /// </summary>
    public string? AuthToken { get; set; }

    /// <summary>
    /// Base URL for the model provider.
    /// </summary>
    public string? BaseUrl { get; set; }

    /// <summary>
    /// Enable verbose output.
    /// </summary>
    public bool Verbose { get; set; } = false;

    /// <summary>
    /// Enable Claude Code hooks integration (default: true).
    /// </summary>
    public bool HooksEnabled { get; set; } = true;

    /// <summary>
    /// Hooks configuration settings.
    /// </summary>
    public HooksConfig? HooksConfig { get; set; }

    /// <summary>
    /// Dry run mode - validate configuration without testing.
    /// </summary>
    public bool DryRun { get; set; } = false;

    /// <summary>
    /// Enable temp email account creation for authenticated testing.
    /// When enabled, Claude will create accounts via temp email services.
    /// </summary>
    public bool EnableTempEmailAccounts { get; set; } = false;

    /// <summary>
    /// Enable system tray icon (default: true on Windows).
    /// </summary>
    public bool TrayEnabled { get; set; } = true;

    /// <summary>
    /// Enable Windows toast notifications (default: true).
    /// </summary>
    public bool NotificationsEnabled { get; set; } = true;

    /// <summary>
    /// Enable audio notifications for events (default: true).
    /// </summary>
    public bool AudioEnabled { get; set; } = true;

    /// <summary>
    /// Preserve reconnaissance artifacts after test completion (default: true).
    /// When false, artifacts are deleted after reports are generated.
    /// </summary>
    public bool PreserveReconArtifacts { get; set; } = true;

    /// <summary>
    /// Run Playwright browser in headless mode (default: false).
    /// </summary>
    public bool Headless { get; set; } = false;
}

/// <summary>
/// Configuration for Claude Code hooks.
/// </summary>
public sealed class HooksConfig
{
    /// <summary>
    /// Enable hooks integration.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// Enable scope enforcement (block out-of-scope URLs).
    /// </summary>
    public bool ScopeEnforcement { get; set; } = true;

    /// <summary>
    /// Enable rate limiting.
    /// </summary>
    public bool RateLimiting { get; set; } = true;

    /// <summary>
    /// Enable destructive action blocking.
    /// </summary>
    public bool BlockDestructive { get; set; } = true;

    /// <summary>
    /// Enable activity tracking.
    /// </summary>
    public bool ActivityTracking { get; set; } = true;

    /// <summary>
    /// Enable context injection at session start.
    /// </summary>
    public bool ContextInjection { get; set; } = true;

    /// <summary>
    /// Additional URL patterns to block.
    /// </summary>
    public List<string>? AdditionalBlockedUrls { get; set; }

    /// <summary>
    /// Additional dangerous payload patterns to block.
    /// </summary>
    public List<string>? AdditionalBlockedPayloads { get; set; }
}
