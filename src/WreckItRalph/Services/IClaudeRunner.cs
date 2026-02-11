namespace WreckItRalph.Services;

/// <summary>
/// Result from running Claude.
/// </summary>
public sealed record ClaudeRunResult
{
    /// <summary>
    /// Whether the run was successful.
    /// </summary>
    public bool Success { get; init; }

    /// <summary>
    /// Output from Claude.
    /// </summary>
    public string Output { get; init; } = string.Empty;

    /// <summary>
    /// Error message if failed.
    /// </summary>
    public string? ErrorMessage { get; init; }

    /// <summary>
    /// Whether the failure was due to timeout.
    /// </summary>
    public bool TimedOut { get; init; }

    /// <summary>
    /// Whether the failure is retryable.
    /// </summary>
    public bool IsRetryable => !Success && !TimedOut && ErrorMessage?.Contains("canceled") != true;
}

/// <summary>
/// Service for running Claude CLI commands.
/// </summary>
public interface IClaudeRunner : IDisposable
{
    /// <summary>
    /// Path to MCP config file to pass via --mcp-config.
    /// </summary>
    string? McpConfigPath { get; set; }

    /// <summary>
    /// Run Claude with the given prompt.
    /// </summary>
    Task<string> RunAsync(
        string prompt,
        Action<string>? onOutputLine = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Run Claude with detailed result.
    /// </summary>
    Task<ClaudeRunResult> RunWithResultAsync(
        string prompt,
        TimeSpan? timeout = null,
        Action<string>? onOutputLine = null,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Check if Claude CLI is available.
    /// </summary>
    Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default);
}
