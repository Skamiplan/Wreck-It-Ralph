using WreckItRalph.Common;

namespace WreckItRalph.Services;

/// <summary>
/// Service for logging iteration output and session data.
/// </summary>
public sealed class LoggingService : ILoggingService
{
    private readonly string _logsDirectory;

    public LoggingService(string? logsDirectory = null)
    {
        _logsDirectory = logsDirectory ?? Directories.Logs;
    }

    public string LogsDirectory => _logsDirectory;

    public void EnsureLogsDirectoryExists()
    {
        Directory.CreateDirectory(_logsDirectory);
    }

    public async Task<string> SaveIterationLogAsync(int iteration, string output, CancellationToken cancellationToken = default)
    {
        EnsureLogsDirectoryExists();

        var timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
        var fileName = $"iteration_{iteration:D4}_{timestamp}.log";
        var filePath = Path.Combine(_logsDirectory, fileName);

        var headerLine = $"=== Wreck-It Ralph Iteration {iteration} ===";
        var header = $"{headerLine}\n" +
                    $"Timestamp: {DateTime.Now:yyyy-MM-dd HH:mm:ss}\n" +
                    $"{new string('=', headerLine.Length)}\n\n";

        await File.WriteAllTextAsync(filePath, header + output, cancellationToken);

        return filePath;
    }

    public async Task<string> SaveFindingsLogAsync(int iteration, string findings, CancellationToken cancellationToken = default)
    {
        EnsureLogsDirectoryExists();

        var timestamp = DateTime.Now.ToString("yyyyMMdd_HHmmss");
        var fileName = $"findings_{iteration:D4}_{timestamp}.md";
        var filePath = Path.Combine(_logsDirectory, fileName);

        await File.WriteAllTextAsync(filePath, findings, cancellationToken);

        return filePath;
    }

    public async Task AppendToSessionLogAsync(string message, CancellationToken cancellationToken = default)
    {
        EnsureLogsDirectoryExists();

        var sessionLogPath = Path.Combine(_logsDirectory, "session.log");
        var entry = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}\n";

        await File.AppendAllTextAsync(sessionLogPath, entry, cancellationToken);
    }

    public async Task SaveScopeViolationAsync(string url, string reason, CancellationToken cancellationToken = default)
    {
        EnsureLogsDirectoryExists();

        var violationsPath = Path.Combine(_logsDirectory, "scope_violations.log");
        var entry = $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] URL: {url} | Reason: {reason}\n";

        await File.AppendAllTextAsync(violationsPath, entry, cancellationToken);
    }
}

/// <summary>
/// Interface for logging service.
/// </summary>
public interface ILoggingService
{
    /// <summary>
    /// Gets the logs directory path.
    /// </summary>
    string LogsDirectory { get; }

    /// <summary>
    /// Ensure the logs directory exists.
    /// </summary>
    void EnsureLogsDirectoryExists();

    /// <summary>
    /// Save an iteration log.
    /// </summary>
    Task<string> SaveIterationLogAsync(int iteration, string output, CancellationToken cancellationToken = default);

    /// <summary>
    /// Save a findings log.
    /// </summary>
    Task<string> SaveFindingsLogAsync(int iteration, string findings, CancellationToken cancellationToken = default);

    /// <summary>
    /// Append to session log.
    /// </summary>
    Task AppendToSessionLogAsync(string message, CancellationToken cancellationToken = default);

    /// <summary>
    /// Save a scope violation.
    /// </summary>
    Task SaveScopeViolationAsync(string url, string reason, CancellationToken cancellationToken = default);
}
