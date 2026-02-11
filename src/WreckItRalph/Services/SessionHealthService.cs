using System.Text.Json;
using System.Text.Json.Serialization;

namespace WreckItRalph.Services;

/// <summary>
/// Tracks session health based on Claude's reports.
/// Claude sets SESSION_EXPIRED: true in WRECK_STATUS when it detects the session has expired.
/// </summary>
public sealed class SessionHealthService : ISessionHealthService
{
    private readonly string _dataDirectory;
    private readonly object _lock = new();
    private int _authFailureCount;
    private bool _reAuthRequired;

    public SessionHealthService(string dataDirectory)
    {
        _dataDirectory = dataDirectory;
        Directory.CreateDirectory(_dataDirectory);
    }

    public string SessionStatePath => Path.Combine(_dataDirectory, "session-state.json");

    public bool IsReAuthRequired
    {
        get { lock (_lock) return _reAuthRequired; }
    }

    public int ConsecutiveAuthFailures
    {
        get { lock (_lock) return _authFailureCount; }
    }

    public bool CanAttemptReAuth => true;

    public void ResetForIteration()
    {
        // Don't reset _reAuthRequired - it persists until auth succeeds
    }

    public void RecordAuthFailure(int statusCode, string url)
    {
        lock (_lock)
        {
            _authFailureCount++;
            if (_authFailureCount >= 2)
            {
                _reAuthRequired = true;
            }
        }
    }

    public void RecordAuthSuccess()
    {
        lock (_lock)
        {
            _authFailureCount = 0;
            _reAuthRequired = false;
        }
    }

    public void RecordReAuthAttempt()
    {
        // No-op
    }

    public SessionHealthState GetState()
    {
        lock (_lock)
        {
            return new SessionHealthState
            {
                ConsecutiveAuthFailures = _authFailureCount,
                ReAuthRequired = _reAuthRequired,
                CanAttemptReAuth = true
            };
        }
    }

    public Task SaveStateAsync(CancellationToken cancellationToken = default)
    {
        var state = GetState();
        var json = JsonSerializer.Serialize(state, SessionHealthJsonContext.Default.SessionHealthState);
        return File.WriteAllTextAsync(SessionStatePath, json, cancellationToken);
    }

    public async Task LoadStateAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(SessionStatePath))
            return;

        try
        {
            var json = await File.ReadAllTextAsync(SessionStatePath, cancellationToken);
            var state = JsonSerializer.Deserialize(json, SessionHealthJsonContext.Default.SessionHealthState);

            if (state != null)
            {
                lock (_lock)
                {
                    _authFailureCount = state.ConsecutiveAuthFailures;
                    _reAuthRequired = state.ReAuthRequired;
                }
            }
        }
        catch
        {
            // Ignore corrupt state file
        }
    }
}

/// <summary>
/// Interface for session health monitoring.
/// </summary>
public interface ISessionHealthService
{
    bool IsReAuthRequired { get; }
    int ConsecutiveAuthFailures { get; }
    bool CanAttemptReAuth { get; }
    void ResetForIteration();
    void RecordAuthFailure(int statusCode, string url);
    void RecordAuthSuccess();
    void RecordReAuthAttempt();
    SessionHealthState GetState();
    Task SaveStateAsync(CancellationToken cancellationToken = default);
    Task LoadStateAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Current session health state.
/// </summary>
public sealed record SessionHealthState
{
    public int ConsecutiveAuthFailures { get; init; }
    public bool ReAuthRequired { get; init; }
    public bool CanAttemptReAuth { get; init; }
}

/// <summary>
/// JSON serialization context for session health.
/// </summary>
[JsonSerializable(typeof(SessionHealthState))]
[JsonSourceGenerationOptions(WriteIndented = false, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
public partial class SessionHealthJsonContext : JsonSerializerContext { }
