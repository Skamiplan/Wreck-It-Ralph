using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Classification of an empty iteration result.
/// </summary>
public enum EmptyIterationClassification
{
    /// <summary>Status was parsed successfully.</summary>
    Success,

    /// <summary>No status, short duration (&lt;60s) - likely API usage limit or instant failure.</summary>
    ShortEmpty,

    /// <summary>No status, long duration (>=60s) - Claude worked but didn't output status block.</summary>
    LongNoStatus,

    /// <summary>No status, output contains usage/rate limit error strings.</summary>
    UsageLimit
}

/// <summary>
/// Tracks consecutive empty iterations and applies exponential backoff.
/// Handles the case where Claude CLI runs out of API usage and produces no output,
/// preventing Ralph from burning through iterations for nothing.
/// </summary>
public sealed class EmptyIterationTracker
{
    /// <summary>
    /// Maximum cumulative wait time before stopping the session (6 hours).
    /// </summary>
    public static readonly TimeSpan MaxWaitTime = TimeSpan.FromHours(6);

    private static readonly TimeSpan[] BackoffSteps =
    [
        TimeSpan.FromSeconds(15),
        TimeSpan.FromSeconds(30),
        TimeSpan.FromSeconds(60),
        TimeSpan.FromSeconds(120),
        TimeSpan.FromSeconds(300),
        TimeSpan.FromSeconds(900)  // 15 minutes cap
    ];

    private static readonly string[] UsageLimitPatterns =
    [
        "usage limit",
        "quota exceeded",
        "resource_exhausted",
        "out of credits",
        "billing period",
        "billing limit"
    ];

    private int _consecutiveEmptyCount;
    private TimeSpan _totalEmptyWaitTime = TimeSpan.Zero;

    /// <summary>
    /// Number of consecutive empty iterations since last success.
    /// </summary>
    public int ConsecutiveEmptyCount => _consecutiveEmptyCount;

    /// <summary>
    /// Total cumulative wait time from backoff delays.
    /// </summary>
    public TimeSpan TotalEmptyWaitTime => _totalEmptyWaitTime;

    /// <summary>
    /// Whether the session should stop due to excessive empty wait time.
    /// </summary>
    public bool ShouldStopSession => _totalEmptyWaitTime >= MaxWaitTime;

    /// <summary>
    /// Classify the iteration result and update internal counters.
    /// </summary>
    public EmptyIterationClassification RecordIteration(IterationResult result)
    {
        if (result.Status != null)
        {
            _consecutiveEmptyCount = 0;
            return EmptyIterationClassification.Success;
        }

        _consecutiveEmptyCount++;

        if (DetectUsageLimitError(result.Output))
        {
            return EmptyIterationClassification.UsageLimit;
        }

        if (result.Duration.TotalSeconds < 60)
        {
            return EmptyIterationClassification.ShortEmpty;
        }

        return EmptyIterationClassification.LongNoStatus;
    }

    /// <summary>
    /// Get the backoff delay for the current consecutive empty count.
    /// Returns TimeSpan.Zero if no empties have been recorded.
    /// </summary>
    public TimeSpan GetBackoffDelay()
    {
        if (_consecutiveEmptyCount <= 0)
            return TimeSpan.Zero;

        var index = Math.Min(_consecutiveEmptyCount - 1, BackoffSteps.Length - 1);
        return BackoffSteps[index];
    }

    /// <summary>
    /// Add a backoff delay to the cumulative wait time total.
    /// </summary>
    public void AccumulateWaitTime(TimeSpan delay)
    {
        _totalEmptyWaitTime += delay;
    }

    /// <summary>
    /// Check if the output contains usage/rate limit error patterns.
    /// </summary>
    public static bool DetectUsageLimitError(string output)
    {
        if (string.IsNullOrEmpty(output))
            return false;

        var lower = output.ToLowerInvariant();
        foreach (var pattern in UsageLimitPatterns)
        {
            if (lower.Contains(pattern))
                return true;
        }

        return false;
    }
}
