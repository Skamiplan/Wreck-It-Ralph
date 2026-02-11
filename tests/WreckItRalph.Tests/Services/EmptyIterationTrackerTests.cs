using WreckItRalph.Models;
using WreckItRalph.Services;

namespace WreckItRalph.Tests.Services;

public class EmptyIterationTrackerTests
{
    private static IterationResult MakeResult(WreckStatusBlock? status = null, TimeSpan? duration = null, string output = "")
    {
        return new IterationResult
        {
            Iteration = 1,
            Status = status,
            Duration = duration ?? TimeSpan.FromMinutes(5),
            Output = output
        };
    }

    private static WreckStatusBlock MakeStatus() => new()
    {
        RawPhase = "RECONNAISSANCE",
        Status = "IN_PROGRESS"
    };

    [Fact]
    public void RecordIteration_WithStatus_ReturnsSuccessAndResetsCount()
    {
        var tracker = new EmptyIterationTracker();

        // Record an empty first
        tracker.RecordIteration(MakeResult(duration: TimeSpan.FromSeconds(5)));
        Assert.Equal(1, tracker.ConsecutiveEmptyCount);

        // Now record a success
        var classification = tracker.RecordIteration(MakeResult(MakeStatus()));
        Assert.Equal(EmptyIterationClassification.Success, classification);
        Assert.Equal(0, tracker.ConsecutiveEmptyCount);
    }

    [Fact]
    public void RecordIteration_ShortWithNoStatus_ReturnsShortEmpty()
    {
        var tracker = new EmptyIterationTracker();

        var result = MakeResult(duration: TimeSpan.FromSeconds(5));
        var classification = tracker.RecordIteration(result);

        Assert.Equal(EmptyIterationClassification.ShortEmpty, classification);
        Assert.Equal(1, tracker.ConsecutiveEmptyCount);
    }

    [Fact]
    public void RecordIteration_ShortWithUsageLimitMessage_ReturnsUsageLimit()
    {
        var tracker = new EmptyIterationTracker();

        var result = MakeResult(duration: TimeSpan.FromSeconds(3), output: "Error: You have exceeded your usage limit");
        var classification = tracker.RecordIteration(result);

        Assert.Equal(EmptyIterationClassification.UsageLimit, classification);
        Assert.Equal(1, tracker.ConsecutiveEmptyCount);
    }

    [Fact]
    public void RecordIteration_LongWithNoStatus_ReturnsLongNoStatus()
    {
        var tracker = new EmptyIterationTracker();

        var result = MakeResult(duration: TimeSpan.FromMinutes(10), output: "Claude did some work but no status block");
        var classification = tracker.RecordIteration(result);

        Assert.Equal(EmptyIterationClassification.LongNoStatus, classification);
        Assert.Equal(1, tracker.ConsecutiveEmptyCount);
    }

    [Fact]
    public void ShouldStopSession_AfterSixHoursWaitTime_ReturnsTrue()
    {
        var tracker = new EmptyIterationTracker();

        tracker.AccumulateWaitTime(TimeSpan.FromHours(6));

        Assert.True(tracker.ShouldStopSession);
    }

    [Fact]
    public void ShouldStopSession_BelowThreshold_ReturnsFalse()
    {
        var tracker = new EmptyIterationTracker();

        tracker.AccumulateWaitTime(TimeSpan.FromHours(5.9));

        Assert.False(tracker.ShouldStopSession);
    }

    [Fact]
    public void Success_ResetsConsecutiveCountAndBackoff_ButNotTotalWaitTime()
    {
        var tracker = new EmptyIterationTracker();

        // Record an empty and accumulate wait time
        tracker.RecordIteration(MakeResult(duration: TimeSpan.FromSeconds(5)));
        tracker.AccumulateWaitTime(TimeSpan.FromMinutes(30));

        // A success resets consecutive count and backoff
        var classification = tracker.RecordIteration(MakeResult(MakeStatus()));
        Assert.Equal(EmptyIterationClassification.Success, classification);
        Assert.Equal(0, tracker.ConsecutiveEmptyCount);
        Assert.Equal(TimeSpan.Zero, tracker.GetBackoffDelay());

        // But total wait time is never reset — it's cumulative across the session
        Assert.Equal(TimeSpan.FromMinutes(30), tracker.TotalEmptyWaitTime);
    }

    [Fact]
    public void GetBackoffDelay_ExponentialGrowth()
    {
        var tracker = new EmptyIterationTracker();
        var expected = new[]
        {
            TimeSpan.FromSeconds(15),
            TimeSpan.FromSeconds(30),
            TimeSpan.FromSeconds(60),
            TimeSpan.FromSeconds(120),
            TimeSpan.FromSeconds(300),
            TimeSpan.FromSeconds(900)
        };

        for (var i = 0; i < expected.Length; i++)
        {
            tracker.RecordIteration(MakeResult(duration: TimeSpan.FromSeconds(5)));
            Assert.Equal(expected[i], tracker.GetBackoffDelay());
        }
    }

    [Fact]
    public void GetBackoffDelay_CapsAt15Minutes()
    {
        var tracker = new EmptyIterationTracker();

        // Record 10 consecutive empties (well past the 6 backoff steps)
        for (var i = 0; i < 10; i++)
        {
            tracker.RecordIteration(MakeResult(duration: TimeSpan.FromSeconds(5)));
        }

        Assert.Equal(TimeSpan.FromSeconds(900), tracker.GetBackoffDelay());
    }

    [Fact]
    public void GetBackoffDelay_ZeroAfterReset()
    {
        var tracker = new EmptyIterationTracker();

        // Record some empties
        tracker.RecordIteration(MakeResult(duration: TimeSpan.FromSeconds(5)));
        tracker.RecordIteration(MakeResult(duration: TimeSpan.FromSeconds(5)));
        Assert.True(tracker.GetBackoffDelay() > TimeSpan.Zero);

        // Success resets
        tracker.RecordIteration(MakeResult(MakeStatus()));
        Assert.Equal(TimeSpan.Zero, tracker.GetBackoffDelay());
    }

    [Fact]
    public void AccumulateWaitTime_TracksTotal()
    {
        var tracker = new EmptyIterationTracker();

        tracker.AccumulateWaitTime(TimeSpan.FromMinutes(5));
        tracker.AccumulateWaitTime(TimeSpan.FromMinutes(10));
        tracker.AccumulateWaitTime(TimeSpan.FromMinutes(15));

        Assert.Equal(TimeSpan.FromMinutes(30), tracker.TotalEmptyWaitTime);
    }

    [Theory]
    [InlineData("Error: usage limit exceeded", true)]
    [InlineData("quota exceeded for this billing period", true)]
    [InlineData("resource_exhausted: no remaining credits", true)]
    [InlineData("You are out of credits", true)]
    [InlineData("exceeded your billing limit", true)]
    [InlineData("Normal Claude output with findings", false)]
    [InlineData("", false)]
    [InlineData("Some random error occurred", false)]
    [InlineData("HTTP 429 Too Many Requests", false)]
    [InlineData("rate limit reached on target", false)]
    [InlineData("too many requests, slow down", false)]
    [InlineData("server is overloaded", false)]
    [InlineData("Navigate to /billing to test payment flow", false)]
    [InlineData("Testing server capacity endpoint at /api/capacity", false)]
    [InlineData("Found product at https://example.com/product/429", false)]
    public void DetectUsageLimitError_VariousMessages(string output, bool expected)
    {
        Assert.Equal(expected, EmptyIterationTracker.DetectUsageLimitError(output));
    }
}
