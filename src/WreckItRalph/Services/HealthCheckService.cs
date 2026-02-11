using System.Diagnostics;

namespace WreckItRalph.Services;

/// <summary>
/// Result of a health check.
/// </summary>
public sealed record HealthCheckResult
{
    public bool IsHealthy { get; init; }
    public string? Version { get; init; }
    public string? ErrorMessage { get; init; }
    public TimeSpan Duration { get; init; }
}

/// <summary>
/// Service for checking Claude CLI health.
/// </summary>
public sealed class HealthCheckService : IHealthCheckService
{
    public async Task<HealthCheckResult> CheckAsync(int timeoutSeconds = 10, CancellationToken cancellationToken = default)
    {
        var stopwatch = Stopwatch.StartNew();

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, cts.Token);

            var startInfo = new ProcessStartInfo
            {
                FileName = "claude",
                Arguments = "--version",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };

            using var process = new Process { StartInfo = startInfo };
            process.Start();

            var output = await process.StandardOutput.ReadToEndAsync(linkedCts.Token);
            await process.WaitForExitAsync(linkedCts.Token);

            stopwatch.Stop();

            if (process.ExitCode == 0)
            {
                return new HealthCheckResult
                {
                    IsHealthy = true,
                    Version = output.Trim(),
                    Duration = stopwatch.Elapsed
                };
            }

            return new HealthCheckResult
            {
                IsHealthy = false,
                ErrorMessage = $"Claude CLI exited with code {process.ExitCode}",
                Duration = stopwatch.Elapsed
            };
        }
        catch (OperationCanceledException)
        {
            stopwatch.Stop();
            return new HealthCheckResult
            {
                IsHealthy = false,
                ErrorMessage = "Health check timed out",
                Duration = stopwatch.Elapsed
            };
        }
        catch (Exception ex)
        {
            stopwatch.Stop();
            return new HealthCheckResult
            {
                IsHealthy = false,
                ErrorMessage = ex.Message,
                Duration = stopwatch.Elapsed
            };
        }
    }
}

/// <summary>
/// Interface for health check service.
/// </summary>
public interface IHealthCheckService
{
    /// <summary>
    /// Check Claude CLI health.
    /// </summary>
    Task<HealthCheckResult> CheckAsync(int timeoutSeconds = 10, CancellationToken cancellationToken = default);
}
