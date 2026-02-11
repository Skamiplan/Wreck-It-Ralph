namespace WreckItRalph.Models;

/// <summary>
/// Tracks attack surface coverage during testing.
/// </summary>
public sealed class AttackSurfaceCoverage
{
    /// <summary>
    /// All discovered endpoints.
    /// </summary>
    public HashSet<string> DiscoveredEndpoints { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Endpoints that have been tested.
    /// </summary>
    public HashSet<string> TestedEndpoints { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Discovered parameters per endpoint.
    /// </summary>
    public Dictionary<string, HashSet<string>> DiscoveredParameters { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Parameters that have been tested per endpoint.
    /// </summary>
    public Dictionary<string, HashSet<string>> TestedParameters { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Tests executed per category.
    /// </summary>
    public Dictionary<string, int> TestsByCategory { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Findings per category.
    /// </summary>
    public Dictionary<string, int> FindingsByCategory { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Total number of requests made.
    /// </summary>
    public int TotalRequests { get; set; }

    /// <summary>
    /// Total number of pages/responses analyzed.
    /// </summary>
    public int TotalPagesAnalyzed { get; set; }

    /// <summary>
    /// Endpoints discovered as reported by Claude's WRECK_STATUS (may exceed real tracked URLs).
    /// </summary>
    public int ReportedEndpointsDiscovered { get; set; }

    /// <summary>
    /// Endpoints tested as reported by Claude's WRECK_STATUS (cumulative request count).
    /// </summary>
    public int ReportedEndpointsTested { get; set; }

    /// <summary>
    /// Gets the effective number of discovered endpoints (max of real URLs and reported count).
    /// </summary>
    public int EffectiveDiscoveredCount => Math.Max(DiscoveredEndpoints.Count, ReportedEndpointsDiscovered);

    /// <summary>
    /// Gets the effective number of tested endpoints (real URLs, capped at discovered).
    /// </summary>
    public int EffectiveTestedCount => Math.Min(
        Math.Max(TestedEndpoints.Count, ReportedEndpointsTested),
        EffectiveDiscoveredCount);

    /// <summary>
    /// Gets endpoint coverage percentage.
    /// </summary>
    public double EndpointCoveragePercent =>
        EffectiveDiscoveredCount == 0 ? 0 :
        Math.Min((double)EffectiveTestedCount / EffectiveDiscoveredCount * 100, 100);

    /// <summary>
    /// Gets total parameter coverage percentage.
    /// </summary>
    public double ParameterCoveragePercent
    {
        get
        {
            var totalParams = DiscoveredParameters.Values.Sum(p => p.Count);
            var testedParams = TestedParameters.Values.Sum(p => p.Count);
            return totalParams == 0 ? 0 : (double)testedParams / totalParams * 100;
        }
    }

    /// <summary>
    /// Records a discovered endpoint.
    /// </summary>
    public void AddDiscoveredEndpoint(string endpoint)
    {
        DiscoveredEndpoints.Add(NormalizeEndpoint(endpoint));
    }

    /// <summary>
    /// Records a tested endpoint.
    /// </summary>
    public void AddTestedEndpoint(string endpoint)
    {
        var normalized = NormalizeEndpoint(endpoint);
        DiscoveredEndpoints.Add(normalized);
        TestedEndpoints.Add(normalized);
    }

    /// <summary>
    /// Records discovered parameters for an endpoint.
    /// </summary>
    public void AddDiscoveredParameters(string endpoint, IEnumerable<string> parameters)
    {
        var normalized = NormalizeEndpoint(endpoint);
        if (!DiscoveredParameters.TryGetValue(normalized, out var set))
        {
            set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            DiscoveredParameters[normalized] = set;
        }
        foreach (var param in parameters)
        {
            set.Add(param);
        }
    }

    /// <summary>
    /// Records tested parameters for an endpoint.
    /// </summary>
    public void AddTestedParameter(string endpoint, string parameter)
    {
        var normalized = NormalizeEndpoint(endpoint);
        if (!TestedParameters.TryGetValue(normalized, out var set))
        {
            set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            TestedParameters[normalized] = set;
        }
        set.Add(parameter);
    }

    /// <summary>
    /// Records a test execution.
    /// </summary>
    public void RecordTest(string category)
    {
        if (!TestsByCategory.TryGetValue(category, out var count))
        {
            count = 0;
        }
        TestsByCategory[category] = count + 1;
    }

    /// <summary>
    /// Records a finding.
    /// </summary>
    public void RecordFinding(string category)
    {
        if (!FindingsByCategory.TryGetValue(category, out var count))
        {
            count = 0;
        }
        FindingsByCategory[category] = count + 1;
    }

    /// <summary>
    /// Gets a summary of coverage.
    /// </summary>
    public CoverageSummary GetSummary() => new()
    {
        TotalEndpoints = EffectiveDiscoveredCount,
        TestedEndpoints = EffectiveTestedCount,
        EndpointCoverage = EndpointCoveragePercent,
        TotalParameters = DiscoveredParameters.Values.Sum(p => p.Count),
        TestedParameters = TestedParameters.Values.Sum(p => p.Count),
        ParameterCoverage = ParameterCoveragePercent,
        TotalRequests = TotalRequests,
        TotalPagesAnalyzed = TotalPagesAnalyzed,
        TestsByCategory = new Dictionary<string, int>(TestsByCategory),
        FindingsByCategory = new Dictionary<string, int>(FindingsByCategory),
        DiscoveredEndpointsList = DiscoveredEndpoints.Order().ToList(),
        TestedEndpointsList = TestedEndpoints.Order().ToList()
    };

    private static string NormalizeEndpoint(string endpoint)
    {
        if (string.IsNullOrWhiteSpace(endpoint))
            return string.Empty;

        // Handle relative paths (e.g., /api/users)
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri))
        {
            // Strip query string and fragment from relative path
            var path = endpoint.Split('?')[0].Split('#')[0];
            return path.TrimEnd('/').ToLowerInvariant();
        }

        // Handle absolute URLs
        try
        {
            var builder = new UriBuilder(uri);
            builder.Query = string.Empty;
            builder.Fragment = string.Empty;
            return builder.Uri.AbsolutePath.TrimEnd('/').ToLowerInvariant();
        }
        catch
        {
            // Fallback for malformed URLs
            var path = endpoint.Split('?')[0].Split('#')[0];
            return path.TrimEnd('/').ToLowerInvariant();
        }
    }
}

/// <summary>
/// Summary of attack surface coverage.
/// </summary>
public sealed record CoverageSummary
{
    public int TotalEndpoints { get; init; }
    public int TestedEndpoints { get; init; }
    public double EndpointCoverage { get; init; }
    public int TotalParameters { get; init; }
    public int TestedParameters { get; init; }
    public double ParameterCoverage { get; init; }
    public int TotalRequests { get; init; }
    public int TotalPagesAnalyzed { get; init; }
    public Dictionary<string, int> TestsByCategory { get; init; } = new();
    public Dictionary<string, int> FindingsByCategory { get; init; } = new();
    public IReadOnlyList<string> DiscoveredEndpointsList { get; init; } = [];
    public IReadOnlyList<string> TestedEndpointsList { get; init; } = [];
}
