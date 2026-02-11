using WreckItRalph.Models;

namespace WreckItRalph.Tests.Models;

public class AttackSurfaceCoverageTests
{
    [Fact]
    public void AddDiscoveredEndpoint_AddsEndpoint()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddDiscoveredEndpoint("https://example.com/api/users");

        Assert.Single(coverage.DiscoveredEndpoints);
    }

    [Fact]
    public void AddDiscoveredEndpoint_NormalizesUrl()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddDiscoveredEndpoint("https://example.com/API/Users?id=1");
        coverage.AddDiscoveredEndpoint("https://example.com/api/users?name=test");

        // Should be deduplicated after normalization (removes query string, lowercased)
        Assert.Single(coverage.DiscoveredEndpoints);
    }

    [Fact]
    public void AddTestedEndpoint_AddsToDiscoveredAndTested()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddTestedEndpoint("https://example.com/api/users");

        Assert.Single(coverage.DiscoveredEndpoints);
        Assert.Single(coverage.TestedEndpoints);
    }

    [Fact]
    public void EndpointCoveragePercent_CalculatesCorrectly()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddDiscoveredEndpoint("https://example.com/page1");
        coverage.AddDiscoveredEndpoint("https://example.com/page2");
        coverage.AddDiscoveredEndpoint("https://example.com/page3");
        coverage.AddDiscoveredEndpoint("https://example.com/page4");
        coverage.AddTestedEndpoint("https://example.com/page1");
        coverage.AddTestedEndpoint("https://example.com/page2");

        Assert.Equal(50.0, coverage.EndpointCoveragePercent);
    }

    [Fact]
    public void EndpointCoveragePercent_NoEndpoints_ReturnsZero()
    {
        var coverage = new AttackSurfaceCoverage();

        Assert.Equal(0, coverage.EndpointCoveragePercent);
    }

    [Fact]
    public void AddDiscoveredParameters_TracksPerEndpoint()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddDiscoveredParameters("https://example.com/search", new[] { "q", "page", "sort" });
        coverage.AddDiscoveredParameters("https://example.com/users", new[] { "id", "name" });

        // Keys are normalized to paths only
        Assert.Equal(3, coverage.DiscoveredParameters["/search"].Count);
        Assert.Equal(2, coverage.DiscoveredParameters["/users"].Count);
    }

    [Fact]
    public void AddTestedParameter_TracksPerEndpoint()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddDiscoveredParameters("https://example.com/search", new[] { "q", "page" });
        coverage.AddTestedParameter("https://example.com/search", "q");

        // Keys are normalized to paths only
        Assert.Single(coverage.TestedParameters["/search"]);
        Assert.Contains("q", coverage.TestedParameters["/search"]);
    }

    [Fact]
    public void ParameterCoveragePercent_CalculatesCorrectly()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddDiscoveredParameters("https://example.com/search", new[] { "q", "page", "sort", "filter" });
        coverage.AddTestedParameter("https://example.com/search", "q");
        coverage.AddTestedParameter("https://example.com/search", "page");

        Assert.Equal(50.0, coverage.ParameterCoveragePercent);
    }

    [Fact]
    public void RecordTest_TracksTestCount()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.RecordTest("XSS");
        coverage.RecordTest("XSS");
        coverage.RecordTest("SQLI");

        Assert.Equal(2, coverage.TestsByCategory["XSS"]);
        Assert.Equal(1, coverage.TestsByCategory["SQLI"]);
    }

    [Fact]
    public void RecordFinding_TracksFindingCount()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.RecordFinding("XSS");
        coverage.RecordFinding("XSS");
        coverage.RecordFinding("IDOR");

        Assert.Equal(2, coverage.FindingsByCategory["XSS"]);
        Assert.Equal(1, coverage.FindingsByCategory["IDOR"]);
    }

    [Fact]
    public void GetSummary_ReturnsCorrectValues()
    {
        var coverage = new AttackSurfaceCoverage();

        coverage.AddDiscoveredEndpoint("https://example.com/page1");
        coverage.AddDiscoveredEndpoint("https://example.com/page2");
        coverage.AddTestedEndpoint("https://example.com/page1");
        coverage.AddDiscoveredParameters("https://example.com/page1", new[] { "a", "b" });
        coverage.AddTestedParameter("https://example.com/page1", "a");
        coverage.TotalRequests = 100;
        coverage.TotalPagesAnalyzed = 50;

        var summary = coverage.GetSummary();

        Assert.Equal(2, summary.TotalEndpoints);
        Assert.Equal(1, summary.TestedEndpoints);
        Assert.Equal(50.0, summary.EndpointCoverage);
        Assert.Equal(2, summary.TotalParameters);
        Assert.Equal(1, summary.TestedParameters);
        Assert.Equal(50.0, summary.ParameterCoverage);
        Assert.Equal(100, summary.TotalRequests);
        Assert.Equal(50, summary.TotalPagesAnalyzed);
    }
}
