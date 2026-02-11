using WreckItRalph.Models;
using WreckItRalph.Services;

namespace WreckItRalph.Tests.Services;

public class FindingServiceTests
{
    [Fact]
    public void AddFinding_NewFinding_ReturnsTrue()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        var finding = CreateTestFinding("XSS in Search", Severity.High, "XSS");

        var result = service.AddFinding(finding);

        Assert.True(result);
        Assert.Single(service.GetAllFindings());
    }

    [Fact]
    public void AddFinding_DuplicateFinding_ReturnsFalse()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        var finding1 = CreateTestFinding("XSS in Search", Severity.High, "XSS");
        var finding2 = CreateTestFinding("XSS in Search", Severity.High, "XSS"); // Same dedup key

        service.AddFinding(finding1);
        var result = service.AddFinding(finding2);

        Assert.False(result);
        Assert.Single(service.GetAllFindings());
    }

    [Fact]
    public void AddFindings_MixedNewAndDuplicates_ReturnsCorrectCount()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        var findings = new[]
        {
            CreateTestFinding("Finding 1", Severity.High, "XSS", "https://example.com/page1"),
            CreateTestFinding("Finding 2", Severity.Medium, "SQLI", "https://example.com/page2"),
            CreateTestFinding("Finding 1 Dup", Severity.High, "XSS", "https://example.com/page1"), // Duplicate
            CreateTestFinding("Finding 3", Severity.Low, "INFO", "https://example.com/page3"),
        };

        var added = service.AddFindings(findings);

        Assert.Equal(3, added);
        Assert.Equal(3, service.GetAllFindings().Count);
    }

    [Fact]
    public void GetFindingsBySeverity_ReturnsCorrectFindings()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        service.AddFinding(CreateTestFinding("High 1", Severity.High, "XSS", "url1"));
        service.AddFinding(CreateTestFinding("High 2", Severity.High, "XSS", "url2"));
        service.AddFinding(CreateTestFinding("Medium 1", Severity.Medium, "SQLI", "url3"));
        service.AddFinding(CreateTestFinding("Low 1", Severity.Low, "INFO", "url4"));

        var highFindings = service.GetFindingsBySeverity(Severity.High);

        Assert.Equal(2, highFindings.Count);
        Assert.All(highFindings, f => Assert.Equal(Severity.High, f.Severity));
    }

    [Fact]
    public void GetFindingsByCategory_ReturnsCorrectFindings()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        service.AddFinding(CreateTestFinding("XSS 1", Severity.High, "XSS", "url1"));
        service.AddFinding(CreateTestFinding("XSS 2", Severity.Medium, "XSS", "url2"));
        service.AddFinding(CreateTestFinding("SQLI 1", Severity.Critical, "SQLI", "url3"));

        var xssFindings = service.GetFindingsByCategory("XSS");

        Assert.Equal(2, xssFindings.Count);
        Assert.All(xssFindings, f => Assert.Equal("XSS", f.Category));
    }

    [Fact]
    public void GetFindingCountsBySeverity_ReturnsCorrectCounts()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        service.AddFinding(CreateTestFinding("Critical 1", Severity.Critical, "A", "url1"));
        service.AddFinding(CreateTestFinding("High 1", Severity.High, "B", "url2"));
        service.AddFinding(CreateTestFinding("High 2", Severity.High, "C", "url3"));
        service.AddFinding(CreateTestFinding("Medium 1", Severity.Medium, "D", "url4"));

        var counts = service.GetFindingCountsBySeverity();

        Assert.Equal(1, counts[Severity.Critical]);
        Assert.Equal(2, counts[Severity.High]);
        Assert.Equal(1, counts[Severity.Medium]);
    }

    [Fact]
    public void GetHighestSeverity_ReturnsCorrectSeverity()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        service.AddFinding(CreateTestFinding("Low", Severity.Low, "A", "url1"));
        service.AddFinding(CreateTestFinding("Medium", Severity.Medium, "B", "url2"));
        service.AddFinding(CreateTestFinding("High", Severity.High, "C", "url3"));

        var highest = service.GetHighestSeverity();

        Assert.Equal(Severity.High, highest);
    }

    [Fact]
    public void GetHighestSeverity_NoFindings_ReturnsInfo()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        var highest = service.GetHighestSeverity();

        Assert.Equal(Severity.Info, highest);
    }

    [Fact]
    public void MarkVerified_UpdatesFinding()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));
        var finding = CreateTestFinding("Test", Severity.High, "XSS");
        service.AddFinding(finding);

        var updated = service.MarkVerified(finding.Id, true, "Confirmed via manual testing");

        Assert.NotNull(updated);
        Assert.True(updated.Verified);
        Assert.Equal("Confirmed via manual testing", updated.VerificationNotes);
    }

    [Fact]
    public void MarkVerified_NonexistentFinding_ReturnsNull()
    {
        var service = new FindingService(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));

        var updated = service.MarkVerified("nonexistent-id", true, "Notes");

        Assert.Null(updated);
    }

    private static Finding CreateTestFinding(string title, Severity severity, string category, string url = "https://example.com/test")
    {
        return new Finding
        {
            Title = title,
            Severity = severity,
            Category = category,
            Url = url,
            Description = "Test description",
            Evidence = "Test evidence"
        };
    }
}
