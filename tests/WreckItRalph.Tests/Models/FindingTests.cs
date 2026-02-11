using WreckItRalph.Models;

namespace WreckItRalph.Tests.Models;

public class FindingTests
{
    [Fact]
    public void GetDeduplicationKey_SameValues_ReturnsSameKey()
    {
        var finding1 = new Finding
        {
            Url = "https://example.com/search",
            Parameter = "q",
            Category = "XSS",
            Payload = "<script>alert(1)</script>"
        };

        var finding2 = new Finding
        {
            Url = "https://example.com/search",
            Parameter = "q",
            Category = "XSS",
            Payload = "<script>alert(1)</script>"
        };

        Assert.Equal(finding1.GetDeduplicationKey(), finding2.GetDeduplicationKey());
    }

    [Fact]
    public void GetDeduplicationKey_DifferentUrl_ReturnsDifferentKey()
    {
        var finding1 = new Finding
        {
            Url = "https://example.com/page1",
            Parameter = "q",
            Category = "XSS",
            Payload = "<script>alert(1)</script>"
        };

        var finding2 = new Finding
        {
            Url = "https://example.com/page2",
            Parameter = "q",
            Category = "XSS",
            Payload = "<script>alert(1)</script>"
        };

        Assert.NotEqual(finding1.GetDeduplicationKey(), finding2.GetDeduplicationKey());
    }

    [Fact]
    public void GetDeduplicationKey_DifferentParameter_ReturnsDifferentKey()
    {
        var finding1 = new Finding
        {
            Url = "https://example.com/search",
            Parameter = "q",
            Category = "XSS",
            Payload = "<script>alert(1)</script>"
        };

        var finding2 = new Finding
        {
            Url = "https://example.com/search",
            Parameter = "query",
            Category = "XSS",
            Payload = "<script>alert(1)</script>"
        };

        Assert.NotEqual(finding1.GetDeduplicationKey(), finding2.GetDeduplicationKey());
    }

    [Fact]
    public void GetDeduplicationKey_DifferentCategory_ReturnsDifferentKey()
    {
        var finding1 = new Finding
        {
            Url = "https://example.com/search",
            Parameter = "q",
            Category = "XSS",
            Payload = "payload"
        };

        var finding2 = new Finding
        {
            Url = "https://example.com/search",
            Parameter = "q",
            Category = "SQLI",
            Payload = "payload"
        };

        Assert.NotEqual(finding1.GetDeduplicationKey(), finding2.GetDeduplicationKey());
    }

    [Fact]
    public void GetDeduplicationKey_NullParameter_HandlesCorrectly()
    {
        var finding1 = new Finding
        {
            Url = "https://example.com/page",
            Parameter = null,
            Category = "INFO",
            Payload = null
        };

        var finding2 = new Finding
        {
            Url = "https://example.com/page",
            Parameter = null,
            Category = "INFO",
            Payload = null
        };

        Assert.Equal(finding1.GetDeduplicationKey(), finding2.GetDeduplicationKey());
    }

    [Fact]
    public void Finding_DefaultValues_AreCorrect()
    {
        var finding = new Finding();

        Assert.NotEmpty(finding.Id);
        Assert.Equal(8, finding.Id.Length);
        Assert.Equal(string.Empty, finding.Title);
        Assert.Equal(Severity.Info, finding.Severity);
        Assert.Equal(1.0, finding.Confidence);
        Assert.False(finding.Verified);
    }
}
