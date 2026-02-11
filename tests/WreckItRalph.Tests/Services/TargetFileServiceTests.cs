using WreckItRalph.Models;
using WreckItRalph.Services;

namespace WreckItRalph.Tests.Services;

public class TargetFileServiceTests
{
    private readonly TargetFileService _service = new();

    [Fact]
    public void ParseTargetContent_ValidContent_ParsesCorrectly()
    {
        var content = @"
# Security Testing Scope

## Target
- Name: Test Application
- Base URL: https://test.example.com
- Type: WebApplication

## Authentication
- Type: FormLogin
- Login URL: /login

## In-Scope
- https://test.example.com/*
- https://api.example.com/v1/*

## Out-of-Scope
- https://test.example.com/admin/*
- DELETE operations

## Testing Phases
- [ ] Reconnaissance
- [x] Authentication Testing
- [ ] Input Validation
";

        var target = _service.ParseTargetContent(content);

        Assert.NotNull(target);
        Assert.Equal("Test Application", target.Name);
        Assert.Equal("https://test.example.com", target.BaseUrl);
        Assert.Equal(TargetType.WebApplication, target.Type);
        Assert.NotNull(target.Authentication);
        Assert.Equal(AuthType.FormLogin, target.Authentication.Type);
        Assert.Equal("/login", target.Authentication.LoginUrl);
        Assert.Equal(2, target.InScope.Count);
        Assert.Contains("https://test.example.com/*", target.InScope);
        Assert.Equal(2, target.OutOfScope.Count);
        Assert.Contains("https://test.example.com/admin/*", target.OutOfScope);
    }

    [Fact]
    public void ParseTargetContent_TestingPhases_ParsesCompletionStatus()
    {
        var content = @"
## Target
- Name: Test
- Base URL: https://test.com

## Testing Phases
- [x] Reconnaissance
- [x] Authentication Testing
- [ ] Input Validation
- [ ] Access Control
";

        var target = _service.ParseTargetContent(content);

        Assert.NotNull(target);
        Assert.Equal(4, target.TestingPhases.Count);
        Assert.True(target.TestingPhases[0].Completed);
        Assert.True(target.TestingPhases[1].Completed);
        Assert.False(target.TestingPhases[2].Completed);
        Assert.False(target.TestingPhases[3].Completed);
    }

    [Fact]
    public void IsInScope_UrlInScope_ReturnsTrue()
    {
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string> { "https://example.com/**" },  // ** for recursive matching
            OutOfScope = new List<string>()
        };

        Assert.True(_service.IsInScope(target, "https://example.com/page"));
        Assert.True(_service.IsInScope(target, "https://example.com/api/users"));
    }

    [Fact]
    public void IsInScope_UrlOutOfScope_ReturnsFalse()
    {
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string> { "https://example.com/*" },
            OutOfScope = new List<string> { "https://example.com/admin/*" }
        };

        Assert.False(_service.IsInScope(target, "https://example.com/admin/users"));
        Assert.False(_service.IsInScope(target, "https://example.com/admin/settings"));
    }

    [Fact]
    public void IsInScope_UrlOutsideBaseUrl_ReturnsFalse()
    {
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string> { "https://example.com/*" },
            OutOfScope = new List<string>()
        };

        Assert.False(_service.IsInScope(target, "https://other.com/page"));
        Assert.False(_service.IsInScope(target, "https://malicious.com/attack"));
    }

    [Fact]
    public void IsInScope_WildcardPatterns_MatchCorrectly()
    {
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string> { "https://example.com/api/**" },
            OutOfScope = new List<string>()
        };

        Assert.True(_service.IsInScope(target, "https://example.com/api/v1/users"));
        Assert.True(_service.IsInScope(target, "https://example.com/api/v2/products/123"));
    }

    [Fact]
    public void IsInScope_NoInScopePatterns_UsesBaseUrl()
    {
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string>(),
            OutOfScope = new List<string>()
        };

        Assert.True(_service.IsInScope(target, "https://example.com/any/path"));
        Assert.False(_service.IsInScope(target, "https://other.com/path"));
    }

    [Fact]
    public void GetProgress_ReturnsCorrectCounts()
    {
        var tempFile = Path.GetTempFileName();
        try
        {
            File.WriteAllText(tempFile, @"
## Testing Phases
- [x] Phase 1
- [x] Phase 2
- [ ] Phase 3
- [ ] Phase 4
- [ ] Phase 5
");

            var progress = _service.GetProgress(tempFile);

            Assert.Equal(5, progress.Total);
            Assert.Equal(2, progress.Completed);
            Assert.Equal(3, progress.Pending);
            Assert.Equal(40.0, progress.Percentage);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public void ParseTargetContent_EmptyContent_ReturnsNull()
    {
        var target = _service.ParseTargetContent("");

        Assert.Null(target);
    }

    [Fact]
    public void ParseTargetContent_ApiType_ParsesCorrectly()
    {
        var content = @"
## Target
- Name: API Service
- Base URL: https://api.example.com
- Type: API
";

        var target = _service.ParseTargetContent(content);

        Assert.NotNull(target);
        Assert.Equal(TargetType.Api, target.Type);
    }
}
