using WreckItRalph.Models;
using WreckItRalph.Services;

namespace WreckItRalph.Tests.Services;

public class WreckStatusParserTests
{
    private readonly WreckStatusParser _parser = new();

    [Fact]
    public void ParseStatus_ValidBlock_ReturnsCorrectValues()
    {
        var output = """
Some output text...

{"type":"WRECK_STATUS","phase":"INPUT_VALIDATION","status":"IN_PROGRESS","newFindings":3,"highestSeverity":"HIGH","endpointsTested":15,"endpointsDiscovered":8,"exitSignal":false,"recommendation":"Continue testing search parameters"}

More output...
""";

        var status = _parser.ParseStatus(output);

        Assert.NotNull(status);
        Assert.Equal(TestingPhaseType.InputValidation, status.Phase);
        Assert.Equal("IN_PROGRESS", status.Status);
        Assert.Equal(3, status.NewFindingsThisLoop);
        Assert.Equal(Severity.High, status.HighestSeverity);
        Assert.Equal(15, status.EndpointsTested);
        Assert.Equal(8, status.EndpointsDiscovered);
        Assert.False(status.ExitSignal);
        Assert.Equal("Continue testing search parameters", status.Recommendation);
    }

    [Fact]
    public void ParseStatus_ExitSignalTrue_ParsesCorrectly()
    {
        var output = """
{"type":"WRECK_STATUS","phase":"COMPLETE","status":"COMPLETE","newFindings":0,"highestSeverity":"NONE","endpointsTested":50,"endpointsDiscovered":0,"exitSignal":true,"recommendation":"Testing complete"}
""";

        var status = _parser.ParseStatus(output);

        Assert.NotNull(status);
        Assert.Equal(TestingPhaseType.Complete, status.Phase);
        Assert.True(status.ExitSignal);
    }

    [Fact]
    public void ParseStatus_NoBlock_ReturnsNull()
    {
        var output = "Just some regular output without any status block";

        var status = _parser.ParseStatus(output);

        Assert.Null(status);
    }

    [Fact]
    public void ParseStatus_EmptyInput_ReturnsNull()
    {
        var status = _parser.ParseStatus("");
        Assert.Null(status);

        status = _parser.ParseStatus(null!);
        Assert.Null(status);
    }

    [Fact]
    public void ParseStatus_MultipleBlocks_ReturnsLastOne()
    {
        var output = """
{"type":"WRECK_STATUS","phase":"RECONNAISSANCE","status":"IN_PROGRESS","newFindings":1,"highestSeverity":"LOW","endpointsTested":5,"endpointsDiscovered":10,"exitSignal":false,"recommendation":"First recommendation"}

Some more work...

{"type":"WRECK_STATUS","phase":"AUTH_TESTING","status":"IN_PROGRESS","newFindings":2,"highestSeverity":"MEDIUM","endpointsTested":12,"endpointsDiscovered":3,"exitSignal":false,"recommendation":"Second recommendation"}
""";

        var status = _parser.ParseStatus(output);

        Assert.NotNull(status);
        Assert.Equal(TestingPhaseType.AuthTesting, status.Phase);
        Assert.Equal(2, status.NewFindingsThisLoop);
        Assert.Equal("Second recommendation", status.Recommendation);
    }

    [Fact]
    public void ParseStatus_MalformedJson_ReturnsNull()
    {
        var output = "Some output\n{this is not valid json at all\nMore output";

        var status = _parser.ParseStatus(output);

        Assert.Null(status);
    }

    [Fact]
    public void ParseStatus_JsonWithExtraFields_IgnoresThem()
    {
        var output = """
{"type":"WRECK_STATUS","phase":"RECONNAISSANCE","status":"IN_PROGRESS","newFindings":0,"highestSeverity":"NONE","endpointsTested":5,"endpointsDiscovered":10,"exitSignal":false,"recommendation":"Continue","extraField":"should be ignored","anotherExtra":42}
""";

        var status = _parser.ParseStatus(output);

        Assert.NotNull(status);
        Assert.Equal(TestingPhaseType.Reconnaissance, status.Phase);
        Assert.Equal("IN_PROGRESS", status.Status);
        Assert.Equal(10, status.EndpointsDiscovered);
    }

    [Fact]
    public void ParseStatus_SessionExpired_ParsesCorrectly()
    {
        var output = """
{"type":"WRECK_STATUS","phase":"INPUT_VALIDATION","status":"BLOCKED","newFindings":0,"highestSeverity":"NONE","endpointsTested":5,"endpointsDiscovered":3,"exitSignal":false,"sessionExpired":true,"recommendation":"Re-authenticate"}
""";

        var status = _parser.ParseStatus(output);

        Assert.NotNull(status);
        Assert.True(status.SessionExpired);
        Assert.Equal("BLOCKED", status.Status);
    }

    [Fact]
    public void ParseFindings_SingleFinding_ParsesCorrectly()
    {
        var output = """
{"type":"WRECK_FINDING","title":"Reflected XSS in Search","severity":"HIGH","category":"XSS","url":"https://example.com/search","parameter":"q","payload":"<script>alert(1)</script>","description":"User input reflected without encoding","evidence":"Response contains unescaped payload","reproduction":"1. Navigate to /search 2. Enter payload","recommendation":"HTML-encode output","cwe":"CWE-79","confidence":0.9}
""";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Single(findings);
        var finding = findings[0];
        Assert.Equal("Reflected XSS in Search", finding.Title);
        Assert.Equal(Severity.High, finding.Severity);
        Assert.Equal("XSS", finding.Category);
        Assert.Equal("https://example.com/search", finding.Url);
        Assert.Equal("q", finding.Parameter);
        Assert.Equal("<script>alert(1)</script>", finding.Payload);
        Assert.Equal("CWE-79", finding.Cwe);
        Assert.Equal(0.9, finding.Confidence);
        Assert.Equal(1, finding.DiscoveredInIteration);
    }

    [Fact]
    public void ParseFindings_MultipleFindings_ParsesAll()
    {
        var output = """
{"type":"WRECK_FINDING","title":"XSS Finding","severity":"HIGH","category":"XSS","url":"https://example.com/page1","description":"XSS vulnerability","evidence":"Evidence 1","reproduction":"Steps 1","recommendation":"Fix 1","confidence":0.9}

{"type":"WRECK_FINDING","title":"SQL Injection","severity":"CRITICAL","category":"SQLI","url":"https://example.com/page2","parameter":"id","description":"SQL injection vulnerability","evidence":"Evidence 2","reproduction":"Steps 2","recommendation":"Use parameterized queries","cwe":"CWE-89","confidence":0.95}
""";

        var findings = _parser.ParseFindings(output, 5);

        Assert.Equal(2, findings.Count);
        Assert.Equal("XSS Finding", findings[0].Title);
        Assert.Equal(Severity.High, findings[0].Severity);
        Assert.Equal("SQL Injection", findings[1].Title);
        Assert.Equal(Severity.Critical, findings[1].Severity);
        Assert.Equal(5, findings[0].DiscoveredInIteration);
        Assert.Equal(5, findings[1].DiscoveredInIteration);
    }

    [Fact]
    public void ParseFindings_NoFindings_ReturnsEmptyList()
    {
        var output = "Output without any findings";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Empty(findings);
    }

    [Fact]
    public void ParseFindings_FindingWithoutTitle_SkipsIt()
    {
        var output = """
{"type":"WRECK_FINDING","title":"","severity":"HIGH","category":"XSS","url":"https://example.com/page","description":"Missing title"}
""";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Empty(findings);
    }

    [Fact]
    public void ParseFindings_MalformedJson_SkipsIt()
    {
        // Only typed JSON with valid type field gets picked up; malformed lines are silently ignored
        // The valid finding should parse fine
        var output = "Some output\n" +
            "{not valid json\n" +
            "{\"type\":\"WRECK_FINDING\",\"title\":\"Valid Finding\",\"severity\":\"MEDIUM\",\"category\":\"CONFIG\",\"url\":\"https://example.com/config\",\"description\":\"Valid finding\"}\n";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Single(findings);
        Assert.Equal("Valid Finding", findings[0].Title);
    }

    [Fact]
    public void ParseFindings_JsonWithExtraFields_IgnoresThem()
    {
        var output = """
{"type":"WRECK_FINDING","title":"Finding With Extras","severity":"LOW","category":"INFO","url":"https://example.com","description":"Test","unknownField":"ignored","anotherExtra":true}
""";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Single(findings);
        Assert.Equal("Finding With Extras", findings[0].Title);
    }

    [Fact]
    public void ParseFindings_WithOwaspAndWstg_ParsesCorrectly()
    {
        var output = """
{"type":"WRECK_FINDING","title":"XSS in Profile","severity":"HIGH","category":"XSS","url":"https://example.com/profile","description":"Stored XSS","evidence":"Payload executed","reproduction":"Edit profile name","recommendation":"Encode output","cwe":"CWE-79","owasp":"A03:2021-Injection","wstg":"WSTG-INPV-02","confidence":0.85}
""";

        var findings = _parser.ParseFindings(output, 3);

        Assert.Single(findings);
        var finding = findings[0];
        Assert.Equal("CWE-79", finding.Cwe);
        Assert.Equal("A03:2021-Injection", finding.OwaspCategory);
        Assert.Equal("WSTG-INPV-02", finding.WstgId);
        Assert.Equal(0.85, finding.Confidence);
    }

    [Fact]
    public void ParseFindings_EmptyInput_ReturnsEmptyList()
    {
        Assert.Empty(_parser.ParseFindings("", 1));
        Assert.Empty(_parser.ParseFindings(null!, 1));
    }

    [Fact]
    public void ParseLearnedSkills_ValidBlock_ParsesCorrectly()
    {
        var output = """
{"type":"WRECK_LEARNED","skillName":"waf-bypass-technique","skillDescription":"WAF blocks inline scripts","skillContent":"Use event handlers instead of script tags"}
""";

        var skills = _parser.ParseLearnedSkills(output, 3);

        Assert.Single(skills);
        var skill = skills[0];
        Assert.Equal("waf-bypass-technique", skill.Name);
        Assert.Equal("WAF blocks inline scripts", skill.Description);
        Assert.Equal("Use event handlers instead of script tags", skill.Content);
        Assert.Equal("waf-bypass", skill.Category);
        Assert.Equal(3, skill.LearnedAt);
    }

    [Fact]
    public void ParseLearnedSkills_NoBlock_ReturnsEmpty()
    {
        var output = "No learned skill here";
        Assert.Empty(_parser.ParseLearnedSkills(output, 1));
    }

    [Fact]
    public void ParseLearnedSkills_MalformedJson_ReturnsEmpty()
    {
        var output = "{not valid json";

        Assert.Empty(_parser.ParseLearnedSkills(output, 1));
    }

    [Fact]
    public void ParseLearnedSkills_EmptySkillName_ReturnsEmpty()
    {
        var output = """
{"type":"WRECK_LEARNED","skillName":"","skillDescription":"Some description","skillContent":"Some content"}
""";

        Assert.Empty(_parser.ParseLearnedSkills(output, 1));
    }

    [Fact]
    public void ParseLearnedSkills_MultipleBlocks_ParsesAll()
    {
        var output = """
{"type":"WRECK_LEARNED","skillName":"waf-bypass-technique","skillDescription":"WAF blocks inline scripts","skillContent":"Use event handlers instead of script tags"}

Some other output...

{"type":"WRECK_LEARNED","skillName":"api-auth-pattern","skillDescription":"API uses JWT with short expiry","skillContent":"Tokens expire after 15 minutes, need to re-auth frequently"}

{"type":"WRECK_LEARNED","skillName":"rate-limit-behavior","skillDescription":"Rate limit returns 429 after 100 requests","skillContent":"Server returns 429 Too Many Requests with Retry-After header"}
""";

        var skills = _parser.ParseLearnedSkills(output, 5);

        Assert.Equal(3, skills.Count);
        Assert.Equal("waf-bypass-technique", skills[0].Name);
        Assert.Equal("api-auth-pattern", skills[1].Name);
        Assert.Equal("rate-limit-behavior", skills[2].Name);
        Assert.All(skills, s => Assert.Equal(5, s.LearnedAt));
    }

    [Fact]
    public void ParseStatus_MultiLineJson_StillParses()
    {
        // Typed JSON split across multiple lines (streaming flush)
        var output = "{\"type\":\"WRECK_STATUS\",\"phase\":\"RECONNAISSANCE\",\"status\":\"IN_PROGRESS\",\"newFindings\":2,\"highestSeverity\":\r\n" +
            "\"HIGH\",\"endpointsTested\":10,\"endpointsDiscovered\":25,\"exitSignal\":false,\"recommendation\":\r\n" +
            "\"Continue with authentication testing\"}\r\n";

        var status = _parser.ParseStatus(output);

        Assert.NotNull(status);
        Assert.Equal(TestingPhaseType.Reconnaissance, status.Phase);
        Assert.Equal("IN_PROGRESS", status.Status);
        Assert.Equal(2, status.NewFindingsThisLoop);
        Assert.Equal("Continue with authentication testing", status.Recommendation);
    }

    [Fact]
    public void ParseFindings_MultiLineJson_StillParses()
    {
        // Typed JSON split across multiple lines (streaming flush)
        var output = "{\"type\":\"WRECK_FINDING\",\"title\":\"Missing Security Headers\",\"severity\":\"MEDIUM\",\"category\":\"CONFIG\",\"url\":\r\n" +
            "\"https://example.com\",\"description\":\"Several security headers are missing including CSP\r\n" +
            " and HSTS\",\"evidence\":\"X-Frame-Options missing\",\"reproduction\":\"Check response headers\",\r\n" +
            "\"recommendation\":\"Add security headers\",\"confidence\":0.95}\r\n";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Single(findings);
        Assert.Equal("Missing Security Headers", findings[0].Title);
        Assert.Equal(Severity.Medium, findings[0].Severity);
    }

    [Fact]
    public void ParseLearnedSkills_MultiLineJson_StillParses()
    {
        var output = "{\"type\":\"WRECK_LEARNED\",\"skillName\":\"waf bypass\",\"skillDescription\":\"The WAF blocks\r\n" +
            " inline event handlers\",\"skillContent\":\"Use data URIs instead\"}\r\n";

        var skills = _parser.ParseLearnedSkills(output, 2);

        Assert.Single(skills);
        Assert.Equal("waf-bypass", skills[0].Name);
    }

    // ===========================================
    // Typed JSON specific tests
    // ===========================================

    [Fact]
    public void ParseStatus_TypedJsonEmbeddedInProse_ParsesCorrectly()
    {
        // Typed JSON on its own line surrounded by prose
        var output = """
I have completed the reconnaissance phase. Here are my findings:

I tested 15 endpoints and discovered 8 unique route patterns.

{"type":"WRECK_STATUS","phase":"RECONNAISSANCE","status":"COMPLETE","newFindings":2,"highestSeverity":"MEDIUM","endpointsTested":15,"endpointsDiscovered":8,"exitSignal":false,"recommendation":"Move to auth testing"}

That concludes my analysis.
""";

        var status = _parser.ParseStatus(output);

        Assert.NotNull(status);
        Assert.Equal(TestingPhaseType.Reconnaissance, status.Phase);
        Assert.Equal("COMPLETE", status.Status);
    }

    [Fact]
    public void ParseStatus_JsonWithoutTypeField_IsIgnored()
    {
        // A JSON object without a "type" field should be ignored
        var output = """
{"phase":"RECONNAISSANCE","status":"IN_PROGRESS","newFindings":0,"highestSeverity":"NONE","endpointsTested":5,"endpointsDiscovered":10,"exitSignal":false,"recommendation":"Continue"}
""";

        var status = _parser.ParseStatus(output);

        Assert.Null(status);
    }

    [Fact]
    public void ParseStatus_JsonWithWrongType_IsIgnored()
    {
        // A JSON object with type "WRECK_FINDING" should not be picked up as status
        var output = """
{"type":"WRECK_FINDING","title":"XSS","severity":"HIGH","category":"XSS","url":"https://example.com"}
""";

        var status = _parser.ParseStatus(output);

        Assert.Null(status);
    }

    [Fact]
    public void ParseFindings_ProseContainingWreckFinding_DoesNotCorrupt()
    {
        // Prose mentioning "WRECK_FINDING" mid-sentence should NOT be treated as a block
        var output = """
Now let me output all the WRECK_FINDING blocks for the vulnerabilities discovered:

{"type":"WRECK_FINDING","title":"XSS in Search","severity":"HIGH","category":"XSS","url":"https://example.com/search"}

{"type":"WRECK_FINDING","title":"SQL Injection","severity":"CRITICAL","category":"SQLI","url":"https://example.com/api"}
""";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Equal(2, findings.Count);
        Assert.Equal("XSS in Search", findings[0].Title);
        Assert.Equal("SQL Injection", findings[1].Title);
    }

    [Fact]
    public void ParseFindings_MixedTypedAndUntypedJson_OnlyParsesTyped()
    {
        // JSON without type field should be ignored even if it looks like a finding
        var output = """
{"title":"Untyped Finding","severity":"HIGH","category":"XSS","url":"https://example.com"}

{"type":"WRECK_FINDING","title":"Typed Finding","severity":"HIGH","category":"XSS","url":"https://example.com/real"}
""";

        var findings = _parser.ParseFindings(output, 1);

        Assert.Single(findings);
        Assert.Equal("Typed Finding", findings[0].Title);
    }

}
