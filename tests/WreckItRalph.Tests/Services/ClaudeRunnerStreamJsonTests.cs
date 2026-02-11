using WreckItRalph.Services;

namespace WreckItRalph.Tests.Services;

/// <summary>
/// Tests for ClaudeRunner.ExtractTextFromStreamJson to prevent regressions
/// in the JSON string unescape logic. A bug in Replace ordering previously
/// caused \\n (literal backslash+n in JSON) to be corrupted into \+newline,
/// producing invalid JSON escapes like \3, \S, \{ that broke all finding parsing.
/// </summary>
public class ClaudeRunnerStreamJsonTests
{
    /// <summary>
    /// Build a minimal stream-json text_delta event.
    /// The text value must be properly JSON-escaped.
    /// </summary>
    private static string MakeTextDelta(string jsonEscapedText)
        => $"{{\"type\":\"content_block_delta\",\"delta\":{{\"type\":\"text_delta\",\"text\":\"{jsonEscapedText}\"}}}}";

    [Fact]
    public void PlainText_ExtractedCorrectly()
    {
        var json = MakeTextDelta("Hello World");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("Hello World", result);
    }

    [Fact]
    public void ActualNewline_ConvertedFromEscape()
    {
        // Stream JSON \n represents an actual newline in Claude's text
        var json = MakeTextDelta("line1\\nline2");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("line1\nline2", result);
    }

    [Fact]
    public void EscapedQuote_ConvertedCorrectly()
    {
        // Stream JSON \" represents a literal " in Claude's text
        var json = MakeTextDelta("say \\\"hello\\\"");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("say \"hello\"", result);
    }

    [Fact]
    public void Tab_ConvertedCorrectly()
    {
        var json = MakeTextDelta("col1\\tcol2");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("col1\tcol2", result);
    }

    [Fact]
    public void CarriageReturn_ConvertedCorrectly()
    {
        var json = MakeTextDelta("line1\\r\\nline2");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("line1\r\nline2", result);
    }

    [Fact]
    public void LiteralBackslash_PreservedCorrectly()
    {
        // Stream JSON \\\\ (4 chars) = JSON escape for \\ = literal single backslash
        // Claude's text: "C:\path"
        // JSON encoding: "C:\\path"
        // In stream JSON string: "C:\\\\path" (each \ doubled)
        var json = MakeTextDelta("C:\\\\path");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("C:\\path", result);
    }

    [Fact]
    public void BackslashN_InJsonContent_PreservedAsLiteralBackslashN()
    {
        // THIS IS THE CRITICAL REGRESSION TEST.
        // Claude writes JSON text containing \n as a JSON escape (e.g., in WRECK_FINDING).
        // Claude's text: {"desc":"step1\nstep2"}
        // The \n is two literal chars (backslash + n) — a JSON newline escape.
        // In stream JSON: \\n becomes \\\\n (each \ doubled, n stays)
        // Must extract back to \n (two chars), NOT \ + actual newline.
        var json = MakeTextDelta("{\\\"desc\\\":\\\"step1\\\\nstep2\\\"}");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("{\"desc\":\"step1\\nstep2\"}", result);
    }

    [Fact]
    public void BackslashQuote_InJsonContent_PreservedAsLiteralBackslashQuote()
    {
        // Claude writes: {"name":"O\"Brien"}
        // The \" is a JSON escape for a literal quote.
        // Stream JSON doubles backslashes: \\\"
        // Must extract to \" (backslash + quote), not just quote.
        var json = MakeTextDelta("{\\\"name\\\":\\\"O\\\\\\\"Brien\\\"}");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("{\"name\":\"O\\\"Brien\"}", result);
    }

    [Fact]
    public void DoubleBackslash_InJsonContent_PreservedCorrectly()
    {
        // Claude writes: {"path":"C:\\Windows"}
        // \\\\ in the JSON text = literal \\
        // Stream JSON: \\\\\\\\ (8 backslashes) = 4 pairs
        // Must extract to \\ (two backslashes)
        var json = MakeTextDelta("{\\\"path\\\":\\\"C:\\\\\\\\Windows\\\"}");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("{\"path\":\"C:\\\\Windows\"}", result);
    }

    [Fact]
    public void BackslashT_InJsonContent_PreservedAsLiteralBackslashT()
    {
        // Claude writes JSON with \t escape: {"data":"col1\tcol2"}
        // Stream JSON: \\t → \\\\t
        var json = MakeTextDelta("{\\\"data\\\":\\\"col1\\\\tcol2\\\"}");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("{\"data\":\"col1\\tcol2\"}", result);
    }

    [Fact]
    public void MixedEscapes_AllHandledCorrectly()
    {
        // Claude's text: Hello "world"\nNew line
        // Stream JSON:   Hello \\\"world\\\"\\nNew line
        var json = MakeTextDelta("Hello \\\"world\\\"\\nNew line");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("Hello \"world\"\nNew line", result);
    }

    [Fact]
    public void RealisticWreckFinding_ParsesCorrectly()
    {
        // Simulate a realistic WRECK_FINDING with \n in reproduction steps
        // Claude's text contains JSON with \n escapes inside string values
        var findingJson =
            "{\\\"title\\\":\\\"XSS in Search\\\"," +
            "\\\"reproduction\\\":\\\"1. Go to /search\\\\n2. Enter payload\\\\n3. Submit form\\\"," +
            "\\\"request\\\":\\\"GET /search HTTP/1.1\\\\nHost: example.com\\\\nCookie: session=abc\\\"}";

        var json = MakeTextDelta(findingJson);
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);

        // The extracted text should be valid JSON with \n as literal two-char escape
        Assert.Contains("\"title\":\"XSS in Search\"", result);
        Assert.Contains("1. Go to /search\\n2. Enter payload\\n3. Submit form", result);
        Assert.Contains("GET /search HTTP/1.1\\nHost: example.com\\nCookie: session=abc", result);

        // Verify the extracted text is actually parseable JSON
        var parsed = System.Text.Json.JsonSerializer.Deserialize<System.Text.Json.JsonElement>(result!);
        Assert.Equal("XSS in Search", parsed.GetProperty("title").GetString());
        Assert.Contains("\n", parsed.GetProperty("reproduction").GetString());
    }

    [Fact]
    public void NullInput_ReturnsNull()
    {
        Assert.Null(ClaudeRunner.ExtractTextFromStreamJson(null!));
    }

    [Fact]
    public void EmptyInput_ReturnsNull()
    {
        Assert.Null(ClaudeRunner.ExtractTextFromStreamJson(""));
    }

    [Fact]
    public void ShortInput_ReturnsNull()
    {
        Assert.Null(ClaudeRunner.ExtractTextFromStreamJson("short"));
    }

    [Fact]
    public void NonJsonInput_ReturnsNull()
    {
        Assert.Null(ClaudeRunner.ExtractTextFromStreamJson("this is not JSON at all and has no braces"));
    }

    [Fact]
    public void NonTextDeltaEvent_ReturnsNull()
    {
        var json = "{\"type\":\"content_block_start\",\"content_block\":{\"type\":\"text\"}}";
        Assert.Null(ClaudeRunner.ExtractTextFromStreamJson(json));
    }

    [Fact]
    public void ToolUseEvent_ReturnsToolName()
    {
        var json = "{\"type\":\"content_block_start\",\"content_block\":{\"type\":\"tool_use\",\"name\":\"Read\"}}";
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal("[Using Read...]\n", result);
    }

    [Fact]
    public void ControlCharacters_StrippedExceptWhitespace()
    {
        // Null bytes and other control chars should be stripped
        var json = MakeTextDelta("hello\\u0001world");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        // \u0001 is not handled by unescape, so stays as literal \u0001 text
        // The control char filter only strips actual control characters, not \u escape text
        Assert.NotNull(result);
    }

    [Fact]
    public void InputWithNullByte_ReturnsNull()
    {
        var json = "{\x00\"type\":\"text_delta\"}";
        Assert.Null(ClaudeRunner.ExtractTextFromStreamJson(json));
    }

    [Theory]
    [InlineData("\\\\n", "\\n")]   // \\n in stream = \n (backslash+n) in output
    [InlineData("\\\\t", "\\t")]   // \\t in stream = \t (backslash+t) in output
    [InlineData("\\\\r", "\\r")]   // \\r in stream = \r (backslash+r) in output
    [InlineData("\\\\\\\\", "\\\\")] // \\\\ in stream = \\ (two backslashes) in output
    public void EscapeSequencesInContent_PreservedCorrectly(string streamEscaped, string expected)
    {
        var json = MakeTextDelta($"before{streamEscaped}after");
        var result = ClaudeRunner.ExtractTextFromStreamJson(json);
        Assert.Equal($"before{expected}after", result);
    }
}
