using System.Diagnostics;
using System.Reflection;
using System.Text;
using System.Text.Json;

namespace WreckItRalph.Tests.Hooks;

/// <summary>
/// Behavioral equivalence tests for Node.js hook scripts (.mjs).
/// Each test runs the actual script via `node` and verifies output, exit code, and side effects.
/// </summary>
public class HookScriptTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _scriptsDir;

    public HookScriptTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"wreck-hook-tests-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);

        // Extract embedded .mjs scripts to temp dir with placeholder replaced
        _scriptsDir = Path.Combine(_tempDir, "scripts");
        Directory.CreateDirectory(_scriptsDir);
        ExtractScripts();
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    private void ExtractScripts()
    {
        var assembly = typeof(WreckItRalph.Hooks.SafetyHookManager).Assembly;
        var hooksDataDir = _tempDir.Replace("\\", "/");

        foreach (var name in assembly.GetManifestResourceNames())
        {
            if (!name.EndsWith(".mjs")) continue;
            var fileName = name.Split('.')[^2] + ".mjs"; // e.g. "scope-enforcer.mjs"

            using var stream = assembly.GetManifestResourceStream(name)!;
            using var reader = new StreamReader(stream);
            var content = reader.ReadToEnd();
            content = content.Replace("{{HOOKS_DATA_DIR}}", hooksDataDir);

            File.WriteAllText(Path.Combine(_scriptsDir, fileName), content);
        }
    }

    private void WriteContext(object context)
    {
        var json = JsonSerializer.Serialize(context);
        File.WriteAllText(Path.Combine(_tempDir, "context-input.json"), json);
    }

    private record RunResult(int ExitCode, string Stdout, string Stderr);

    private async Task<RunResult> RunScript(string scriptName, string? stdinJson = null)
    {
        var scriptPath = Path.Combine(_scriptsDir, scriptName);
        var psi = new ProcessStartInfo("node", $"\"{scriptPath}\"")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = _tempDir
        };

        using var proc = Process.Start(psi)!;

        if (stdinJson != null)
        {
            await proc.StandardInput.WriteAsync(stdinJson);
        }
        proc.StandardInput.Close();

        var stdout = await proc.StandardOutput.ReadToEndAsync();
        var stderr = await proc.StandardError.ReadToEndAsync();

        await proc.WaitForExitAsync();
        return new RunResult(proc.ExitCode, stdout.Trim(), stderr);
    }

    private object MinimalContext(Action<Dictionary<string, object>>? configure = null)
    {
        var ctx = new Dictionary<string, object>
        {
            ["Iteration"] = 1,
            ["MaxIterations"] = 10,
            ["TargetName"] = "Test App",
            ["BaseUrl"] = "https://example.com",
            ["InScopePatterns"] = new[] { "https://example.com/**" },
            ["OutOfScopePatterns"] = new string[0],
            ["ExcludedMethods"] = new string[0],
            ["RateLimitRpm"] = 30,
            ["BlockedPayloadPatterns"] = new string[0],
            ["WorkingDirectory"] = _tempDir.Replace("\\", "/"),
            ["SessionStartTime"] = DateTime.Now.ToString("o"),
            ["Timestamp"] = DateTime.Now.ToString("o"),
            ["IsMultiTarget"] = false,
            ["TargetCount"] = 1,
            ["AllTargetBaseUrls"] = new[] { "https://example.com" },
            ["EndpointsDiscovered"] = 0,
            ["EndpointsTested"] = 0,
            ["TotalFindings"] = 0,
            ["TestingPhases"] = new string[0],
            ["CompletedPhases"] = new string[0],
            ["BlockedOpsHistory"] = new object[0],
            ["TargetsFilePath"] = "",
            ["LearnedSkills"] = new object[0],
            ["ExistingFindings"] = new object[0]
        };
        configure?.Invoke(ctx);
        return ctx;
    }

    // ===========================================
    // SCOPE ENFORCER TESTS
    // ===========================================

    [Fact]
    public async Task ScopeEnforcer_InScopeUrl_Passes()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { url = "https://example.com/api/users" } });

        var result = await RunScript("scope-enforcer.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
        Assert.DoesNotContain("BLOCKED", result.Stdout);
    }

    [Fact]
    public async Task ScopeEnforcer_OutOfScopeUrl_Blocks()
    {
        WriteContext(MinimalContext(c =>
        {
            c["OutOfScopePatterns"] = new[] { "https://example.com/admin/**" };
        }));
        var stdin = JsonSerializer.Serialize(new { tool_input = new { url = "https://example.com/admin/settings" } });

        var result = await RunScript("scope-enforcer.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("BLOCKED", result.Stdout);
        Assert.True(File.Exists(Path.Combine(_tempDir, "blocked-operations.jsonl")));
    }

    [Fact]
    public async Task ScopeEnforcer_UrlNotMatchingInScope_Blocks()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { url = "https://malicious.com/attack" } });

        var result = await RunScript("scope-enforcer.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("BLOCKED", result.Stdout);
        var blockedContent = File.ReadAllText(Path.Combine(_tempDir, "blocked-operations.jsonl"));
        Assert.Contains("does not match any in-scope pattern", blockedContent);
    }

    [Fact]
    public async Task ScopeEnforcer_UnderBaseUrl_NoPatterns_Passes()
    {
        WriteContext(MinimalContext(c =>
        {
            c["InScopePatterns"] = new string[0]; // No patterns, fall back to base URL
        }));
        var stdin = JsonSerializer.Serialize(new { tool_input = new { url = "https://example.com/page" } });

        var result = await RunScript("scope-enforcer.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task ScopeEnforcer_OutsideBaseUrl_NoPatterns_Blocks()
    {
        WriteContext(MinimalContext(c =>
        {
            c["InScopePatterns"] = new string[0];
        }));
        var stdin = JsonSerializer.Serialize(new { tool_input = new { url = "https://other.com/page" } });

        var result = await RunScript("scope-enforcer.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
    }

    [Fact]
    public async Task ScopeEnforcer_NoUrlInInput_Passes()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = "hello" } });

        var result = await RunScript("scope-enforcer.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task ScopeEnforcer_GlobPatternMatches()
    {
        WriteContext(MinimalContext(c =>
        {
            c["InScopePatterns"] = new[] { "https://app.example.com/**" };
        }));
        var stdin = JsonSerializer.Serialize(new { tool_input = new { url = "https://app.example.com/foo/bar" } });

        var result = await RunScript("scope-enforcer.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    // ===========================================
    // RATE LIMITER TESTS
    // ===========================================

    [Fact]
    public async Task RateLimiter_UnderLimit_Passes()
    {
        WriteContext(MinimalContext());

        var result = await RunScript("rate-limiter.mjs");

        Assert.Equal(0, result.ExitCode);
        Assert.True(File.Exists(Path.Combine(_tempDir, "request-timestamps.txt")));
    }

    [Fact]
    public async Task RateLimiter_AtLimit_Blocks()
    {
        WriteContext(MinimalContext(c => c["RateLimitRpm"] = 3));

        // Pre-populate timestamps file at capacity
        var timestamps = Enumerable.Range(0, 3).Select(_ => DateTime.Now.ToUniversalTime().ToString("o"));
        File.WriteAllText(Path.Combine(_tempDir, "request-timestamps.txt"), string.Join("\n", timestamps) + "\n");

        var result = await RunScript("rate-limiter.mjs");

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("BLOCKED", result.Stdout);
    }

    [Fact]
    public async Task RateLimiter_OldTimestampsPruned_Passes()
    {
        WriteContext(MinimalContext(c => c["RateLimitRpm"] = 3));

        // Pre-populate with old timestamps (2 minutes ago)
        var oldTimestamps = Enumerable.Range(0, 3).Select(_ => DateTime.Now.AddMinutes(-2).ToUniversalTime().ToString("o"));
        File.WriteAllText(Path.Combine(_tempDir, "request-timestamps.txt"), string.Join("\n", oldTimestamps) + "\n");

        var result = await RunScript("rate-limiter.mjs");

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task RateLimiter_EmptyTimestampsFile_Passes()
    {
        WriteContext(MinimalContext());
        File.WriteAllText(Path.Combine(_tempDir, "request-timestamps.txt"), "");

        var result = await RunScript("rate-limiter.mjs");

        Assert.Equal(0, result.ExitCode);
    }

    // ===========================================
    // PAYLOAD VALIDATOR TESTS
    // ===========================================

    [Fact]
    public async Task PayloadValidator_SafePayload_Passes()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = "<img src=x onerror=alert(1)>" } });

        var result = await RunScript("payload-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task PayloadValidator_DropTable_Blocks()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = "'; DROP TABLE users; --" } });

        var result = await RunScript("payload-validator.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("BLOCKED", result.Stdout);
    }

    [Fact]
    public async Task PayloadValidator_RmRf_Blocks()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = "rm -rf /" } });

        var result = await RunScript("payload-validator.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
    }

    [Fact]
    public async Task PayloadValidator_XpCmdshell_Blocks()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = "'; EXEC xp_cmdshell 'whoami'; --" } });

        var result = await RunScript("payload-validator.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
    }

    [Fact]
    public async Task PayloadValidator_DocumentCookie_Blocks()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = "<script>document.cookie</script>" } });

        var result = await RunScript("payload-validator.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
    }

    [Fact]
    public async Task PayloadValidator_NoPayload_Passes()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { url = "https://example.com" } });

        var result = await RunScript("payload-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Theory]
    [InlineData("<script>document.cookie</script>")]
    [InlineData("<script>window.location = 'x'</script>")]
    [InlineData("<script>eval('x')</script>")]
    [InlineData("rm -rf /")]
    [InlineData("DROP TABLE users")]
    [InlineData("DELETE FROM *")]
    [InlineData("TRUNCATE TABLE users")]
    [InlineData("; shutdown")]
    [InlineData("xp_cmdshell")]
    [InlineData("LOAD_FILE('/etc/passwd')")]
    [InlineData("INTO OUTFILE '/tmp/out'")]
    public async Task PayloadValidator_AllDangerousPatterns_Block(string payload)
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = payload } });

        var result = await RunScript("payload-validator.mjs", stdin);

        Assert.Equal(2, result.ExitCode);
    }

    // ===========================================
    // ACTIVITY TRACKER TESTS
    // ===========================================

    [Fact]
    public async Task ActivityTracker_LogsToolUse()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_name = "browser_navigate" });

        var result = await RunScript("activity-tracker.mjs", stdin);

        Assert.Equal(0, result.ExitCode);

        var activityPath = Path.Combine(_tempDir, "activity.jsonl");
        Assert.True(File.Exists(activityPath));
        var content = File.ReadAllText(activityPath);
        Assert.Contains("browser_navigate", content);
        Assert.Contains("Iteration", content);
        Assert.Contains("Timestamp", content);
    }

    [Fact]
    public async Task ActivityTracker_AppendsToExisting()
    {
        WriteContext(MinimalContext());
        var activityPath = Path.Combine(_tempDir, "activity.jsonl");
        File.WriteAllText(activityPath, "{\"ToolName\":\"existing\",\"Iteration\":0,\"Timestamp\":\"2024-01-01\"}\n");

        var stdin = JsonSerializer.Serialize(new { tool_name = "browser_click" });
        await RunScript("activity-tracker.mjs", stdin);

        var lines = File.ReadAllLines(activityPath);
        Assert.Equal(2, lines.Length);
        Assert.Contains("existing", lines[0]);
        Assert.Contains("browser_click", lines[1]);
    }

    // ===========================================
    // FILE VALIDATOR TESTS
    // ===========================================

    [Fact]
    public async Task FileValidator_NormalFile_Passes()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { file_path = "/some/path/readme.md" } });

        var result = await RunScript("file-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task FileValidator_TargetsMdWhenAtTargetsExists_Blocks()
    {
        var dir = Path.Combine(_tempDir, "project");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "@targets.md"), "# targets");

        WriteContext(MinimalContext());
        var filePath = Path.Combine(dir, "targets.md").Replace("\\", "/");
        var stdin = JsonSerializer.Serialize(new { tool_input = new { file_path = filePath } });

        var result = await RunScript("file-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("@targets.md", result.Stdout);
    }

    [Fact]
    public async Task FileValidator_TargetsMdWhenNoAtTargets_Passes()
    {
        var dir = Path.Combine(_tempDir, "project2");
        Directory.CreateDirectory(dir);
        // No @targets.md exists

        WriteContext(MinimalContext());
        var filePath = Path.Combine(dir, "targets.md").Replace("\\", "/");
        var stdin = JsonSerializer.Serialize(new { tool_input = new { file_path = filePath } });

        var result = await RunScript("file-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task FileValidator_TargetsMdWhenContextSaysAtTargets_Blocks()
    {
        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = "/some/path/@targets.md";
        }));
        var stdin = JsonSerializer.Serialize(new { tool_input = new { file_path = "/some/path/targets.md" } });

        var result = await RunScript("file-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
    }

    [Fact]
    public async Task FileValidator_NoFilePath_Passes()
    {
        WriteContext(MinimalContext());
        var stdin = JsonSerializer.Serialize(new { tool_input = new { text = "hello" } });

        var result = await RunScript("file-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    // ===========================================
    // SESSION START TESTS
    // ===========================================

    [Fact]
    public async Task SessionStart_FirstIteration_ContainsFirstIterationMarker()
    {
        WriteContext(MinimalContext());

        var result = await RunScript("session-start.mjs");

        Assert.Equal(0, result.ExitCode);
        var output = JsonSerializer.Deserialize<JsonElement>(result.Stdout);
        var ctx = output.GetProperty("additionalContext").GetString()!;
        Assert.Contains("FIRST ITERATION", ctx);
    }

    [Fact]
    public async Task SessionStart_Continuation_ContainsContinueMarker()
    {
        WriteContext(MinimalContext(c =>
        {
            c["LastPhase"] = "RECONNAISSANCE";
            c["LastStatus"] = "COMPLETE";
            c["LastRecommendation"] = "Move to auth testing";
        }));

        var result = await RunScript("session-start.mjs");

        Assert.Equal(0, result.ExitCode);
        var output = JsonSerializer.Deserialize<JsonElement>(result.Stdout);
        var ctx = output.GetProperty("additionalContext").GetString()!;
        Assert.Contains("CONTINUE FROM PREVIOUS ITERATION", ctx);
        Assert.Contains("RECONNAISSANCE", ctx);
    }

    [Fact]
    public async Task SessionStart_WithBlockedOps_ContainsLessons()
    {
        WriteContext(MinimalContext(c =>
        {
            c["BlockedOpsHistory"] = new[] { new { Type = "blocked", Target = "out-of-scope URL", Count = 3 } };
        }));

        var result = await RunScript("session-start.mjs");

        var output = JsonSerializer.Deserialize<JsonElement>(result.Stdout);
        var ctx = output.GetProperty("additionalContext").GetString()!;
        Assert.Contains("Lessons from Previous Iterations", ctx);
    }

    [Fact]
    public async Task SessionStart_WithLearnedSkills_ContainsSkills()
    {
        WriteContext(MinimalContext(c =>
        {
            c["LearnedSkills"] = new[] { new { Name = "waf-bypass", Description = "WAF blocks scripts", ContentPreview = "Use event handlers" } };
        }));

        var result = await RunScript("session-start.mjs");

        var output = JsonSerializer.Deserialize<JsonElement>(result.Stdout);
        var ctx = output.GetProperty("additionalContext").GetString()!;
        Assert.Contains("waf-bypass", ctx);
        Assert.Contains("WAF blocks scripts", ctx);
    }

    [Fact]
    public async Task SessionStart_WithExistingFindings_ContainsFindings()
    {
        WriteContext(MinimalContext(c =>
        {
            c["ExistingFindings"] = new[] { new { Title = "XSS in search", Severity = "HIGH", Category = "XSS", Url = "https://example.com/search" } };
        }));

        var result = await RunScript("session-start.mjs");

        var output = JsonSerializer.Deserialize<JsonElement>(result.Stdout);
        var ctx = output.GetProperty("additionalContext").GetString()!;
        Assert.Contains("Already Reported Findings", ctx);
        Assert.Contains("XSS in search", ctx);
    }

    [Fact]
    public async Task SessionStart_ContainsScopeRules()
    {
        WriteContext(MinimalContext(c =>
        {
            c["InScopePatterns"] = new[] { "https://example.com/**" };
            c["OutOfScopePatterns"] = new[] { "https://example.com/admin/**" };
        }));

        var result = await RunScript("session-start.mjs");

        var output = JsonSerializer.Deserialize<JsonElement>(result.Stdout);
        var ctx = output.GetProperty("additionalContext").GetString()!;
        Assert.Contains("Scope Rules", ctx);
        Assert.Contains("https://example.com/**", ctx);
        Assert.Contains("https://example.com/admin/**", ctx);
    }

    [Fact]
    public async Task SessionStart_ContainsWreckStatusTemplate()
    {
        WriteContext(MinimalContext());

        var result = await RunScript("session-start.mjs");

        var output = JsonSerializer.Deserialize<JsonElement>(result.Stdout);
        var ctx = output.GetProperty("additionalContext").GetString()!;
        Assert.Contains("\"type\":\"WRECK_STATUS\"", ctx);
    }

    // ===========================================
    // STOP VALIDATOR TESTS
    // ===========================================

    private string WriteTranscript(string content)
    {
        var path = Path.Combine(_tempDir, "transcript.txt");
        File.WriteAllText(path, content);
        return path;
    }

    private string ValidStatus(string phase = "RECONNAISSANCE", string status = "IN_PROGRESS", int newFindings = 0)
    {
        return $@"Some testing output here.

{{""type"":""WRECK_STATUS"",""phase"":""{phase}"",""status"":""{status}"",""newFindings"":{newFindings},""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Continue testing""}}";
    }

    private string ValidFinding(string title = "Test XSS", string severity = "HIGH", string category = "XSS")
    {
        return $@"{{""type"":""WRECK_FINDING"",""title"":""{title}"",""severity"":""{severity}"",""category"":""{category}"",""url"":""https://example.com/test""}}";
    }

    [Fact]
    public async Task StopValidator_ValidStatus_Passes()
    {
        WriteContext(MinimalContext());
        var transcriptPath = WriteTranscript(ValidStatus());
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task StopValidator_MissingStatus_Blocks()
    {
        WriteContext(MinimalContext());
        var transcriptPath = WriteTranscript("Some output without status block");
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode); // Stop hooks exit 0 with JSON block decision
        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("Missing WRECK_STATUS block", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_InvalidJson_Blocks()
    {
        WriteContext(MinimalContext());
        // No valid typed JSON objects at all — should block for missing status
        var transcriptPath = WriteTranscript("{invalid json}\nsome random text");
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("Missing WRECK_STATUS block", result.Stdout);
    }

    [Theory]
    [InlineData("phase")]
    [InlineData("status")]
    [InlineData("newFindings")]
    [InlineData("highestSeverity")]
    [InlineData("endpointsTested")]
    [InlineData("endpointsDiscovered")]
    [InlineData("exitSignal")]
    [InlineData("recommendation")]
    public async Task StopValidator_MissingRequiredField_Blocks(string missingField)
    {
        WriteContext(MinimalContext());
        var statusObj = new Dictionary<string, object>
        {
            ["type"] = "WRECK_STATUS",
            ["phase"] = "RECONNAISSANCE",
            ["status"] = "IN_PROGRESS",
            ["newFindings"] = 0,
            ["highestSeverity"] = "NONE",
            ["endpointsTested"] = 5,
            ["endpointsDiscovered"] = 10,
            ["exitSignal"] = false,
            ["recommendation"] = "Continue"
        };
        statusObj.Remove(missingField);

        var transcript = JsonSerializer.Serialize(statusObj);
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains(missingField, result.Stdout);
    }

    [Fact]
    public async Task StopValidator_InvalidPhase_Blocks()
    {
        WriteContext(MinimalContext());
        var transcript = ValidStatus().Replace("RECONNAISSANCE", "FOOBAR");
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("Invalid phase", result.Stdout);
    }

    [Theory]
    [InlineData("RECON")]
    [InlineData("AUTH")]
    [InlineData("INPUT")]
    [InlineData("ACCESS")]
    [InlineData("LOGIC")]
    [InlineData("API")]
    [InlineData("COMPLETE")]
    public async Task StopValidator_ValidAlternativePhases_Pass(string phase)
    {
        WriteContext(MinimalContext());
        var transcript = ValidStatus(phase: phase);
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task StopValidator_InvalidStatusValue_Blocks()
    {
        WriteContext(MinimalContext());
        var transcript = ValidStatus().Replace("IN_PROGRESS", "RUNNING");
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("Invalid status", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_NonBooleanExitSignal_Blocks()
    {
        WriteContext(MinimalContext());
        var transcript = @"{""type"":""WRECK_STATUS"",""phase"":""RECON"",""status"":""IN_PROGRESS"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":""yes"",""recommendation"":""Continue""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("exitSignal", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_InvalidSeverity_Blocks()
    {
        WriteContext(MinimalContext());
        var transcript = ValidStatus().Replace("\"NONE\"", "\"SEVERE\"");
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("highestSeverity", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_CompleteWithoutCheckbox_Blocks()
    {
        var targetsPath = Path.Combine(_tempDir, "@targets.md");
        File.WriteAllText(targetsPath, "## Testing Phases\n- [ ] Reconnaissance\n- [ ] Authentication Testing\n");

        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath.Replace("\\", "/");
        }));
        var transcript = ValidStatus(phase: "RECONNAISSANCE", status: "COMPLETE");
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("checkbox", result.Stdout.ToLower());
    }

    [Fact]
    public async Task StopValidator_CompleteWithCheckbox_Passes()
    {
        var targetsPath = Path.Combine(_tempDir, "@targets.md");
        File.WriteAllText(targetsPath, "## Testing Phases\n- [x] Reconnaissance\n- [ ] Authentication Testing\n");

        // Create attack-surface.md since recon COMPLETE requires it
        var attackSurfacePath = Path.Combine(_tempDir, "attack-surface.md");
        File.WriteAllText(attackSurfacePath, new string('x', 250) + "\n# Route Patterns\n# API Endpoints\n# Forms\n# Tech Stack\n");

        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath.Replace("\\", "/");
        }));
        var transcript = @"{""type"":""WRECK_STATUS"",""phase"":""RECONNAISSANCE"",""status"":""COMPLETE"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Move to auth""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task StopValidator_FindingCountMismatch_Blocks()
    {
        WriteContext(MinimalContext());
        // Claims 2 findings but only 1 block present
        var transcript = @"{""type"":""WRECK_FINDING"",""title"":""XSS"",""severity"":""HIGH"",""category"":""XSS"",""url"":""https://example.com""}

{""type"":""WRECK_STATUS"",""phase"":""INPUT"",""status"":""IN_PROGRESS"",""newFindings"":2,""highestSeverity"":""HIGH"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Continue""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("newFindings", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_FindingMissingRequiredField_Blocks()
    {
        WriteContext(MinimalContext());
        // Finding with empty title — should block
        var transcript = @"{""type"":""WRECK_FINDING"",""title"":"""",""severity"":""HIGH"",""category"":""XSS"",""url"":""https://example.com""}

{""type"":""WRECK_STATUS"",""phase"":""INPUT"",""status"":""IN_PROGRESS"",""newFindings"":1,""highestSeverity"":""HIGH"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Continue""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("title", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_MissingFindingField_Blocks()
    {
        WriteContext(MinimalContext());
        // Finding missing 'title'
        var transcript = @"{""type"":""WRECK_FINDING"",""severity"":""HIGH"",""category"":""XSS"",""url"":""https://example.com""}

{""type"":""WRECK_STATUS"",""phase"":""INPUT"",""status"":""IN_PROGRESS"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Continue""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("title", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_InvalidFindingSeverity_Blocks()
    {
        WriteContext(MinimalContext());
        var transcript = @"{""type"":""WRECK_FINDING"",""title"":""Test"",""severity"":""SEVERE"",""category"":""XSS"",""url"":""https://example.com""}

{""type"":""WRECK_STATUS"",""phase"":""INPUT"",""status"":""IN_PROGRESS"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Continue""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("severity", result.Stdout.ToLower());
    }

    [Fact]
    public async Task StopValidator_InvalidFindingCategory_Blocks()
    {
        WriteContext(MinimalContext());
        var transcript = @"{""type"":""WRECK_FINDING"",""title"":""Test"",""severity"":""HIGH"",""category"":""HACKING"",""url"":""https://example.com""}

{""type"":""WRECK_STATUS"",""phase"":""INPUT"",""status"":""IN_PROGRESS"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Continue""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("category", result.Stdout.ToLower());
    }

    [Fact]
    public async Task StopValidator_FindingCountMismatch_ClaimsMore_Blocks()
    {
        WriteContext(MinimalContext());
        // Claims 3 findings but only 2 present
        var transcript = @"{""type"":""WRECK_FINDING"",""title"":""Test"",""severity"":""HIGH"",""category"":""XSS"",""url"":""https://example.com""}

{""type"":""WRECK_FINDING"",""title"":""Test2"",""severity"":""HIGH"",""category"":""XSS"",""url"":""https://example.com""}

{""type"":""WRECK_STATUS"",""phase"":""INPUT"",""status"":""IN_PROGRESS"",""newFindings"":3,""highestSeverity"":""HIGH"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Continue""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
    }

    [Fact]
    public async Task StopValidator_ReconCompleteWithoutAttackSurface_Blocks()
    {
        var targetsPath = Path.Combine(_tempDir, "@targets.md");
        File.WriteAllText(targetsPath, "## Testing Phases\n- [x] Reconnaissance\n");

        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath.Replace("\\", "/");
        }));
        // No attack-surface.md file
        var transcript = ValidStatus(phase: "RECONNAISSANCE", status: "COMPLETE");
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("attack-surface.md", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_ReconCompleteWithShortAttackSurface_Blocks()
    {
        var targetsPath = Path.Combine(_tempDir, "@targets.md");
        File.WriteAllText(targetsPath, "## Testing Phases\n- [x] Reconnaissance\n");
        File.WriteAllText(Path.Combine(_tempDir, "attack-surface.md"), "short");

        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath.Replace("\\", "/");
        }));
        var transcript = ValidStatus(phase: "RECONNAISSANCE", status: "COMPLETE");
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("too short", result.Stdout.ToLower());
    }

    [Fact]
    public async Task StopValidator_ReconCompleteWithGoodAttackSurface_Passes()
    {
        var targetsPath = Path.Combine(_tempDir, "@targets.md");
        File.WriteAllText(targetsPath, "## Testing Phases\n- [x] Reconnaissance\n");
        File.WriteAllText(Path.Combine(_tempDir, "attack-surface.md"),
            new string('x', 200) + "\n# Route Patterns\n# API Endpoints\n# Forms and Inputs\n# Technology Stack\n");

        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath.Replace("\\", "/");
        }));
        var transcript = @"{""type"":""WRECK_STATUS"",""phase"":""RECONNAISSANCE"",""status"":""COMPLETE"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":false,""recommendation"":""Move to auth""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task StopValidator_ExitSignalWithoutCompletePhase_Blocks()
    {
        WriteContext(MinimalContext());
        var transcript = @"{""type"":""WRECK_STATUS"",""phase"":""RECON"",""status"":""IN_PROGRESS"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":true,""recommendation"":""Done""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("exitSignal", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_ExitSignalWithUncheckedPhases_Blocks()
    {
        var targetsPath = Path.Combine(_tempDir, "@targets.md");
        File.WriteAllText(targetsPath, "## Testing Phases\n- [x] Reconnaissance\n- [ ] Authentication\n");

        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath.Replace("\\", "/");
        }));
        var transcript = @"{""type"":""WRECK_STATUS"",""phase"":""COMPLETE"",""status"":""COMPLETE"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":5,""endpointsDiscovered"":10,""exitSignal"":true,""recommendation"":""All done""}";
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("exitSignal", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_SafetyValveAfter10Blocks_Allows()
    {
        WriteContext(MinimalContext());
        // Pre-set block count to 10
        File.WriteAllText(Path.Combine(_tempDir, "stop-block-count.txt"), "10");

        var transcriptPath = WriteTranscript("no status block at all");
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        // Safety valve should allow through
        Assert.Equal(0, result.ExitCode);
        Assert.True(File.Exists(Path.Combine(_tempDir, "safety-valve-triggered.log")));
    }

    // ===========================================
    // TARGETS FILE FINDING RECONCILIATION TESTS
    // ===========================================

    private string WriteTargetsFile(string content)
    {
        var path = Path.Combine(_tempDir, "targets.md");
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public async Task StopValidator_TargetsFindingsMatchBlocks_Passes()
    {
        // @targets.md has 1 new finding (baseline was 0), transcript has 1 WRECK_FINDING block
        var targetsPath = WriteTargetsFile(@"# Scope
## Findings Log
### High
- WRECK-001: XSS in Search (CWE-79)
## Notes
");
        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath;
            c["TargetsFindingCount"] = 0; // baseline: 0 findings before this iteration
        }));

        var transcript = ValidFinding("XSS in Search") + "\n" + ValidStatus("INPUT", "IN_PROGRESS", 1);
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.DoesNotContain("block", result.Stdout.ToLower());
    }

    [Fact]
    public async Task StopValidator_TargetsFindingsExceedBlocks_Blocks()
    {
        // @targets.md has 3 new findings (baseline was 0), but transcript has 0 WRECK_FINDING blocks
        var targetsPath = WriteTargetsFile(@"# Scope
## Findings Log
### High
- WRECK-001: Auto Account Creation (CWE-287)
- WRECK-002: No Password Policy (CWE-521)
- WRECK-003: Missing CSRF (CWE-352)
## Notes
");
        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath;
            c["TargetsFindingCount"] = 0;
        }));

        var transcript = ValidStatus("AUTH", "IN_PROGRESS", 0);
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.Contains("block", result.Stdout.ToLower());
        Assert.Contains("WRECK_FINDING", result.Stdout);
        Assert.Contains("LOST", result.Stdout);
    }

    [Fact]
    public async Task StopValidator_TargetsBaselineMatchesCurrent_NoBlock()
    {
        // @targets.md has 2 findings but baseline is also 2 (no new findings this iteration)
        var targetsPath = WriteTargetsFile(@"# Scope
## Findings Log
### Medium
- WRECK-001: Missing Headers (CWE-693)
- WRECK-002: Info Disclosure (CWE-200)
## Notes
");
        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath;
            c["TargetsFindingCount"] = 2; // baseline matches current
        }));

        var transcript = ValidStatus("INPUT", "IN_PROGRESS", 0);
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.DoesNotContain("block", result.Stdout.ToLower());
    }

    [Fact]
    public async Task StopValidator_TargetsSomeNewFindingsWithMatchingBlocks_Passes()
    {
        // @targets.md has 3 findings (baseline was 1, so 2 new), transcript has 2 WRECK_FINDING blocks
        var targetsPath = WriteTargetsFile(@"# Scope
## Findings Log
### Medium
- WRECK-001: Old finding
- WRECK-002: New XSS (CWE-79)
- WRECK-003: New SQLi (CWE-89)
## Notes
");
        WriteContext(MinimalContext(c =>
        {
            c["TargetsFilePath"] = targetsPath;
            c["TargetsFindingCount"] = 1; // 1 existing, 2 new
        }));

        var transcript = ValidFinding("New XSS") + "\n" + ValidFinding("New SQLi", "MEDIUM", "SQLI") + "\n" + ValidStatus("INPUT", "IN_PROGRESS", 2);
        var transcriptPath = WriteTranscript(transcript);
        var stdin = JsonSerializer.Serialize(new { transcript_path = transcriptPath });

        var result = await RunScript("stop-validator.mjs", stdin);

        Assert.DoesNotContain("block", result.Stdout.ToLower());
    }
}
