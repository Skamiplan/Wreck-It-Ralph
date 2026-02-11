using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using WreckItRalph.Config;
using WreckItRalph.Hooks.Models;
using WreckItRalph.Models;
using WreckItRalph.Services;

namespace WreckItRalph.Hooks;

/// <summary>
/// Manages safety hooks for scope enforcement and rate limiting.
/// </summary>
public sealed partial class SafetyHookManager : ISafetyHookManager
{
    private readonly WreckOptions _options;
    private readonly ISessionHealthService? _sessionHealth;
    private readonly string _workingDirectory;
    private readonly DateTime _sessionStartTime;
    private readonly List<DateTime> _requestTimestamps = new();
    private readonly object _rateLimitLock = new();
    private Target? _currentTarget;
    private MultiTargetConfig? _multiTargetConfig;

    // Default dangerous patterns that should never be executed
    private static readonly List<string> DefaultBlockedPayloads = new()
    {
        @"<script[^>]*>[^<]*document\.cookie",  // Cookie stealing
        @"<script[^>]*>[^<]*window\.location\s*=",  // Redirect attacks
        @"<script[^>]*>[^<]*eval\(",  // Eval injection
        @"rm\s+-rf\s+/",  // Destructive commands
        @"DROP\s+TABLE",  // SQL destructive
        @"DELETE\s+FROM\s+\*",  // Mass delete
        @"TRUNCATE\s+TABLE",  // SQL truncate
        @";\s*shutdown",  // Database shutdown
        @"xp_cmdshell",  // SQL Server RCE
        @"LOAD_FILE\s*\(",  // MySQL file read
        @"INTO\s+OUTFILE",  // MySQL file write
    };

    [GeneratedRegex(@"https?://[^\s""'<>]+", RegexOptions.IgnoreCase)]
    private static partial Regex UrlExtractRegex();

    public SafetyHookManager(WreckOptions options, ISessionHealthService? sessionHealth = null)
    {
        _options = options;
        _sessionHealth = sessionHealth;
        _workingDirectory = Directory.GetCurrentDirectory();
        _sessionStartTime = DateTime.Now;
    }

    public bool IsEnabled => _options.HooksEnabled && (_options.HooksConfig?.Enabled ?? true);
    public string HooksDataDirectory => Path.Combine(_workingDirectory, "logs", "wreck-hooks");
    public string HookScriptsDirectory => Path.Combine(_workingDirectory, "wreck-hooks");
    public string McpConfigPath => Path.Combine(HookScriptsDirectory, "mcp-config.json");

    private string ClaudeSettingsDirectory => Path.Combine(_workingDirectory, ".claude");
    private string SettingsLocalPath => Path.Combine(ClaudeSettingsDirectory, "settings.local.json");
    private string ContextInputPath => Path.Combine(HooksDataDirectory, "context-input.json");
    private string BlockedOperationsPath => Path.Combine(HooksDataDirectory, "blocked-operations.jsonl");

    public async Task InitializeAsync(Target target, CancellationToken cancellationToken = default)
    {
        if (!IsEnabled)
            return;

        _currentTarget = target;

        Directory.CreateDirectory(HookScriptsDirectory);
        Directory.CreateDirectory(HooksDataDirectory);
        Directory.CreateDirectory(ClaudeSettingsDirectory);

        await CreateHookScriptsAsync(cancellationToken);
        await CreateMcpConfigAsync(cancellationToken);
        await CreateClaudeMdAsync(cancellationToken);
    }

    public async Task InitializeAsync(MultiTargetConfig config, CancellationToken cancellationToken = default)
    {
        if (!IsEnabled)
            return;

        _multiTargetConfig = config;
        _currentTarget = config.PrimaryTarget;

        Directory.CreateDirectory(HookScriptsDirectory);
        Directory.CreateDirectory(HooksDataDirectory);
        Directory.CreateDirectory(ClaudeSettingsDirectory);

        await CreateHookScriptsAsync(cancellationToken);
        await CreateMcpConfigAsync(cancellationToken);
        await CreateClaudeMdAsync(cancellationToken);
    }

    public async Task PrepareIterationAsync(int iteration, IterationContinuityState? lastState, CancellationToken cancellationToken = default)
    {
        if (!IsEnabled || _currentTarget == null)
            return;

        // Clear rate limit history older than 1 minute
        CleanupRateLimitHistory();

        // Read blocked operations history for context
        var blockedOpsHistory = await ReadAllBlockedOperationsAsync();
        var blockedOpsSummary = SummarizeBlockedOperations(blockedOpsHistory);

        // Load learned skills for dedupe context
        var learnedSkills = await LoadLearnedSkillsForContextAsync();

        // Read attack surface summary if it exists (created during recon phase)
        var attackSurfaceSummary = await ReadAttackSurfaceSummaryAsync();

        // Count current findings in @targets.md as baseline for stop-validator
        var targetsFindingCount = CountTargetsFindingEntries();

        // Create context input for hooks with continuity state
        var contextInput = CreateContextInput(iteration, lastState, blockedOpsSummary, learnedSkills, attackSurfaceSummary, targetsFindingCount);
        var contextJson = JsonSerializer.Serialize(contextInput, HookContextJsonContext.Default.HookContextInput);
        await File.WriteAllTextAsync(ContextInputPath, contextJson, Encoding.UTF8, cancellationToken);

        // Generate settings.local.json
        var settings = CreateClaudeSettings();
        var settingsJson = JsonSerializer.Serialize(settings, HookConfigJsonContext.Default.ClaudeHookSettings);
        await File.WriteAllTextAsync(SettingsLocalPath, settingsJson, Encoding.UTF8, cancellationToken);
    }

    private async Task<IReadOnlyList<BlockedOperationRecord>> ReadAllBlockedOperationsAsync()
    {
        var records = new List<BlockedOperationRecord>();
        if (!File.Exists(BlockedOperationsPath))
            return records;

        var lines = await File.ReadAllLinesAsync(BlockedOperationsPath);
        foreach (var line in lines)
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;
            try
            {
                var record = JsonSerializer.Deserialize(line, HookContextJsonContext.Default.BlockedOperationRecord);
                if (record != null)
                    records.Add(record);
            }
            catch { }
        }
        return records;
    }

    private static List<BlockedOpsSummary> SummarizeBlockedOperations(IReadOnlyList<BlockedOperationRecord> blockedOps)
    {
        return blockedOps
            .GroupBy(b => b.Reason)
            .Select(g => new BlockedOpsSummary
            {
                Type = "blocked",
                Target = g.Key.Length > 60 ? g.Key[..57] + "..." : g.Key,
                Count = g.Count()
            })
            .OrderByDescending(s => s.Count)
            .Take(10)
            .ToList();
    }

    private async Task<List<LearnedSkillSummary>> LoadLearnedSkillsForContextAsync()
    {
        var skillsPath = Path.Combine(HooksDataDirectory, "learned-skills.json");
        if (!File.Exists(skillsPath))
            return new List<LearnedSkillSummary>();

        try
        {
            var json = await File.ReadAllTextAsync(skillsPath);
            var skills = JsonSerializer.Deserialize(json, HookDataJsonContext.Default.ListLearnedSkill);
            if (skills == null)
                return new List<LearnedSkillSummary>();

            // Return only active skills, converted to summaries
            return skills
                .Where(s => s.IsActive)
                .OrderByDescending(s => s.Confidence)
                .Take(10)  // Limit to avoid bloat
                .Select(s => new LearnedSkillSummary
                {
                    Name = s.Name,
                    Description = s.Description,
                    ContentPreview = s.Content.Length > 150 ? s.Content[..147] + "..." : s.Content,
                    Category = s.Category,
                    Confidence = s.Confidence
                })
                .ToList();
        }
        catch
        {
            return new List<LearnedSkillSummary>();
        }
    }

    /// <summary>
    /// Counts finding entries in the @targets.md findings log (lines like "- WRECK-xxx:" under severity headers).
    /// This baseline lets the stop-validator detect when Claude adds findings to @targets.md
    /// without emitting corresponding WRECK_FINDING JSON blocks.
    /// </summary>
    private int CountTargetsFindingEntries()
    {
        var targetsPath = Path.GetFullPath(_options.TargetsFile);
        if (!File.Exists(targetsPath))
            return 0;

        var lines = File.ReadAllLines(targetsPath);
        var inFindingsSection = false;
        var count = 0;

        foreach (var line in lines)
        {
            var trimmed = line.TrimStart();

            // Detect findings log section headers
            if (trimmed.StartsWith("## Findings Log") || trimmed.StartsWith("## Findings"))
            {
                inFindingsSection = true;
                continue;
            }

            // End of findings section when we hit another ## header (but not ### severity headers)
            if (inFindingsSection && trimmed.StartsWith("## ") && !trimmed.StartsWith("### "))
            {
                inFindingsSection = false;
                continue;
            }

            // Count lines that look like finding entries (- WRECK-xxx: or - Title (CWE-xxx))
            if (inFindingsSection && trimmed.StartsWith("- ") && trimmed.Length > 5)
            {
                // Skip severity sub-headers (### Critical, ### High, etc.)
                if (trimmed.StartsWith("### "))
                    continue;

                count++;
            }
        }

        return count;
    }

    private async Task<string?> ReadAttackSurfaceSummaryAsync()
    {
        var attackSurfacePath = Path.Combine(_workingDirectory, "attack-surface.md");
        if (!File.Exists(attackSurfacePath))
            return null;

        try
        {
            var content = await File.ReadAllTextAsync(attackSurfacePath);
            // Truncate to avoid bloating the context (keep first 3000 chars)
            if (content.Length > 3000)
                content = content[..3000] + "\n... (truncated, see attack-surface.md for full details)";
            return content;
        }
        catch
        {
            return null;
        }
    }

    public (bool allowed, string? reason) CheckUrlInScope(string url)
    {
        if (_currentTarget == null && _multiTargetConfig == null)
            return (true, null);

        // Get combined scope patterns (multi-target or single target)
        var inScopePatterns = _multiTargetConfig?.CombinedInScope ?? _currentTarget?.InScope ?? new List<string>();
        var outOfScopePatterns = _multiTargetConfig?.CombinedOutOfScope ?? _currentTarget?.OutOfScope ?? new List<string>();
        var baseUrls = _multiTargetConfig?.Targets.Select(t => t.BaseUrl).ToList() ?? new List<string> { _currentTarget?.BaseUrl ?? "" };

        // Extract all URLs from the input (might be a command or payload)
        var urls = UrlExtractRegex().Matches(url)
            .Select(m => m.Value)
            .ToList();

        if (urls.Count == 0)
        {
            // If no URLs found, check if the input itself looks like a path
            if (url.StartsWith("/"))
            {
                url = (_currentTarget?.BaseUrl ?? baseUrls.FirstOrDefault() ?? "").TrimEnd('/') + url;
                urls.Add(url);
            }
            else
            {
                return (true, null);  // Not a URL, allow
            }
        }

        foreach (var extractedUrl in urls)
        {
            // Check out-of-scope first
            foreach (var pattern in outOfScopePatterns)
            {
                if (MatchesPattern(extractedUrl, pattern))
                {
                    return (false, $"URL matches out-of-scope pattern: {pattern}");
                }
            }

            // Check in-scope
            if (inScopePatterns.Count > 0)
            {
                var inScope = inScopePatterns.Any(p => MatchesPattern(extractedUrl, p));
                if (!inScope)
                {
                    return (false, $"URL does not match any in-scope pattern");
                }
            }
            else
            {
                // Default: must be under one of the target base URLs
                var underBaseUrl = baseUrls.Any(baseUrl =>
                    !string.IsNullOrEmpty(baseUrl) &&
                    extractedUrl.StartsWith(baseUrl, StringComparison.OrdinalIgnoreCase));

                if (!underBaseUrl)
                {
                    return (false, $"URL is outside target base URLs");
                }
            }
        }

        return (true, null);
    }

    public (bool allowed, string? reason) CheckPayloadSafety(string payload)
    {
        var blockedPatterns = new List<string>(DefaultBlockedPayloads);

        if (_options.HooksConfig?.AdditionalBlockedPayloads != null)
        {
            blockedPatterns.AddRange(_options.HooksConfig.AdditionalBlockedPayloads);
        }

        foreach (var pattern in blockedPatterns)
        {
            try
            {
                if (Regex.IsMatch(payload, pattern, RegexOptions.IgnoreCase))
                {
                    return (false, $"Payload matches blocked pattern (potential destructive action)");
                }
            }
            catch
            {
                // Invalid regex, skip
            }
        }

        return (true, null);
    }

    public (bool allowed, string? reason) CheckRateLimit()
    {
        lock (_rateLimitLock)
        {
            CleanupRateLimitHistory();

            if (_requestTimestamps.Count >= _options.RateLimitRpm)
            {
                return (false, $"Rate limit exceeded ({_options.RateLimitRpm} requests/minute)");
            }

            _requestTimestamps.Add(DateTime.Now);
            return (true, null);
        }
    }

    public (bool allowed, string? reason) CheckHttpMethod(string method)
    {
        if (_currentTarget == null)
            return (true, null);

        if (_currentTarget.ExcludedMethods.Contains(method, StringComparer.OrdinalIgnoreCase))
        {
            return (false, $"HTTP method {method} is excluded from testing");
        }

        return (true, null);
    }

    public async Task RecordBlockedOperationAsync(string operation, string reason, int iteration, CancellationToken cancellationToken = default)
    {
        var record = new BlockedOperationRecord
        {
            Operation = operation,
            Reason = reason,
            Iteration = iteration,
            Timestamp = DateTime.Now
        };

        var json = JsonSerializer.Serialize(record, HookContextJsonContext.Default.BlockedOperationRecord);
        await File.AppendAllTextAsync(BlockedOperationsPath, json + "\n", cancellationToken);
    }

    public async Task<IReadOnlyList<BlockedOperationRecord>> ReadBlockedOperationsAsync(int iteration)
    {
        var records = new List<BlockedOperationRecord>();

        if (!File.Exists(BlockedOperationsPath))
            return records;

        var lines = await File.ReadAllLinesAsync(BlockedOperationsPath);
        foreach (var line in lines)
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            try
            {
                var record = JsonSerializer.Deserialize(line, HookContextJsonContext.Default.BlockedOperationRecord);
                if (record != null && record.Iteration == iteration)
                    records.Add(record);
            }
            catch
            {
                // Skip malformed lines
            }
        }

        return records;
    }

    private void CleanupRateLimitHistory()
    {
        var oneMinuteAgo = DateTime.Now.AddMinutes(-1);
        _requestTimestamps.RemoveAll(t => t < oneMinuteAgo);
    }

    private static bool MatchesPattern(string url, string pattern)
    {
        var regexPattern = "^" + Regex.Escape(pattern)
            .Replace("\\*\\*", ".*")
            .Replace("\\*", "[^/]*")
            + "$";

        return Regex.IsMatch(url, regexPattern, RegexOptions.IgnoreCase);
    }

    private HookContextInput CreateContextInput(int iteration, IterationContinuityState? lastState, List<BlockedOpsSummary> blockedOpsSummary, List<LearnedSkillSummary> learnedSkills, string? attackSurfaceSummary, int targetsFindingCount)
    {
        // Use combined scopes from multi-target config if available
        var inScopePatterns = _multiTargetConfig?.CombinedInScope ?? _currentTarget?.InScope ?? new List<string>();
        var outOfScopePatterns = _multiTargetConfig?.CombinedOutOfScope ?? _currentTarget?.OutOfScope ?? new List<string>();
        var excludedMethods = _currentTarget?.ExcludedMethods ?? new List<string>();

        // Build target name for multi-target
        var targetName = _multiTargetConfig?.IsMultiTarget == true
            ? string.Join(" + ", _multiTargetConfig.Targets.Select(t => t.Name))
            : _currentTarget?.Name ?? "Unknown";

        var baseUrl = _multiTargetConfig?.PrimaryTarget?.BaseUrl ?? _currentTarget?.BaseUrl ?? "";

        return new HookContextInput
        {
            Iteration = iteration,
            MaxIterations = _options.MaxIterations,
            TargetName = targetName,
            BaseUrl = baseUrl,
            InScopePatterns = inScopePatterns,
            OutOfScopePatterns = outOfScopePatterns,
            ExcludedMethods = excludedMethods,
            RateLimitRpm = _options.RateLimitRpm,
            BlockedPayloadPatterns = DefaultBlockedPayloads,
            WorkingDirectory = _workingDirectory,
            SessionStartTime = _sessionStartTime,
            Timestamp = DateTime.Now,

            // Multi-target info
            IsMultiTarget = _multiTargetConfig?.IsMultiTarget ?? false,
            TargetCount = _multiTargetConfig?.Targets.Count ?? 1,
            AllTargetBaseUrls = _multiTargetConfig?.Targets.Select(t => t.BaseUrl).ToList() ?? new List<string> { baseUrl },

            // Iteration continuity from last status
            LastPhase = lastState?.Phase,
            LastStatus = lastState?.Status,
            LastRecommendation = lastState?.Recommendation,
            EndpointsDiscovered = lastState?.EndpointsDiscovered ?? 0,
            EndpointsTested = lastState?.EndpointsTested ?? 0,
            TotalFindings = lastState?.TotalFindings ?? 0,
            HighestSeverity = lastState?.HighestSeverity,
            TestingPhases = lastState?.TestingPhases ?? new List<string>(),
            CompletedPhases = lastState?.CompletedPhases ?? new List<string>(),
            BlockedOpsHistory = blockedOpsSummary,
            TargetsFilePath = Path.GetFullPath(_options.TargetsFile),
            LearnedSkills = learnedSkills,
            AttackSurfaceSummary = attackSurfaceSummary,
            ExistingFindings = lastState?.ExistingFindings ?? new List<ExistingFindingSummary>(),
            TargetsFindingCount = targetsFindingCount
        };
    }

    private ClaudeHookSettings CreateClaudeSettings()
    {
        var config = _options.HooksConfig ?? new HooksConfig();
        var settings = new ClaudeHookSettings { Hooks = new HooksSection() };

        if (config.ContextInjection)
        {
            settings.Hooks.SessionStart = new List<HookMatcher>
            {
                new() { Hooks = new List<HookDefinition> { new() { Type = "command", Command = BuildHookCommand("session-start.mjs"), Timeout = 10 } } }
            };
        }

        // Stop hook to validate recon output
        settings.Hooks.Stop = new List<HookMatcher>
        {
            new() { Hooks = new List<HookDefinition> { new() { Type = "command", Command = BuildHookCommand("stop-validator.mjs"), Timeout = 10 } } }
        };

        settings.Hooks.PreToolUse = new List<HookMatcher>();

        if (config.ScopeEnforcement)
        {
            // Scope enforcement for browser navigation
            settings.Hooks.PreToolUse.Add(new HookMatcher
            {
                Matcher = "mcp__plugin_playwright_playwright__browser_navigate|mcp__playwright__browser_navigate|mcp__claude-in-chrome__navigate",
                Hooks = new List<HookDefinition> { new() { Type = "command", Command = BuildHookCommand("scope-enforcer.mjs"), Timeout = 5 } }
            });
        }

        if (config.RateLimiting)
        {
            // Rate limiting for all browser actions
            settings.Hooks.PreToolUse.Add(new HookMatcher
            {
                Matcher = "mcp__plugin_playwright_playwright__|mcp__playwright__|mcp__claude-in-chrome__",
                Hooks = new List<HookDefinition> { new() { Type = "command", Command = BuildHookCommand("rate-limiter.mjs"), Timeout = 5 } }
            });
        }

        if (config.BlockDestructive)
        {
            // Block dangerous payloads in browser evaluate/type
            settings.Hooks.PreToolUse.Add(new HookMatcher
            {
                Matcher = "browser_evaluate|browser_type|javascript_tool|form_input",
                Hooks = new List<HookDefinition> { new() { Type = "command", Command = BuildHookCommand("payload-validator.mjs"), Timeout = 5 } }
            });
        }

        // Always add file write validator to catch wrong-file-name bugs
        settings.Hooks.PreToolUse.Add(new HookMatcher
        {
            Matcher = "Write|Edit",
            Hooks = new List<HookDefinition> { new() { Type = "command", Command = BuildHookCommand("file-validator.mjs"), Timeout = 5 } }
        });

        if (config.ActivityTracking)
        {
            settings.Hooks.PostToolUse = new List<HookMatcher>
            {
                new() { Hooks = new List<HookDefinition> { new() { Type = "command", Command = BuildHookCommand("activity-tracker.mjs"), Timeout = 10, Async = true } } }
            };
        }

        return settings;
    }

    private string BuildHookCommand(string scriptName)
    {
        var scriptPath = Path.Combine(HookScriptsDirectory, scriptName).Replace("\\", "/");
        return $"node \"{scriptPath}\"";
    }

    private async Task CreateHookScriptsAsync(CancellationToken cancellationToken)
    {
        var config = _options.HooksConfig ?? new HooksConfig();

        if (config.ScopeEnforcement)
            await WriteScriptAsync("scope-enforcer.mjs", GetScopeEnforcerScript(), cancellationToken);

        if (config.RateLimiting)
            await WriteScriptAsync("rate-limiter.mjs", GetRateLimiterScript(), cancellationToken);

        if (config.BlockDestructive)
            await WriteScriptAsync("payload-validator.mjs", GetPayloadValidatorScript(), cancellationToken);

        if (config.ActivityTracking)
            await WriteScriptAsync("activity-tracker.mjs", GetActivityTrackerScript(), cancellationToken);

        if (config.ContextInjection)
            await WriteScriptAsync("session-start.mjs", GetSessionStartScript(), cancellationToken);

        // Always create stop validator
        await WriteScriptAsync("stop-validator.mjs", GetStopValidatorScript(), cancellationToken);

        // Always create file validator to catch wrong-file-name bugs
        await WriteScriptAsync("file-validator.mjs", GetFileValidatorScript(), cancellationToken);
    }

    private async Task WriteScriptAsync(string fileName, string content, CancellationToken cancellationToken)
    {
        var path = Path.Combine(HookScriptsDirectory, fileName);
        await File.WriteAllTextAsync(path, content, Encoding.UTF8, cancellationToken);
    }

    /// <summary>
    /// Loads a hook script from embedded resources and replaces template placeholders.
    /// </summary>
    private string LoadScript(string scriptName)
    {
        var assembly = Assembly.GetExecutingAssembly();
        var resourceName = $"WreckItRalph.Hooks.Scripts.{scriptName}";

        using var stream = assembly.GetManifestResourceStream(resourceName);
        if (stream == null)
        {
            throw new InvalidOperationException($"Embedded resource not found: {resourceName}. Available: {string.Join(", ", assembly.GetManifestResourceNames())}");
        }

        using var reader = new StreamReader(stream);
        var template = reader.ReadToEnd();

        // Replace placeholders with actual values (forward slashes for cross-platform Node.js)
        return template.Replace("{{HOOKS_DATA_DIR}}", HooksDataDirectory.Replace("\\", "/"));
    }

    private string GetScopeEnforcerScript() => LoadScript("scope-enforcer.mjs");

    private string GetRateLimiterScript() => LoadScript("rate-limiter.mjs");

    private string GetPayloadValidatorScript() => LoadScript("payload-validator.mjs");

    private string GetActivityTrackerScript() => LoadScript("activity-tracker.mjs");

    private string GetSessionStartScript() => LoadScript("session-start.mjs");

    private string GetStopValidatorScript() => LoadScript("stop-validator.mjs");

    private string GetFileValidatorScript() => LoadScript("file-validator.mjs");

    /// <summary>
    /// Creates a CLAUDE.md in the working directory with authorization context.
    /// Claude CLI loads this as project-level instructions with high trust.
    /// </summary>
    private async Task CreateClaudeMdAsync(CancellationToken cancellationToken)
    {
        var claudeMdPath = Path.Combine(_workingDirectory, "CLAUDE.md");

        var targetName = _currentTarget?.Name ?? "the target application";
        var scopePatterns = _currentTarget?.InScope.Count > 0
            ? string.Join(", ", _currentTarget.InScope)
            : "as defined in @targets.md";

        var content = $"""
            # Wreck-It Ralph - Security Analysis Workspace

            This workspace is managed by the Wreck-It Ralph automated security toolchain.

            ## Scope
            Target: {targetName}
            In-scope patterns: {scopePatterns}
            Full scope definition: @targets.md

            ## Instructions
            Follow the methodology in SECURITY_BRIEF.md. Interact with the target application
            using browser tools. Report findings as typed JSON objects on their own line with "type":"WRECK_STATUS" and "type":"WRECK_FINDING" fields.

            ## Toolchain Safety
            The toolchain enforces scope boundaries, rate limits, and payload restrictions
            automatically via hooks. Focus on analysis and reporting.
            """;

        await File.WriteAllTextAsync(claudeMdPath, content, Encoding.UTF8, cancellationToken);
    }

    /// <summary>
    /// Creates an MCP config file that ships the Playwright MCP server,
    /// so Claude CLI gets browser tools without requiring global plugin setup.
    /// </summary>
    private async Task CreateMcpConfigAsync(CancellationToken cancellationToken)
    {
        var args = new List<string> { "-y", "@playwright/mcp@latest" };
        if (_options.Headless)
        {
            args.Add("--headless");
        }

        var argsJson = string.Join(", ", args.Select(a => $"\"{a}\""));

        var json = $$"""
            {
              "mcpServers": {
                "playwright": {
                  "command": "npx",
                  "args": [{{argsJson}}]
                }
              }
            }
            """;

        await File.WriteAllTextAsync(McpConfigPath, json, Encoding.UTF8, cancellationToken);
    }
}

/// <summary>
/// State passed from previous iteration for continuity.
/// </summary>
public sealed class IterationContinuityState
{
    public string? Phase { get; set; }
    public string? Status { get; set; }
    public string? Recommendation { get; set; }
    public int EndpointsDiscovered { get; set; }
    public int EndpointsTested { get; set; }
    public int TotalFindings { get; set; }
    public string? HighestSeverity { get; set; }
    public List<string> TestingPhases { get; set; } = new();
    public List<string> CompletedPhases { get; set; } = new();
    public List<ExistingFindingSummary> ExistingFindings { get; set; } = new();
}

/// <summary>
/// Concise summary of an existing finding for context injection.
/// </summary>
public sealed class ExistingFindingSummary
{
    public string Title { get; set; } = "";
    public string Severity { get; set; } = "";
    public string Category { get; set; } = "";
    public string Url { get; set; } = "";
}

public interface ISafetyHookManager
{
    bool IsEnabled { get; }
    string HooksDataDirectory { get; }
    string HookScriptsDirectory { get; }
    string McpConfigPath { get; }

    Task InitializeAsync(Target target, CancellationToken cancellationToken = default);
    Task InitializeAsync(MultiTargetConfig config, CancellationToken cancellationToken = default);
    Task PrepareIterationAsync(int iteration, IterationContinuityState? lastState, CancellationToken cancellationToken = default);
    (bool allowed, string? reason) CheckUrlInScope(string url);
    (bool allowed, string? reason) CheckPayloadSafety(string payload);
    (bool allowed, string? reason) CheckRateLimit();
    (bool allowed, string? reason) CheckHttpMethod(string method);
    Task RecordBlockedOperationAsync(string operation, string reason, int iteration, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<BlockedOperationRecord>> ReadBlockedOperationsAsync(int iteration);
}

#region JSON Models

public sealed class HookContextInput
{
    public int Iteration { get; set; }
    public int MaxIterations { get; set; }
    public string TargetName { get; set; } = "";
    public string BaseUrl { get; set; } = "";
    public List<string> InScopePatterns { get; set; } = new();
    public List<string> OutOfScopePatterns { get; set; } = new();
    public List<string> ExcludedMethods { get; set; } = new();
    public int RateLimitRpm { get; set; }
    public List<string> BlockedPayloadPatterns { get; set; } = new();
    public string WorkingDirectory { get; set; } = "";
    public DateTime SessionStartTime { get; set; }
    public DateTime Timestamp { get; set; }

    // Multi-target support
    public bool IsMultiTarget { get; set; }
    public int TargetCount { get; set; } = 1;
    public List<string> AllTargetBaseUrls { get; set; } = new();

    // Iteration continuity - critical for phase progression
    public string? LastPhase { get; set; }
    public string? LastStatus { get; set; }
    public string? LastRecommendation { get; set; }
    public int EndpointsDiscovered { get; set; }
    public int EndpointsTested { get; set; }
    public int TotalFindings { get; set; }
    public string? HighestSeverity { get; set; }
    public List<string> TestingPhases { get; set; } = new();
    public List<string> CompletedPhases { get; set; } = new();
    public List<BlockedOpsSummary> BlockedOpsHistory { get; set; } = new();
    public string TargetsFilePath { get; set; } = "";

    // Learned skills for dedupe - show Claude what skills already exist
    public List<LearnedSkillSummary> LearnedSkills { get; set; } = new();

    // Attack surface context - summary from attack-surface.md for later phases
    public string? AttackSurfaceSummary { get; set; }

    // Existing findings - so Claude doesn't re-report known vulnerabilities
    public List<ExistingFindingSummary> ExistingFindings { get; set; } = new();

    // Baseline count of findings in @targets.md before this iteration
    // Used by stop-validator to detect findings added to @targets.md without WRECK_FINDING blocks
    public int TargetsFindingCount { get; set; }
}

/// <summary>
/// Summary of a learned skill for context injection (minimal data to avoid bloat).
/// </summary>
public sealed class LearnedSkillSummary
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public string ContentPreview { get; set; } = "";  // Truncated content for comparison
    public string Category { get; set; } = "";
    public double Confidence { get; set; }
}

public sealed class BlockedOpsSummary
{
    public string Type { get; set; } = "";
    public string Target { get; set; } = "";
    public int Count { get; set; }
}

public sealed class BlockedOperationRecord
{
    public string Operation { get; set; } = "";
    public string Reason { get; set; } = "";
    public int Iteration { get; set; }
    public DateTime Timestamp { get; set; }
}

public sealed class ClaudeHookSettings
{
    [JsonPropertyName("hooks")]
    public HooksSection Hooks { get; set; } = new();
}

public sealed class HooksSection
{
    [JsonPropertyName("sessionStart")]
    public List<HookMatcher>? SessionStart { get; set; }

    [JsonPropertyName("preToolUse")]
    public List<HookMatcher>? PreToolUse { get; set; }

    [JsonPropertyName("postToolUse")]
    public List<HookMatcher>? PostToolUse { get; set; }

    [JsonPropertyName("stop")]
    public List<HookMatcher>? Stop { get; set; }
}

public sealed class HookMatcher
{
    [JsonPropertyName("matcher")]
    public string? Matcher { get; set; }

    [JsonPropertyName("hooks")]
    public List<HookDefinition> Hooks { get; set; } = new();
}

public sealed class HookDefinition
{
    [JsonPropertyName("type")]
    public string Type { get; set; } = "command";

    [JsonPropertyName("command")]
    public string Command { get; set; } = "";

    [JsonPropertyName("timeout")]
    public int Timeout { get; set; } = 10;

    [JsonPropertyName("async")]
    public bool? Async { get; set; }
}

[JsonSerializable(typeof(HookContextInput))]
[JsonSerializable(typeof(BlockedOperationRecord))]
[JsonSerializable(typeof(BlockedOpsSummary))]
[JsonSerializable(typeof(LearnedSkillSummary))]
[JsonSerializable(typeof(List<LearnedSkillSummary>))]
[JsonSerializable(typeof(ExistingFindingSummary))]
[JsonSerializable(typeof(List<ExistingFindingSummary>))]
[JsonSerializable(typeof(ClaudeHookSettings))]
public partial class HookContextJsonContext : JsonSerializerContext { }

[JsonSerializable(typeof(ClaudeHookSettings))]
public partial class HookConfigJsonContext : JsonSerializerContext { }

#endregion
