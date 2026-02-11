using System.Text.RegularExpressions;
using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Parses the @targets.md scope file.
/// </summary>
public sealed partial class TargetFileService : ITargetFileService
{
    [GeneratedRegex(@"^-\s+Name:\s*(.+)$", RegexOptions.Multiline)]
    private static partial Regex NameRegex();

    [GeneratedRegex(@"^-\s+Base URL:\s*(.+)$", RegexOptions.Multiline)]
    private static partial Regex BaseUrlRegex();

    [GeneratedRegex(@"^-\s+Type:\s*(.+)$", RegexOptions.Multiline)]
    private static partial Regex TypeRegex();

    [GeneratedRegex(@"^-\s+Primary:\s*(yes|true|1)$", RegexOptions.Multiline | RegexOptions.IgnoreCase)]
    private static partial Regex PrimaryRegex();

    [GeneratedRegex(@"^-\s+Depends On:\s*(.+)$", RegexOptions.Multiline)]
    private static partial Regex DependsOnRegex();

    [GeneratedRegex(@"^-\s+Type:\s*(.+)$", RegexOptions.Multiline)]
    private static partial Regex AuthTypeRegex();

    [GeneratedRegex(@"^-\s+Login URL:\s*(.+)$", RegexOptions.Multiline)]
    private static partial Regex LoginUrlRegex();

    [GeneratedRegex(@"^##\s+In-Scope\s*\n((?:^-\s+.+\n?)+)", RegexOptions.Multiline)]
    private static partial Regex InScopeSection();

    [GeneratedRegex(@"^##\s+Out-of-Scope\s*\n((?:^-\s+.+\n?)+)", RegexOptions.Multiline)]
    private static partial Regex OutOfScopeSection();

    [GeneratedRegex(@"^##\s+Testing Phases\s*\n((?:^-\s+\[.?\]\s+.+\n?)+)", RegexOptions.Multiline)]
    private static partial Regex TestingPhasesSection();

    [GeneratedRegex(@"^-\s+(.+)$", RegexOptions.Multiline)]
    private static partial Regex ListItemRegex();

    [GeneratedRegex(@"^-\s+\[(x| )?\]\s+(.+)$", RegexOptions.Multiline)]
    private static partial Regex CheckboxRegex();

    // Multi-target: Match ### TargetName sections under ## Targets
    [GeneratedRegex(@"^###\s+(.+?)\s*\n((?:^-\s+.+\n?)+)", RegexOptions.Multiline)]
    private static partial Regex TargetSectionRegex();

    [GeneratedRegex(@"^##\s+Targets\s*\n((?:(?:^###|\s*-).+\n?)+)", RegexOptions.Multiline)]
    private static partial Regex TargetsSectionRegex();

    public Target? ParseTargetFile(string filePath)
    {
        if (!File.Exists(filePath))
            return null;

        var content = File.ReadAllText(filePath);
        return ParseTargetContent(content);
    }

    public Target? ParseTargetContent(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
            return null;

        var target = new Target
        {
            Name = ExtractValue(NameRegex(), content) ?? "Unknown Target",
            BaseUrl = ExtractValue(BaseUrlRegex(), content) ?? string.Empty,
            Type = ParseTargetType(ExtractValue(TypeRegex(), content)),
            Authentication = ParseAuthentication(content),
            InScope = ParseListSection(InScopeSection(), content),
            OutOfScope = ParseListSection(OutOfScopeSection(), content),
            TestingPhases = ParseTestingPhases(content)
        };

        // Parse excluded methods from out-of-scope
        target.ExcludedMethods.AddRange(
            target.OutOfScope
                .Where(s => s.Equals("DELETE", StringComparison.OrdinalIgnoreCase) ||
                           s.Equals("PUT", StringComparison.OrdinalIgnoreCase) ||
                           s.EndsWith("operations", StringComparison.OrdinalIgnoreCase))
                .Select(s => s.Replace(" operations", "", StringComparison.OrdinalIgnoreCase).ToUpperInvariant()));

        return target;
    }

    public MultiTargetConfig? ParseMultiTargetFile(string filePath)
    {
        if (!File.Exists(filePath))
            return null;

        var content = File.ReadAllText(filePath);
        return ParseMultiTargetContent(content);
    }

    public MultiTargetConfig? ParseMultiTargetContent(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
            return null;

        var targets = new List<Target>();
        var globalInScope = ParseListSection(InScopeSection(), content);
        var globalOutOfScope = ParseListSection(OutOfScopeSection(), content);
        var testingPhases = ParseTestingPhases(content);

        // Check for multi-target format (## Targets with ### subsections)
        var targetsSection = TargetsSectionRegex().Match(content);
        if (targetsSection.Success)
        {
            var targetMatches = TargetSectionRegex().Matches(targetsSection.Groups[1].Value);
            foreach (Match match in targetMatches)
            {
                var sectionName = match.Groups[1].Value.Trim();
                var sectionContent = match.Groups[2].Value;

                var target = ParseTargetSection(sectionName, sectionContent, globalInScope, globalOutOfScope);
                if (target != null)
                    targets.Add(target);
            }
        }

        // Fallback to single-target format
        if (targets.Count == 0)
        {
            var singleTarget = ParseTargetContent(content);
            if (singleTarget != null)
                targets.Add(singleTarget with { IsPrimary = true });
        }

        // Mark first target as primary if none specified
        if (targets.Count > 0 && !targets.Any(t => t.IsPrimary))
        {
            targets[0] = targets[0] with { IsPrimary = true };
        }

        return new MultiTargetConfig
        {
            Targets = targets,
            TestingPhases = testingPhases
        };
    }

    private Target? ParseTargetSection(string sectionName, string sectionContent, List<string> globalInScope, List<string> globalOutOfScope)
    {
        var name = ExtractValue(NameRegex(), sectionContent) ?? sectionName;
        var baseUrl = ExtractValue(BaseUrlRegex(), sectionContent);

        if (string.IsNullOrEmpty(baseUrl))
            return null;

        var isPrimary = PrimaryRegex().IsMatch(sectionContent);
        var dependsOnValue = ExtractValue(DependsOnRegex(), sectionContent);
        var dependsOn = string.IsNullOrEmpty(dependsOnValue)
            ? new List<string>()
            : dependsOnValue.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

        // Parse target-specific in-scope or inherit global
        var targetInScope = ParseListSection(InScopeSection(), sectionContent);
        if (targetInScope.Count == 0 && globalInScope.Count > 0)
        {
            // Filter global scope to patterns matching this target's base URL
            targetInScope = globalInScope.Where(s =>
                s.StartsWith(baseUrl, StringComparison.OrdinalIgnoreCase) ||
                s.Contains(new Uri(baseUrl).Host, StringComparison.OrdinalIgnoreCase)
            ).ToList();

            // If still empty, add default pattern
            if (targetInScope.Count == 0)
                targetInScope.Add(baseUrl + "/**");
        }

        var target = new Target
        {
            Name = name,
            BaseUrl = baseUrl,
            Type = ParseTargetType(ExtractValue(TypeRegex(), sectionContent)),
            IsPrimary = isPrimary,
            DependsOn = dependsOn,
            Authentication = ParseAuthentication(sectionContent),
            InScope = targetInScope.Count > 0 ? targetInScope : new List<string> { baseUrl + "/**" },
            OutOfScope = globalOutOfScope
        };

        // Parse excluded methods
        target.ExcludedMethods.AddRange(
            target.OutOfScope
                .Where(s => s.Equals("DELETE", StringComparison.OrdinalIgnoreCase) ||
                           s.Equals("PUT", StringComparison.OrdinalIgnoreCase) ||
                           s.EndsWith("operations", StringComparison.OrdinalIgnoreCase))
                .Select(s => s.Replace(" operations", "", StringComparison.OrdinalIgnoreCase).ToUpperInvariant()));

        return target;
    }

    public TestingProgress GetProgress(string filePath)
    {
        if (!File.Exists(filePath))
            return new TestingProgress();

        var content = File.ReadAllText(filePath);
        var phases = ParseTestingPhases(content);

        return new TestingProgress
        {
            Total = phases.Count,
            Completed = phases.Count(p => p.Completed),
            Pending = phases.Count(p => !p.Completed),
            CompletedPhases = phases.Where(p => p.Completed).Select(p => p.Name).ToList(),
            PendingPhases = phases.Where(p => !p.Completed).Select(p => p.Name).ToList()
        };
    }

    public bool IsInScope(Target target, string url)
    {
        // Check if URL matches any out-of-scope pattern first
        foreach (var pattern in target.OutOfScope)
        {
            if (MatchesPattern(url, pattern))
                return false;
        }

        // If no in-scope patterns, assume base URL is in scope
        if (target.InScope.Count == 0)
        {
            return url.StartsWith(target.BaseUrl, StringComparison.OrdinalIgnoreCase);
        }

        // Check if URL matches any in-scope pattern
        foreach (var pattern in target.InScope)
        {
            if (MatchesPattern(url, pattern))
                return true;
        }

        return false;
    }

    public bool IsInScope(MultiTargetConfig config, string url)
    {
        // Check combined out-of-scope patterns first
        foreach (var pattern in config.CombinedOutOfScope)
        {
            if (MatchesPattern(url, pattern))
                return false;
        }

        // Check against any target's in-scope patterns
        foreach (var target in config.Targets)
        {
            if (IsInScope(target, url))
                return true;
        }

        return false;
    }

    public Target? GetTargetForUrl(MultiTargetConfig config, string url)
    {
        // Find which target owns this URL
        foreach (var target in config.Targets)
        {
            if (url.StartsWith(target.BaseUrl, StringComparison.OrdinalIgnoreCase))
                return target;

            foreach (var pattern in target.InScope)
            {
                if (MatchesPattern(url, pattern))
                    return target;
            }
        }

        return null;
    }

    private static bool MatchesPattern(string url, string pattern)
    {
        // Convert wildcard pattern to regex
        var regexPattern = "^" + Regex.Escape(pattern)
            .Replace("\\*\\*", ".*")  // ** matches anything including /
            .Replace("\\*", "[^/]*")  // * matches anything except /
            + "$";

        return Regex.IsMatch(url, regexPattern, RegexOptions.IgnoreCase);
    }

    private static string? ExtractValue(Regex regex, string content)
    {
        var match = regex.Match(content);
        return match.Success ? match.Groups[1].Value.Trim() : null;
    }

    private static TargetType ParseTargetType(string? value) => value?.ToUpperInvariant() switch
    {
        "WEBAPPLICATION" or "WEB APPLICATION" or "WEB" => TargetType.WebApplication,
        "API" or "REST API" or "RESTAPI" => TargetType.Api,
        "SPA" or "SINGLE PAGE APP" or "SINGLEPAGEAPP" => TargetType.SinglePageApp,
        "MOBILE" or "MOBILE BACKEND" or "MOBILEBACKEND" => TargetType.MobileBackend,
        _ => TargetType.WebApplication
    };

    private AuthConfig? ParseAuthentication(string content)
    {
        // Find Authentication section
        var authMatch = Regex.Match(content, @"##\s+Authentication\s*\n((?:^-\s+.+\n?)+)", RegexOptions.Multiline);
        if (!authMatch.Success)
            return null;

        var authSection = authMatch.Groups[1].Value;
        var typeValue = ExtractValue(AuthTypeRegex(), authSection);
        var loginUrl = ExtractValue(LoginUrlRegex(), authSection);

        if (string.IsNullOrEmpty(typeValue) && string.IsNullOrEmpty(loginUrl))
            return null;

        return new AuthConfig
        {
            Type = ParseAuthType(typeValue),
            LoginUrl = loginUrl
        };
    }

    private static AuthType ParseAuthType(string? value) => value?.ToUpperInvariant() switch
    {
        "FORMLOGIN" or "FORM LOGIN" or "FORM" => AuthType.FormLogin,
        "BASICAUTH" or "BASIC AUTH" or "BASIC" => AuthType.BasicAuth,
        "APIKEY" or "API KEY" => AuthType.ApiKey,
        "BEARER" or "BEARERTOKEN" or "BEARER TOKEN" or "JWT" or "OAUTH" => AuthType.BearerToken,
        "SESSION" or "SESSIONCOOKIE" or "SESSION COOKIE" or "COOKIE" => AuthType.SessionCookie,
        _ => AuthType.None
    };

    private static List<string> ParseListSection(Regex sectionRegex, string content)
    {
        var items = new List<string>();

        var sectionMatch = sectionRegex.Match(content);
        if (!sectionMatch.Success)
            return items;

        var sectionContent = sectionMatch.Groups[1].Value;
        foreach (Match itemMatch in ListItemRegex().Matches(sectionContent))
        {
            var item = itemMatch.Groups[1].Value.Trim();
            if (!string.IsNullOrEmpty(item))
                items.Add(item);
        }

        return items;
    }

    private static List<TestingPhase> ParseTestingPhases(string content)
    {
        var phases = new List<TestingPhase>();

        var sectionMatch = TestingPhasesSection().Match(content);
        if (!sectionMatch.Success)
            return phases;

        var sectionContent = sectionMatch.Groups[1].Value;
        foreach (Match match in CheckboxRegex().Matches(sectionContent))
        {
            var completed = match.Groups[1].Value.Trim().Equals("x", StringComparison.OrdinalIgnoreCase);
            var name = match.Groups[2].Value.Trim();

            phases.Add(new TestingPhase
            {
                Name = name,
                Completed = completed
            });
        }

        return phases;
    }
}

/// <summary>
/// Progress of testing phases.
/// </summary>
public sealed record TestingProgress
{
    public int Total { get; init; }
    public int Completed { get; init; }
    public int Pending { get; init; }
    public List<string> CompletedPhases { get; init; } = new();
    public List<string> PendingPhases { get; init; } = new();
    public double Percentage => Total == 0 ? 0 : (double)Completed / Total * 100;
}

/// <summary>
/// Interface for target file service.
/// </summary>
public interface ITargetFileService
{
    /// <summary>
    /// Parse a targets file (single-target format).
    /// </summary>
    Target? ParseTargetFile(string filePath);

    /// <summary>
    /// Parse target content directly (single-target format).
    /// </summary>
    Target? ParseTargetContent(string content);

    /// <summary>
    /// Parse a targets file with multi-target support.
    /// </summary>
    MultiTargetConfig? ParseMultiTargetFile(string filePath);

    /// <summary>
    /// Parse target content with multi-target support.
    /// </summary>
    MultiTargetConfig? ParseMultiTargetContent(string content);

    /// <summary>
    /// Get testing progress from targets file.
    /// </summary>
    TestingProgress GetProgress(string filePath);

    /// <summary>
    /// Check if a URL is in scope for a single target.
    /// </summary>
    bool IsInScope(Target target, string url);

    /// <summary>
    /// Check if a URL is in scope for any target in the config.
    /// </summary>
    bool IsInScope(MultiTargetConfig config, string url);

    /// <summary>
    /// Get the target that owns a given URL.
    /// </summary>
    Target? GetTargetForUrl(MultiTargetConfig config, string url);
}
