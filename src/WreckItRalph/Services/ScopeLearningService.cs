using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace WreckItRalph.Services;

/// <summary>
/// Learns about scope by tracking discovered hosts and suggesting additions.
/// </summary>
public sealed partial class ScopeLearningService : IScopeLearningService
{
    private readonly string _dataDirectory;
    private readonly object _lock = new();
    private readonly Dictionary<string, DiscoveredHost> _discoveredHosts = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _inScopePatterns = new();
    private readonly List<string> _outOfScopePatterns = new();
    private string _baseHost = string.Empty;

    [GeneratedRegex(@"^(?:https?://)?([^/:]+)", RegexOptions.IgnoreCase)]
    private static partial Regex HostExtractRegex();

    [GeneratedRegex(@"^(?:[a-z0-9-]+\.)*([a-z0-9-]+\.[a-z]{2,})$", RegexOptions.IgnoreCase)]
    private static partial Regex RootDomainRegex();

    public ScopeLearningService(string workingDirectory)
    {
        _dataDirectory = Path.Combine(workingDirectory, "logs", "scope-learning");
        Directory.CreateDirectory(_dataDirectory);
    }

    public string DiscoveredHostsPath => Path.Combine(_dataDirectory, "discovered-hosts.json");
    public string SuggestionsPath => Path.Combine(_dataDirectory, "scope-suggestions.md");

    public void Initialize(string baseUrl, IEnumerable<string> inScope, IEnumerable<string> outOfScope)
    {
        lock (_lock)
        {
            _baseHost = ExtractHost(baseUrl) ?? string.Empty;
            _inScopePatterns.Clear();
            _inScopePatterns.AddRange(inScope);
            _outOfScopePatterns.Clear();
            _outOfScopePatterns.AddRange(outOfScope);
        }
    }

    public void RecordDiscoveredUrl(string url, string source, int iteration)
    {
        var host = ExtractHost(url);
        if (string.IsNullOrEmpty(host))
            return;

        lock (_lock)
        {
            // Skip if already in scope
            if (IsInScope(host))
                return;

            if (!_discoveredHosts.TryGetValue(host, out var existing))
            {
                existing = new DiscoveredHost
                {
                    Host = host,
                    RootDomain = GetRootDomain(host),
                    FirstSeenIteration = iteration,
                    Category = CategorizeHost(host)
                };
                _discoveredHosts[host] = existing;
            }

            existing.AttemptCount++;
            existing.LastSeenIteration = iteration;

            if (!existing.Sources.Contains(source))
            {
                existing.Sources.Add(source);
            }

            // Track sample URLs (max 5)
            if (existing.SampleUrls.Count < 5 && !existing.SampleUrls.Contains(url))
            {
                existing.SampleUrls.Add(url);
            }
        }
    }

    public void RecordBlockedAttempt(string url, string reason, int iteration)
    {
        var host = ExtractHost(url);
        if (string.IsNullOrEmpty(host))
            return;

        lock (_lock)
        {
            if (!_discoveredHosts.TryGetValue(host, out var existing))
            {
                existing = new DiscoveredHost
                {
                    Host = host,
                    RootDomain = GetRootDomain(host),
                    FirstSeenIteration = iteration,
                    Category = CategorizeHost(host)
                };
                _discoveredHosts[host] = existing;
            }

            existing.BlockedCount++;
            existing.LastSeenIteration = iteration;

            if (!existing.BlockReasons.Contains(reason))
            {
                existing.BlockReasons.Add(reason);
            }
        }
    }

    public IReadOnlyList<DiscoveredHost> GetDiscoveredHosts()
    {
        lock (_lock)
        {
            return _discoveredHosts.Values
                .OrderByDescending(h => h.AttemptCount + h.BlockedCount)
                .ToList();
        }
    }

    public IReadOnlyList<ScopeSuggestion> GetScopeSuggestions()
    {
        lock (_lock)
        {
            var suggestions = new List<ScopeSuggestion>();
            var baseRootDomain = GetRootDomain(_baseHost);

            foreach (var host in _discoveredHosts.Values)
            {
                // Skip hosts with very few attempts (likely noise)
                if (host.AttemptCount + host.BlockedCount < 2)
                    continue;

                var suggestion = new ScopeSuggestion
                {
                    Host = host.Host,
                    Pattern = $"{host.Host}/**",
                    Category = host.Category,
                    AttemptCount = host.AttemptCount,
                    BlockedCount = host.BlockedCount,
                    Sources = host.Sources.ToList(),
                    SampleUrls = host.SampleUrls.ToList()
                };

                // Determine value/priority
                if (host.RootDomain == baseRootDomain)
                {
                    // Same root domain - likely related
                    suggestion.Value = host.Category switch
                    {
                        HostCategory.Api => SuggestionValue.High,
                        HostCategory.Auth => SuggestionValue.High,
                        HostCategory.Admin => SuggestionValue.High,
                        HostCategory.Staging => SuggestionValue.Medium,
                        HostCategory.Cdn => SuggestionValue.Low,
                        _ => host.BlockedCount > 10 ? SuggestionValue.High : SuggestionValue.Medium
                    };

                    suggestion.Reason = $"Same root domain as target ({baseRootDomain})";
                }
                else
                {
                    // Different domain - could be third-party or related service
                    suggestion.Value = host.BlockedCount > 20 ? SuggestionValue.Medium : SuggestionValue.Low;
                    suggestion.Reason = "Different domain - verify if in scope";
                }

                // Add specific reasoning
                if (host.Category == HostCategory.Api)
                {
                    suggestion.Reason += " - API backend, needed for full testing";
                }
                else if (host.Category == HostCategory.Auth)
                {
                    suggestion.Reason += " - Authentication service, needed for auth flow testing";
                }
                else if (host.Category == HostCategory.Admin)
                {
                    suggestion.Reason += " - Admin interface, high-value target";
                }

                suggestions.Add(suggestion);
            }

            return suggestions
                .OrderByDescending(s => s.Value)
                .ThenByDescending(s => s.BlockedCount)
                .ToList();
        }
    }

    public async Task SaveStateAsync(CancellationToken cancellationToken = default)
    {
        List<DiscoveredHost> hosts;
        lock (_lock)
        {
            hosts = _discoveredHosts.Values.ToList();
        }

        var json = JsonSerializer.Serialize(hosts, ScopeLearningJsonContext.Default.ListDiscoveredHost);
        await File.WriteAllTextAsync(DiscoveredHostsPath, json, cancellationToken);

        // Also generate markdown suggestions
        await GenerateSuggestionsMarkdownAsync(cancellationToken);
    }

    public async Task LoadStateAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(DiscoveredHostsPath))
            return;

        try
        {
            var json = await File.ReadAllTextAsync(DiscoveredHostsPath, cancellationToken);
            var hosts = JsonSerializer.Deserialize(json, ScopeLearningJsonContext.Default.ListDiscoveredHost);

            if (hosts != null)
            {
                lock (_lock)
                {
                    _discoveredHosts.Clear();
                    foreach (var host in hosts)
                    {
                        _discoveredHosts[host.Host] = host;
                    }
                }
            }
        }
        catch
        {
            // Ignore corrupt state
        }
    }

    private async Task GenerateSuggestionsMarkdownAsync(CancellationToken cancellationToken)
    {
        var suggestions = GetScopeSuggestions();
        if (suggestions.Count == 0)
            return;

        var sb = new System.Text.StringBuilder();
        sb.AppendLine("# Scope Suggestions");
        sb.AppendLine();
        sb.AppendLine("The following hosts were discovered during testing but are not in scope.");
        sb.AppendLine("Review and add to `@targets.md` if appropriate.");
        sb.AppendLine();

        // Group by value
        var highValue = suggestions.Where(s => s.Value == SuggestionValue.High).ToList();
        var mediumValue = suggestions.Where(s => s.Value == SuggestionValue.Medium).ToList();
        var lowValue = suggestions.Where(s => s.Value == SuggestionValue.Low).ToList();

        if (highValue.Count > 0)
        {
            sb.AppendLine("## 🔴 High Value (Recommended)");
            sb.AppendLine();
            foreach (var s in highValue)
            {
                sb.AppendLine($"### `{s.Host}`");
                sb.AppendLine($"- **Pattern:** `{s.Pattern}`");
                sb.AppendLine($"- **Category:** {s.Category}");
                sb.AppendLine($"- **Blocked:** {s.BlockedCount} times");
                sb.AppendLine($"- **Reason:** {s.Reason}");
                if (s.SampleUrls.Count > 0)
                {
                    sb.AppendLine($"- **Sample URLs:**");
                    foreach (var url in s.SampleUrls.Take(3))
                    {
                        sb.AppendLine($"  - `{url}`");
                    }
                }
                sb.AppendLine();
            }
        }

        if (mediumValue.Count > 0)
        {
            sb.AppendLine("## 🟡 Medium Value");
            sb.AppendLine();
            foreach (var s in mediumValue)
            {
                sb.AppendLine($"- `{s.Host}` ({s.Category}) - {s.BlockedCount} blocked - {s.Reason}");
            }
            sb.AppendLine();
        }

        if (lowValue.Count > 0)
        {
            sb.AppendLine("## 🟢 Low Value (Likely Skip)");
            sb.AppendLine();
            foreach (var s in lowValue)
            {
                sb.AppendLine($"- `{s.Host}` ({s.Category}) - {s.BlockedCount} blocked");
            }
            sb.AppendLine();
        }

        await File.WriteAllTextAsync(SuggestionsPath, sb.ToString(), cancellationToken);
    }

    private bool IsInScope(string host)
    {
        // Check if host matches any in-scope pattern
        foreach (var pattern in _inScopePatterns)
        {
            if (MatchesPattern(host, pattern))
                return true;
        }

        // If no patterns, check against base host
        if (_inScopePatterns.Count == 0 && host.Equals(_baseHost, StringComparison.OrdinalIgnoreCase))
            return true;

        return false;
    }

    private static bool MatchesPattern(string host, string pattern)
    {
        // Extract host from pattern if it's a URL pattern
        var patternHost = ExtractHost(pattern) ?? pattern;

        // Simple wildcard matching
        var regexPattern = "^" + Regex.Escape(patternHost)
            .Replace("\\*\\*", ".*")
            .Replace("\\*", "[^.]*")
            + "$";

        return Regex.IsMatch(host, regexPattern, RegexOptions.IgnoreCase);
    }

    private static string? ExtractHost(string url)
    {
        var match = HostExtractRegex().Match(url);
        return match.Success ? match.Groups[1].Value.ToLowerInvariant() : null;
    }

    private static string GetRootDomain(string host)
    {
        var match = RootDomainRegex().Match(host);
        return match.Success ? match.Groups[1].Value.ToLowerInvariant() : host.ToLowerInvariant();
    }

    private HostCategory CategorizeHost(string host)
    {
        var lower = host.ToLowerInvariant();

        if (lower.StartsWith("api.") || lower.Contains(".api.") || lower.EndsWith("-api"))
            return HostCategory.Api;

        if (lower.StartsWith("auth.") || lower.StartsWith("login.") || lower.StartsWith("sso.") ||
            lower.StartsWith("oauth.") || lower.StartsWith("accounts."))
            return HostCategory.Auth;

        if (lower.StartsWith("admin.") || lower.StartsWith("manage.") || lower.StartsWith("dashboard."))
            return HostCategory.Admin;

        if (lower.StartsWith("cdn.") || lower.StartsWith("static.") || lower.StartsWith("assets.") ||
            lower.StartsWith("img.") || lower.StartsWith("images.") || lower.StartsWith("media."))
            return HostCategory.Cdn;

        if (lower.StartsWith("staging.") || lower.StartsWith("stage.") || lower.StartsWith("dev.") ||
            lower.StartsWith("test.") || lower.StartsWith("uat.") || lower.Contains("-staging") ||
            lower.Contains("-dev") || lower.Contains("-test"))
            return HostCategory.Staging;

        if (lower.StartsWith("www."))
            return HostCategory.Web;

        if (lower.StartsWith("mail.") || lower.StartsWith("smtp.") || lower.StartsWith("imap."))
            return HostCategory.Mail;

        return HostCategory.Unknown;
    }
}

/// <summary>
/// Interface for scope learning service.
/// </summary>
public interface IScopeLearningService
{
    void Initialize(string baseUrl, IEnumerable<string> inScope, IEnumerable<string> outOfScope);
    void RecordDiscoveredUrl(string url, string source, int iteration);
    void RecordBlockedAttempt(string url, string reason, int iteration);
    IReadOnlyList<DiscoveredHost> GetDiscoveredHosts();
    IReadOnlyList<ScopeSuggestion> GetScopeSuggestions();
    Task SaveStateAsync(CancellationToken cancellationToken = default);
    Task LoadStateAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// A discovered host that's not in scope.
/// </summary>
public sealed class DiscoveredHost
{
    public string Host { get; init; } = string.Empty;
    public string RootDomain { get; init; } = string.Empty;
    public HostCategory Category { get; init; }
    public int AttemptCount { get; set; }
    public int BlockedCount { get; set; }
    public int FirstSeenIteration { get; init; }
    public int LastSeenIteration { get; set; }
    public List<string> Sources { get; init; } = new();
    public List<string> BlockReasons { get; init; } = new();
    public List<string> SampleUrls { get; init; } = new();
}

/// <summary>
/// A suggestion to add a host to scope.
/// </summary>
public sealed class ScopeSuggestion
{
    public string Host { get; init; } = string.Empty;
    public string Pattern { get; init; } = string.Empty;
    public HostCategory Category { get; init; }
    public SuggestionValue Value { get; set; }
    public string Reason { get; set; } = string.Empty;
    public int AttemptCount { get; init; }
    public int BlockedCount { get; init; }
    public List<string> Sources { get; init; } = new();
    public List<string> SampleUrls { get; init; } = new();
}

/// <summary>
/// Category of discovered host.
/// </summary>
public enum HostCategory
{
    Unknown,
    Api,
    Auth,
    Admin,
    Cdn,
    Staging,
    Web,
    Mail
}

/// <summary>
/// Value/priority of scope suggestion.
/// </summary>
public enum SuggestionValue
{
    Low,
    Medium,
    High
}

/// <summary>
/// JSON serialization context.
/// </summary>
[JsonSerializable(typeof(List<DiscoveredHost>))]
[JsonSerializable(typeof(DiscoveredHost))]
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
public partial class ScopeLearningJsonContext : JsonSerializerContext { }
