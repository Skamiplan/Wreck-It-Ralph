namespace WreckItRalph.Models;

/// <summary>
/// Configuration for multi-target security testing.
/// </summary>
public sealed record MultiTargetConfig
{
    /// <summary>
    /// All targets in this engagement.
    /// </summary>
    public List<Target> Targets { get; init; } = new();

    /// <summary>
    /// The primary target (first in list or explicitly marked).
    /// </summary>
    public Target? PrimaryTarget => Targets.FirstOrDefault(t => t.IsPrimary) ?? Targets.FirstOrDefault();

    /// <summary>
    /// All API targets.
    /// </summary>
    public IEnumerable<Target> ApiTargets => Targets.Where(t => t.Type == TargetType.Api);

    /// <summary>
    /// All frontend targets.
    /// </summary>
    public IEnumerable<Target> FrontendTargets => Targets.Where(t =>
        t.Type == TargetType.WebApplication || t.Type == TargetType.SinglePageApp);

    /// <summary>
    /// Combined in-scope patterns from all targets.
    /// </summary>
    public List<string> CombinedInScope => Targets.SelectMany(t => t.InScope).Distinct().ToList();

    /// <summary>
    /// Combined out-of-scope patterns from all targets.
    /// </summary>
    public List<string> CombinedOutOfScope => Targets.SelectMany(t => t.OutOfScope).Distinct().ToList();

    /// <summary>
    /// Shared testing phases across all targets.
    /// </summary>
    public List<TestingPhase> TestingPhases { get; init; } = new();

    /// <summary>
    /// Whether this is a multi-target engagement.
    /// </summary>
    public bool IsMultiTarget => Targets.Count > 1;

    /// <summary>
    /// Get target by name.
    /// </summary>
    public Target? GetTarget(string name) =>
        Targets.FirstOrDefault(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Get targets that depend on the given target.
    /// </summary>
    public IEnumerable<Target> GetDependents(Target target) =>
        Targets.Where(t => t.DependsOn.Contains(target.Name, StringComparer.OrdinalIgnoreCase));
}

/// <summary>
/// Represents a target for security testing.
/// </summary>
public sealed record Target
{
    /// <summary>
    /// Unique identifier for this target (derived from name).
    /// </summary>
    public string Id => Name.ToLowerInvariant().Replace(" ", "-");

    /// <summary>
    /// Name of the target application.
    /// </summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>
    /// Base URL of the target.
    /// </summary>
    public string BaseUrl { get; init; } = string.Empty;

    /// <summary>
    /// Type of target application.
    /// </summary>
    public TargetType Type { get; init; } = TargetType.WebApplication;

    /// <summary>
    /// Whether this is the primary target.
    /// </summary>
    public bool IsPrimary { get; init; }

    /// <summary>
    /// Names of other targets this depends on (e.g., Frontend depends on API).
    /// </summary>
    public List<string> DependsOn { get; init; } = new();

    /// <summary>
    /// Authentication configuration.
    /// </summary>
    public AuthConfig? Authentication { get; init; }

    /// <summary>
    /// URL patterns that are in-scope for testing.
    /// Supports wildcards (*).
    /// </summary>
    public List<string> InScope { get; init; } = new();

    /// <summary>
    /// URL patterns that are out-of-scope (excluded from testing).
    /// Supports wildcards (*).
    /// </summary>
    public List<string> OutOfScope { get; init; } = new();

    /// <summary>
    /// HTTP methods that are out-of-scope (e.g., DELETE).
    /// </summary>
    public List<string> ExcludedMethods { get; init; } = new();

    /// <summary>
    /// Custom headers to include with all requests.
    /// </summary>
    public Dictionary<string, string> CustomHeaders { get; init; } = new();

    /// <summary>
    /// Testing phases to execute.
    /// </summary>
    public List<TestingPhase> TestingPhases { get; init; } = new();

    /// <summary>
    /// Notes about the target.
    /// </summary>
    public string? Notes { get; init; }
}

/// <summary>
/// Type of target application.
/// </summary>
public enum TargetType
{
    WebApplication,
    Api,
    SinglePageApp,
    MobileBackend
}

/// <summary>
/// Authentication configuration for a target.
/// </summary>
public sealed record AuthConfig
{
    /// <summary>
    /// Type of authentication.
    /// </summary>
    public AuthType Type { get; init; } = AuthType.None;

    /// <summary>
    /// Login URL for form-based auth.
    /// </summary>
    public string? LoginUrl { get; init; }

    /// <summary>
    /// Username field name (for form-based auth).
    /// </summary>
    public string? UsernameField { get; init; }

    /// <summary>
    /// Password field name (for form-based auth).
    /// </summary>
    public string? PasswordField { get; init; }

    /// <summary>
    /// Username value (can be placeholder).
    /// </summary>
    public string? Username { get; init; }

    /// <summary>
    /// Password value (can be placeholder or env var reference).
    /// </summary>
    public string? Password { get; init; }

    /// <summary>
    /// API key for API auth.
    /// </summary>
    public string? ApiKey { get; init; }

    /// <summary>
    /// Header name for API key.
    /// </summary>
    public string? ApiKeyHeader { get; init; }

    /// <summary>
    /// Bearer token for OAuth/JWT auth.
    /// </summary>
    public string? BearerToken { get; init; }

    /// <summary>
    /// Cookie string for session-based auth.
    /// </summary>
    public string? SessionCookie { get; init; }
}

/// <summary>
/// Type of authentication.
/// </summary>
public enum AuthType
{
    None,
    FormLogin,
    BasicAuth,
    ApiKey,
    BearerToken,
    SessionCookie
}

/// <summary>
/// A testing phase with completion status.
/// </summary>
public sealed record TestingPhase
{
    /// <summary>
    /// Name of the phase.
    /// </summary>
    public string Name { get; init; } = string.Empty;

    /// <summary>
    /// Whether this phase is complete.
    /// </summary>
    public bool Completed { get; init; }

    /// <summary>
    /// Description of what this phase tests.
    /// </summary>
    public string? Description { get; init; }
}
