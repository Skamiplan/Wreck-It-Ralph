namespace WreckItRalph.Models;

/// <summary>
/// Represents a security finding discovered during testing.
/// </summary>
public sealed record Finding
{
    /// <summary>
    /// Unique identifier for this finding.
    /// </summary>
    public string Id { get; init; } = Guid.NewGuid().ToString("N")[..8];

    /// <summary>
    /// Title/summary of the finding.
    /// </summary>
    public string Title { get; init; } = string.Empty;

    /// <summary>
    /// Severity level.
    /// </summary>
    public Severity Severity { get; init; } = Severity.Info;

    /// <summary>
    /// Category of vulnerability (e.g., XSS, SQLi, IDOR, etc.).
    /// </summary>
    public string Category { get; init; } = string.Empty;

    /// <summary>
    /// Affected URL.
    /// </summary>
    public string Url { get; init; } = string.Empty;

    /// <summary>
    /// Affected parameter (if applicable).
    /// </summary>
    public string? Parameter { get; init; }

    /// <summary>
    /// Payload used to trigger the vulnerability.
    /// </summary>
    public string? Payload { get; init; }

    /// <summary>
    /// Detailed description of the vulnerability.
    /// </summary>
    public string Description { get; init; } = string.Empty;

    /// <summary>
    /// Evidence that demonstrates the vulnerability.
    /// </summary>
    public string Evidence { get; init; } = string.Empty;

    /// <summary>
    /// Steps to reproduce the vulnerability.
    /// </summary>
    public string Reproduction { get; init; } = string.Empty;

    /// <summary>
    /// Recommendation for fixing the vulnerability.
    /// </summary>
    public string Recommendation { get; init; } = string.Empty;

    /// <summary>
    /// CWE identifier (e.g., CWE-79 for XSS).
    /// </summary>
    public string? Cwe { get; init; }

    /// <summary>
    /// OWASP Top 10 2021 category (e.g., A03:2021-Injection).
    /// </summary>
    public string? OwaspCategory { get; init; }

    /// <summary>
    /// OWASP WSTG test case ID (e.g., WSTG-INPV-01).
    /// </summary>
    public string? WstgId { get; init; }

    /// <summary>
    /// Confidence level (0.0 - 1.0) that this is a true positive.
    /// </summary>
    public double Confidence { get; init; } = 1.0;

    /// <summary>
    /// Iteration in which the finding was discovered.
    /// </summary>
    public int DiscoveredInIteration { get; init; }

    /// <summary>
    /// Timestamp when the finding was discovered.
    /// </summary>
    public DateTime DiscoveredAt { get; init; } = DateTime.Now;

    /// <summary>
    /// Whether this finding has been verified.
    /// </summary>
    public bool Verified { get; init; }

    /// <summary>
    /// Notes from verification (if verified).
    /// </summary>
    public string? VerificationNotes { get; init; }

    /// <summary>
    /// Screenshot path (if evidence was captured).
    /// </summary>
    public string? ScreenshotPath { get; init; }

    /// <summary>
    /// Request that triggered the vulnerability.
    /// </summary>
    public string? Request { get; init; }

    /// <summary>
    /// Response that shows the vulnerability.
    /// </summary>
    public string? Response { get; init; }

    /// <summary>
    /// Path to evidence directory containing request/response files.
    /// </summary>
    public string? EvidencePath { get; init; }

    /// <summary>
    /// The payload/injection point used.
    /// </summary>
    public string? InjectionPoint { get; init; }

    /// <summary>
    /// Gets a hash for deduplication purposes.
    /// Based on URL, parameter, category, and payload.
    /// </summary>
    public string GetDeduplicationKey()
    {
        var key = $"{Url}|{Parameter ?? ""}|{Category}|{Payload ?? ""}";
        return Convert.ToBase64String(
            System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(key)))[..16];
    }
}
