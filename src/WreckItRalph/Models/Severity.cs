namespace WreckItRalph.Models;

/// <summary>
/// Severity levels for security findings (based on CVSS-style ratings).
/// </summary>
public enum Severity
{
    /// <summary>
    /// Informational finding - not a vulnerability but useful context.
    /// </summary>
    Info = 0,

    /// <summary>
    /// Low severity - minimal security impact.
    /// </summary>
    Low = 1,

    /// <summary>
    /// Medium severity - moderate security impact.
    /// </summary>
    Medium = 2,

    /// <summary>
    /// High severity - significant security impact.
    /// </summary>
    High = 3,

    /// <summary>
    /// Critical severity - severe security impact requiring immediate attention.
    /// </summary>
    Critical = 4
}

/// <summary>
/// Extension methods for Severity enum.
/// </summary>
public static class SeverityExtensions
{
    /// <summary>
    /// Gets the display color for the severity level.
    /// </summary>
    public static string GetColor(this Severity severity) => severity switch
    {
        Severity.Critical => "red",
        Severity.High => "orangered1",
        Severity.Medium => "yellow",
        Severity.Low => "cyan",
        Severity.Info => "grey",
        _ => "white"
    };

    /// <summary>
    /// Gets the display emoji for the severity level.
    /// </summary>
    public static string GetEmoji(this Severity severity) => severity switch
    {
        Severity.Critical => "🔴",
        Severity.High => "🟠",
        Severity.Medium => "🟡",
        Severity.Low => "🔵",
        Severity.Info => "ℹ️",
        _ => "⚪"
    };

    /// <summary>
    /// Parses a severity string to enum value.
    /// </summary>
    public static Severity Parse(string value) => value.ToUpperInvariant() switch
    {
        "CRITICAL" => Severity.Critical,
        "HIGH" => Severity.High,
        "MEDIUM" => Severity.Medium,
        "LOW" => Severity.Low,
        "INFO" or "INFORMATIONAL" => Severity.Info,
        _ => Severity.Info
    };
}
