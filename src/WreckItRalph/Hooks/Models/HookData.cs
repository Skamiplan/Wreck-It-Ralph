using System.Text.Json;
using System.Text.Json.Serialization;

namespace WreckItRalph.Hooks.Models;

/// <summary>
/// JSON serialization context for hook IPC data.
/// </summary>
[JsonSerializable(typeof(LearnedSkill))]
[JsonSerializable(typeof(List<LearnedSkill>))]
[JsonSerializable(typeof(BlockedOpSummary))]
[JsonSerializable(typeof(List<BlockedOpSummary>))]
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
internal partial class HookDataJsonContext : JsonSerializerContext
{
}

/// <summary>
/// Summary of a blocked operation type for context injection.
/// </summary>
public sealed class BlockedOpSummary
{
    /// <summary>
    /// Type of block (e.g., "scope-enforcer", "rate-limiter", "payload-validator").
    /// </summary>
    [JsonPropertyName("type")]
    public string Type { get; set; } = string.Empty;

    /// <summary>
    /// Target that was blocked (URL, payload pattern, etc.).
    /// </summary>
    [JsonPropertyName("target")]
    public string Target { get; set; } = string.Empty;

    /// <summary>
    /// Number of times this was blocked.
    /// </summary>
    [JsonPropertyName("count")]
    public int Count { get; set; }
}

/// <summary>
/// A skill learned by Claude during security testing.
/// </summary>
public sealed class LearnedSkill
{
    /// <summary>
    /// Unique identifier for the skill (e.g., "waf-bypass-json").
    /// </summary>
    [JsonPropertyName("name")]
    public string Name { get; set; } = string.Empty;

    /// <summary>
    /// Short description of what the skill teaches.
    /// </summary>
    [JsonPropertyName("description")]
    public string Description { get; set; } = string.Empty;

    /// <summary>
    /// The full content/instructions of the skill.
    /// </summary>
    [JsonPropertyName("content")]
    public string Content { get; set; } = string.Empty;

    /// <summary>
    /// Iteration when this skill was learned.
    /// </summary>
    [JsonPropertyName("learnedAt")]
    public int LearnedAt { get; set; }

    /// <summary>
    /// Timestamp when this skill was learned.
    /// </summary>
    [JsonPropertyName("timestamp")]
    public DateTime Timestamp { get; set; }

    /// <summary>
    /// Source of the skill: "claude" (reported by Claude), "auto-failure" (auto-generated from repeated blocks).
    /// </summary>
    [JsonPropertyName("source")]
    public string Source { get; set; } = "claude";

    /// <summary>
    /// Number of times this skill was referenced or used.
    /// </summary>
    [JsonPropertyName("usedCount")]
    public int UsedCount { get; set; }

    /// <summary>
    /// Last iteration where this skill was used/referenced.
    /// </summary>
    [JsonPropertyName("lastUsedIteration")]
    public int LastUsedIteration { get; set; }

    /// <summary>
    /// Confidence score (0.0 to 1.0). Higher = more useful/relevant.
    /// Decays over time if not used.
    /// </summary>
    [JsonPropertyName("confidence")]
    public double Confidence { get; set; } = 1.0;

    /// <summary>
    /// Whether this skill is active. Inactive skills are hidden but not deleted.
    /// </summary>
    [JsonPropertyName("isActive")]
    public bool IsActive { get; set; } = true;

    /// <summary>
    /// Category of skill (e.g., "waf-bypass", "authentication", "injection").
    /// </summary>
    [JsonPropertyName("category")]
    public string Category { get; set; } = "general";
}
