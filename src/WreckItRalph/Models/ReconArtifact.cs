using System.Text.Json.Serialization;

namespace WreckItRalph.Models;

/// <summary>
/// Type of reconnaissance artifact collected during testing
/// </summary>
public enum ReconArtifactType
{
    Network,
    Snapshot,
    Screenshot,
    Other
}

/// <summary>
/// Metadata for a single reconnaissance artifact file
/// </summary>
public sealed class ReconArtifact
{
    [JsonPropertyName("id")]
    public required string Id { get; init; }

    [JsonPropertyName("filePath")]
    public required string FilePath { get; init; }

    [JsonPropertyName("type")]
    public required ReconArtifactType Type { get; init; }

    [JsonPropertyName("pageIdentifier")]
    public string? PageIdentifier { get; init; }

    [JsonPropertyName("iteration")]
    public required int Iteration { get; init; }

    [JsonPropertyName("fileSize")]
    public required long FileSize { get; init; }

    [JsonPropertyName("capturedAt")]
    public required DateTime CapturedAt { get; init; }

    [JsonPropertyName("originalFilename")]
    public required string OriginalFilename { get; init; }
}

/// <summary>
/// Manifest of all reconnaissance artifacts collected during a session
/// </summary>
public sealed class ReconArtifactManifest
{
    [JsonPropertyName("version")]
    public string Version { get; init; } = "1.0";

    [JsonPropertyName("lastUpdated")]
    public DateTime LastUpdated { get; set; } = DateTime.UtcNow;

    [JsonPropertyName("artifacts")]
    public List<ReconArtifact> Artifacts { get; init; } = new();
}

/// <summary>
/// Summary statistics for reconnaissance artifacts
/// </summary>
public sealed class ReconArtifactsSummary
{
    public int TotalArtifacts { get; init; }
    public int NetworkArtifacts { get; init; }
    public int SnapshotArtifacts { get; init; }
    public int ScreenshotArtifacts { get; init; }
    public int OtherArtifacts { get; init; }
    public long TotalSizeBytes { get; init; }
    public string TotalSizeFormatted { get; init; } = string.Empty;
}

/// <summary>
/// Source-generated JSON serialization context for reconnaissance artifacts
/// </summary>
[JsonSourceGenerationOptions(
    WriteIndented = true,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(ReconArtifact))]
[JsonSerializable(typeof(ReconArtifactManifest))]
[JsonSerializable(typeof(ReconArtifactType))]
internal partial class ReconArtifactJsonContext : JsonSerializerContext
{
}
