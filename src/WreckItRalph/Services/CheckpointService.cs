using System.Text.Json;
using System.Text.Json.Serialization;
using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Saves and restores checkpoints for crash recovery.
/// </summary>
public sealed class CheckpointService : ICheckpointService
{
    private readonly string _checkpointDirectory;
    private readonly bool _verbose;

    public CheckpointService(string workingDirectory, bool verbose = false)
    {
        _checkpointDirectory = Path.Combine(workingDirectory, "logs", "checkpoints");
        _verbose = verbose;
        Directory.CreateDirectory(_checkpointDirectory);
    }

    private string CurrentCheckpointPath => Path.Combine(_checkpointDirectory, "current.json");
    private string BackupCheckpointPath => Path.Combine(_checkpointDirectory, "backup.json");

    public async Task SaveCheckpointAsync(Checkpoint checkpoint, CancellationToken cancellationToken = default)
    {
        // Backup current before overwriting
        if (File.Exists(CurrentCheckpointPath))
        {
            File.Copy(CurrentCheckpointPath, BackupCheckpointPath, overwrite: true);
        }

        var json = JsonSerializer.Serialize(checkpoint, CheckpointJsonContext.Default.Checkpoint);
        await File.WriteAllTextAsync(CurrentCheckpointPath, json, cancellationToken);

        if (_verbose)
        {
            Console.Error.WriteLine($"[Checkpoint] Saved iteration {checkpoint.Iteration} - {checkpoint.Phase}");
        }
    }

    public async Task<Checkpoint?> LoadLastCheckpointAsync(CancellationToken cancellationToken = default)
    {
        // Try current first, fall back to backup
        var path = File.Exists(CurrentCheckpointPath) ? CurrentCheckpointPath :
                   File.Exists(BackupCheckpointPath) ? BackupCheckpointPath : null;

        if (path == null)
            return null;

        try
        {
            var json = await File.ReadAllTextAsync(path, cancellationToken);
            var checkpoint = JsonSerializer.Deserialize(json, CheckpointJsonContext.Default.Checkpoint);

            if (checkpoint != null && _verbose)
            {
                Console.Error.WriteLine($"[Checkpoint] Loaded iteration {checkpoint.Iteration} from {Path.GetFileName(path)}");
            }

            return checkpoint;
        }
        catch (Exception ex)
        {
            if (_verbose)
            {
                Console.Error.WriteLine($"[Checkpoint] Failed to load: {ex.Message}");
            }

            // Try backup if current failed
            if (path == CurrentCheckpointPath && File.Exists(BackupCheckpointPath))
            {
                try
                {
                    var json = await File.ReadAllTextAsync(BackupCheckpointPath, cancellationToken);
                    return JsonSerializer.Deserialize(json, CheckpointJsonContext.Default.Checkpoint);
                }
                catch
                {
                    return null;
                }
            }

            return null;
        }
    }

    public void ClearCheckpoints()
    {
        if (File.Exists(CurrentCheckpointPath))
            File.Delete(CurrentCheckpointPath);
        if (File.Exists(BackupCheckpointPath))
            File.Delete(BackupCheckpointPath);
    }

    public bool HasCheckpoint()
    {
        return File.Exists(CurrentCheckpointPath) || File.Exists(BackupCheckpointPath);
    }
}

/// <summary>
/// Interface for checkpoint service.
/// </summary>
public interface ICheckpointService
{
    /// <summary>
    /// Save a checkpoint after completing an iteration.
    /// </summary>
    Task SaveCheckpointAsync(Checkpoint checkpoint, CancellationToken cancellationToken = default);

    /// <summary>
    /// Load the last saved checkpoint for resume.
    /// </summary>
    Task<Checkpoint?> LoadLastCheckpointAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Clear all checkpoints (called on successful completion).
    /// </summary>
    void ClearCheckpoints();

    /// <summary>
    /// Check if a checkpoint exists.
    /// </summary>
    bool HasCheckpoint();
}

/// <summary>
/// Checkpoint data for crash recovery.
/// </summary>
public sealed record Checkpoint
{
    /// <summary>
    /// Last completed iteration number.
    /// </summary>
    public int Iteration { get; init; }

    /// <summary>
    /// Current testing phase.
    /// </summary>
    public string Phase { get; init; } = string.Empty;

    /// <summary>
    /// Phase status (IN_PROGRESS, COMPLETE, BLOCKED).
    /// </summary>
    public string Status { get; init; } = string.Empty;

    /// <summary>
    /// Total findings discovered so far.
    /// </summary>
    public int TotalFindings { get; init; }

    /// <summary>
    /// Total endpoints discovered.
    /// </summary>
    public int EndpointsDiscovered { get; init; }

    /// <summary>
    /// Total endpoints tested.
    /// </summary>
    public int EndpointsTested { get; init; }

    /// <summary>
    /// Highest severity found.
    /// </summary>
    public string? HighestSeverity { get; init; }

    /// <summary>
    /// Recommendation for next steps.
    /// </summary>
    public string Recommendation { get; init; } = string.Empty;

    /// <summary>
    /// List of completed phases.
    /// </summary>
    public List<string> CompletedPhases { get; init; } = new();

    /// <summary>
    /// Timestamp when checkpoint was saved.
    /// </summary>
    public DateTime SavedAt { get; init; }

    /// <summary>
    /// Target name for validation.
    /// </summary>
    public string TargetName { get; init; } = string.Empty;

    /// <summary>
    /// Targets file path for validation.
    /// </summary>
    public string TargetsFile { get; init; } = string.Empty;
}

/// <summary>
/// JSON serialization context for checkpoints.
/// </summary>
[JsonSerializable(typeof(Checkpoint))]
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
public partial class CheckpointJsonContext : JsonSerializerContext { }
