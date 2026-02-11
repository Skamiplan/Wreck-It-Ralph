using System.Text.Json;
using System.Text.RegularExpressions;
using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Service interface for managing reconnaissance artifacts
/// </summary>
public interface IReconArtifactService
{
    string ReconDirectory { get; }
    Task<int> ProcessIterationArtifactsAsync(int iteration, string phase, CancellationToken cancellationToken = default);
    Task CleanupArtifactsAsync(CancellationToken cancellationToken = default);
    ReconArtifactsSummary GetSummary();
    IEnumerable<ReconArtifact> GetArtifactsByIteration(int iteration);
}

/// <summary>
/// Service for detecting, organizing, and indexing reconnaissance artifacts
/// </summary>
public sealed class ReconArtifactService : IReconArtifactService
{
    private readonly string _workingDirectory;
    private readonly bool _preserveArtifacts;
    private readonly bool _verbose;
    private readonly string _reconDirectory;
    private readonly string _manifestPath;
    private ReconArtifactManifest _manifest;

    private static readonly Regex[] NetworkPatterns = new[]
    {
        new Regex(@".*_network\.(txt|json)$", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new Regex(@".*_requests\.txt$", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    };

    private static readonly Regex[] SnapshotPatterns = new[]
    {
        new Regex(@".*_snapshot\.md$", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new Regex(@".*_page\.md$", RegexOptions.IgnoreCase | RegexOptions.Compiled),
        new Regex(@".*_dom\.md$", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    };

    private static readonly Regex[] ScreenshotPatterns = new[]
    {
        new Regex(@".*(recon|page).*\.(png|jpg|jpeg)$", RegexOptions.IgnoreCase | RegexOptions.Compiled)
    };

    public string ReconDirectory => _reconDirectory;

    public ReconArtifactService(string workingDirectory, bool preserveArtifacts = true, bool verbose = false)
    {
        _workingDirectory = workingDirectory ?? throw new ArgumentNullException(nameof(workingDirectory));
        _preserveArtifacts = preserveArtifacts;
        _verbose = verbose;
        _reconDirectory = Path.Combine(_workingDirectory, "reconnaissance");
        _manifestPath = Path.Combine(_reconDirectory, "artifacts-manifest.json");
        _manifest = new ReconArtifactManifest();
    }

    public async Task<int> ProcessIterationArtifactsAsync(int iteration, string phase, CancellationToken cancellationToken = default)
    {
        // Load existing manifest
        await LoadManifestAsync(cancellationToken);

        // Create iteration directory
        var iterationDir = Path.Combine(_reconDirectory, $"iter_{iteration:D4}");
        Directory.CreateDirectory(iterationDir);

        // Detect and move artifacts
        var artifactsProcessed = await DetectAndMoveArtifactsAsync(iteration, iterationDir, cancellationToken);

        if (artifactsProcessed > 0)
        {
            // Save updated manifest
            await SaveManifestAsync(cancellationToken);
        }

        return artifactsProcessed;
    }

    private async Task<int> DetectAndMoveArtifactsAsync(int iteration, string targetDirectory, CancellationToken cancellationToken)
    {
        var count = 0;

        if (!Directory.Exists(_workingDirectory))
            return count;

        var files = Directory.GetFiles(_workingDirectory, "*.*", SearchOption.TopDirectoryOnly);

        foreach (var file in files)
        {
            var fileName = Path.GetFileName(file);
            var artifactType = DetermineArtifactType(fileName);

            if (artifactType == null)
                continue;

            // Extract page identifier from filename
            var pageIdentifier = ExtractPageIdentifier(fileName, artifactType.Value);

            // Generate new filename with timestamp
            var timestamp = DateTime.UtcNow.ToString("yyyyMMdd_HHmmss");
            var extension = Path.GetExtension(fileName);
            var newFileName = $"{artifactType.Value.ToString().ToLowerInvariant()}_{pageIdentifier}_{timestamp}{extension}";
            var newFilePath = Path.Combine(targetDirectory, newFileName);

            try
            {
                // Move file to reconnaissance directory
                File.Move(file, newFilePath, overwrite: true);

                // Get file info
                var fileInfo = new FileInfo(newFilePath);

                // Add to manifest
                var artifact = new ReconArtifact
                {
                    Id = Guid.NewGuid().ToString(),
                    FilePath = Path.GetRelativePath(_workingDirectory, newFilePath),
                    Type = artifactType.Value,
                    PageIdentifier = pageIdentifier,
                    Iteration = iteration,
                    FileSize = fileInfo.Length,
                    CapturedAt = DateTime.UtcNow,
                    OriginalFilename = fileName
                };

                _manifest.Artifacts.Add(artifact);
                count++;

                if (_verbose)
                {
                    Console.WriteLine($"  - Moved: {fileName} → {newFileName}");
                }
            }
            catch (Exception ex)
            {
                if (_verbose)
                {
                    Console.WriteLine($"  - Failed to move {fileName}: {ex.Message}");
                }
            }
        }

        return count;
    }

    private static ReconArtifactType? DetermineArtifactType(string fileName)
    {
        if (NetworkPatterns.Any(p => p.IsMatch(fileName)))
            return ReconArtifactType.Network;

        if (SnapshotPatterns.Any(p => p.IsMatch(fileName)))
            return ReconArtifactType.Snapshot;

        if (ScreenshotPatterns.Any(p => p.IsMatch(fileName)))
            return ReconArtifactType.Screenshot;

        return null;
    }

    private static string ExtractPageIdentifier(string fileName, ReconArtifactType type)
    {
        // Remove extension
        var nameWithoutExt = Path.GetFileNameWithoutExtension(fileName);

        // Try to extract meaningful page identifier
        // Examples: "homepage_network.txt" → "homepage"
        //           "product_snapshot.md" → "product"
        var parts = nameWithoutExt.Split('_', StringSplitOptions.RemoveEmptyEntries);

        if (parts.Length > 1)
        {
            // Return first part as page identifier (before type suffix)
            return parts[0];
        }

        return "page";
    }

    private async Task LoadManifestAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_manifestPath))
        {
            _manifest = new ReconArtifactManifest();
            return;
        }

        try
        {
            var json = await File.ReadAllTextAsync(_manifestPath, cancellationToken);
            _manifest = JsonSerializer.Deserialize(json, ReconArtifactJsonContext.Default.ReconArtifactManifest)
                ?? new ReconArtifactManifest();
        }
        catch
        {
            _manifest = new ReconArtifactManifest();
        }
    }

    private async Task SaveManifestAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_reconDirectory);

        _manifest.LastUpdated = DateTime.UtcNow;

        var json = JsonSerializer.Serialize(_manifest, ReconArtifactJsonContext.Default.ReconArtifactManifest);
        await File.WriteAllTextAsync(_manifestPath, json, cancellationToken);
    }

    public async Task CleanupArtifactsAsync(CancellationToken cancellationToken = default)
    {
        if (_preserveArtifacts)
            return;

        if (!Directory.Exists(_reconDirectory))
            return;

        try
        {
            Directory.Delete(_reconDirectory, recursive: true);

            if (_verbose)
            {
                Console.WriteLine("Reconnaissance artifacts cleaned up (PreserveReconArtifacts = false)");
            }
        }
        catch (Exception ex)
        {
            if (_verbose)
            {
                Console.WriteLine($"Failed to cleanup reconnaissance artifacts: {ex.Message}");
            }
        }
    }

    public ReconArtifactsSummary GetSummary()
    {
        var networkCount = _manifest.Artifacts.Count(a => a.Type == ReconArtifactType.Network);
        var snapshotCount = _manifest.Artifacts.Count(a => a.Type == ReconArtifactType.Snapshot);
        var screenshotCount = _manifest.Artifacts.Count(a => a.Type == ReconArtifactType.Screenshot);
        var otherCount = _manifest.Artifacts.Count(a => a.Type == ReconArtifactType.Other);
        var totalSize = _manifest.Artifacts.Sum(a => a.FileSize);

        return new ReconArtifactsSummary
        {
            TotalArtifacts = _manifest.Artifacts.Count,
            NetworkArtifacts = networkCount,
            SnapshotArtifacts = snapshotCount,
            ScreenshotArtifacts = screenshotCount,
            OtherArtifacts = otherCount,
            TotalSizeBytes = totalSize,
            TotalSizeFormatted = FormatBytes(totalSize)
        };
    }

    public IEnumerable<ReconArtifact> GetArtifactsByIteration(int iteration)
    {
        return _manifest.Artifacts.Where(a => a.Iteration == iteration);
    }

    private static string FormatBytes(long bytes)
    {
        string[] sizes = { "B", "KB", "MB", "GB", "TB" };
        double len = bytes;
        int order = 0;

        while (len >= 1024 && order < sizes.Length - 1)
        {
            order++;
            len /= 1024;
        }

        return $"{len:0.#} {sizes[order]}";
    }
}
