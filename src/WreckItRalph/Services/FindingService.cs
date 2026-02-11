using System.Text.Json;
using System.Text.Json.Serialization;
using WreckItRalph.Common;
using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Service for tracking, storing, and deduplicating security findings.
/// </summary>
public sealed class FindingService : IFindingService
{
    private readonly List<Finding> _findings = new();
    private readonly HashSet<string> _deduplicationKeys = new();
    private readonly HashSet<string> _titleDeduplicationKeys = new();
    private readonly string _findingsDirectory;
    private readonly object _lock = new();

    public FindingService(string? findingsDirectory = null)
    {
        _findingsDirectory = findingsDirectory ?? Directories.Findings;
        Directory.CreateDirectory(_findingsDirectory);
    }

    public IReadOnlyList<Finding> GetAllFindings()
    {
        lock (_lock)
        {
            return _findings.ToList();
        }
    }

    public IReadOnlyList<Finding> GetFindingsBySeverity(Severity severity)
    {
        lock (_lock)
        {
            return _findings.Where(f => f.Severity == severity).ToList();
        }
    }

    public IReadOnlyList<Finding> GetFindingsByCategory(string category)
    {
        lock (_lock)
        {
            return _findings.Where(f => f.Category.Equals(category, StringComparison.OrdinalIgnoreCase)).ToList();
        }
    }

    public Dictionary<Severity, int> GetFindingCountsBySeverity()
    {
        lock (_lock)
        {
            return _findings
                .GroupBy(f => f.Severity)
                .ToDictionary(g => g.Key, g => g.Count());
        }
    }

    public Dictionary<string, int> GetFindingCountsByCategory()
    {
        lock (_lock)
        {
            return _findings
                .GroupBy(f => f.Category, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        }
    }

    public bool AddFinding(Finding finding)
    {
        lock (_lock)
        {
            var key = finding.GetDeduplicationKey();

            // Check for exact duplicate (URL + param + category + payload)
            if (_deduplicationKeys.Contains(key))
            {
                return false;
            }

            // Secondary check: normalized title + category to catch same vuln reported differently
            var titleKey = GetTitleDeduplicationKey(finding);
            if (_titleDeduplicationKeys.Contains(titleKey))
            {
                return false;
            }

            _deduplicationKeys.Add(key);
            _titleDeduplicationKeys.Add(titleKey);
            _findings.Add(finding);

            return true;
        }
    }

    public int AddFindings(IEnumerable<Finding> findings)
    {
        var added = 0;
        foreach (var finding in findings)
        {
            if (AddFinding(finding))
            {
                added++;
            }
        }
        return added;
    }

    public async Task SaveFindingAsync(Finding finding, CancellationToken cancellationToken = default)
    {
        var fileName = $"{finding.DiscoveredAt:yyyyMMdd_HHmmss}_{finding.Id}_{SanitizeFileName(finding.Title)}.json";
        var filePath = Path.Combine(_findingsDirectory, fileName);

        var json = JsonSerializer.Serialize(finding, FindingJsonContext.Default.Finding);
        await File.WriteAllTextAsync(filePath, json, cancellationToken);
    }

    public async Task SaveAllFindingsAsync(CancellationToken cancellationToken = default)
    {
        List<Finding> findingsToSave;
        lock (_lock)
        {
            findingsToSave = _findings.ToList();
        }

        foreach (var finding in findingsToSave)
        {
            await SaveFindingAsync(finding, cancellationToken);
        }
    }

    public async Task LoadFindingsAsync(CancellationToken cancellationToken = default)
    {
        if (!Directory.Exists(_findingsDirectory))
            return;

        var files = Directory.GetFiles(_findingsDirectory, "*.json");
        foreach (var file in files)
        {
            try
            {
                var json = await File.ReadAllTextAsync(file, cancellationToken);
                var finding = JsonSerializer.Deserialize(json, FindingJsonContext.Default.Finding);
                if (finding != null)
                {
                    AddFinding(finding);
                }
            }
            catch
            {
                // Skip malformed files
            }
        }
    }

    public Finding? MarkVerified(string findingId, bool verified, string? notes = null)
    {
        lock (_lock)
        {
            var index = _findings.FindIndex(f => f.Id == findingId);
            if (index < 0)
                return null;

            var updated = _findings[index] with
            {
                Verified = verified,
                VerificationNotes = notes
            };

            _findings[index] = updated;
            return updated;
        }
    }

    public bool UpdateFinding(Finding updated)
    {
        lock (_lock)
        {
            var index = _findings.FindIndex(f => f.Id == updated.Id);
            if (index < 0)
                return false;

            _findings[index] = updated;
            return true;
        }
    }

    public Severity GetHighestSeverity()
    {
        lock (_lock)
        {
            if (_findings.Count == 0)
                return Severity.Info;

            return _findings.Max(f => f.Severity);
        }
    }

    /// <summary>
    /// Creates a normalized title-based key for secondary deduplication.
    /// Catches the same vulnerability reported with different URLs/payloads.
    /// </summary>
    private static string GetTitleDeduplicationKey(Finding finding)
    {
        // Normalize: lowercase, strip non-alphanumeric, collapse whitespace
        var normalized = System.Text.RegularExpressions.Regex.Replace(
            finding.Title.ToLowerInvariant(), @"[^a-z0-9\s]", "");
        normalized = System.Text.RegularExpressions.Regex.Replace(normalized.Trim(), @"\s+", " ");
        return $"{normalized}|{finding.Category.ToLowerInvariant()}";
    }

    private static string SanitizeFileName(string name)
    {
        var sanitized = name.ToLowerInvariant()
            .Replace(' ', '_')
            .Replace('/', '_')
            .Replace('\\', '_');

        // Remove invalid characters
        var invalidChars = Path.GetInvalidFileNameChars();
        foreach (var c in invalidChars)
        {
            sanitized = sanitized.Replace(c.ToString(), "");
        }

        // Limit length
        if (sanitized.Length > 50)
            sanitized = sanitized[..50];

        return sanitized;
    }
}

/// <summary>
/// Interface for finding service.
/// </summary>
public interface IFindingService
{
    /// <summary>
    /// Get all findings.
    /// </summary>
    IReadOnlyList<Finding> GetAllFindings();

    /// <summary>
    /// Get findings by severity.
    /// </summary>
    IReadOnlyList<Finding> GetFindingsBySeverity(Severity severity);

    /// <summary>
    /// Get findings by category.
    /// </summary>
    IReadOnlyList<Finding> GetFindingsByCategory(string category);

    /// <summary>
    /// Get finding counts grouped by severity.
    /// </summary>
    Dictionary<Severity, int> GetFindingCountsBySeverity();

    /// <summary>
    /// Get finding counts grouped by category.
    /// </summary>
    Dictionary<string, int> GetFindingCountsByCategory();

    /// <summary>
    /// Add a finding (returns false if duplicate).
    /// </summary>
    bool AddFinding(Finding finding);

    /// <summary>
    /// Add multiple findings (returns count added).
    /// </summary>
    int AddFindings(IEnumerable<Finding> findings);

    /// <summary>
    /// Save a finding to disk.
    /// </summary>
    Task SaveFindingAsync(Finding finding, CancellationToken cancellationToken = default);

    /// <summary>
    /// Save all findings to disk.
    /// </summary>
    Task SaveAllFindingsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Load findings from disk.
    /// </summary>
    Task LoadFindingsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Mark a finding as verified.
    /// </summary>
    Finding? MarkVerified(string findingId, bool verified, string? notes = null);

    /// <summary>
    /// Update a finding in place.
    /// </summary>
    bool UpdateFinding(Finding updated);

    /// <summary>
    /// Get highest severity of all findings.
    /// </summary>
    Severity GetHighestSeverity();
}

/// <summary>
/// JSON serialization context for findings.
/// </summary>
[JsonSerializable(typeof(Finding))]
[JsonSerializable(typeof(List<Finding>))]
public partial class FindingJsonContext : JsonSerializerContext
{
}
