using System.Text.Json;
using System.Text.Json.Serialization;
using WreckItRalph.Common;
using WreckItRalph.Hooks.Models;
using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Parses typed JSON objects (WRECK_STATUS, WRECK_FINDING, WRECK_LEARNED) from Claude's output.
/// Scans for typed JSON objects: {"type":"WRECK_STATUS",...} on their own line.
/// </summary>
public sealed class WreckStatusParser : IWreckStatusParser
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true
    };

    /// <summary>
    /// Extracts all valid JSON objects from output text.
    /// Splits by newlines and tries to parse each line that starts with '{'.
    /// Returns a list of (rawJson, parsedElement) tuples for objects that have a "type" field.
    /// </summary>
    private static List<(string Json, JsonElement Element)> ExtractTypedJsonObjects(string output)
    {
        var results = new List<(string, JsonElement)>();

        // Normalize line endings
        output = output.Replace("\r\n", "\n");

        var lines = output.Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0 || line[0] != '{')
                continue;

            // Try to parse this line as JSON directly
            try
            {
                var doc = JsonDocument.Parse(line);
                var root = doc.RootElement;
                if (root.TryGetProperty("type", out _))
                {
                    results.Add((line, root.Clone()));
                }
            }
            catch (JsonException)
            {
                // Line alone isn't valid JSON - could be split across multiple lines.
                // Accumulate lines starting from this { until we have balanced braces.
                var accumulated = line;
                var braceDepth = CountBraceBalance(line);

                if (braceDepth > 0)
                {
                    for (var j = i + 1; j < lines.Length && braceDepth > 0; j++)
                    {
                        accumulated += lines[j].Trim();
                        braceDepth += CountBraceBalance(lines[j]);
                    }

                    // Try to parse the accumulated text
                    try
                    {
                        var doc = JsonDocument.Parse(accumulated);
                        var root = doc.RootElement;
                        if (root.TryGetProperty("type", out _))
                        {
                            results.Add((accumulated, root.Clone()));
                        }
                    }
                    catch (JsonException)
                    {
                        // Not valid JSON even after accumulating, skip
                    }
                }
            }
        }

        return results;
    }

    private static int CountBraceBalance(string text)
    {
        var depth = 0;
        var inString = false;
        var escaped = false;

        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];

            if (escaped)
            {
                escaped = false;
                continue;
            }

            if (c == '\\' && inString)
            {
                escaped = true;
                continue;
            }

            if (c == '"')
            {
                inString = !inString;
                continue;
            }

            if (!inString)
            {
                if (c == '{') depth++;
                else if (c == '}') depth--;
            }
        }

        return depth;
    }

    public WreckStatusBlock? ParseStatus(string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return null;

        // Primary: look for typed JSON objects
        var typedObjects = ExtractTypedJsonObjects(output);
        var statusObjects = typedObjects
            .Where(o =>
            {
                var typeProp = o.Element.GetProperty("type").GetString();
                return typeProp != null && typeProp.Equals("WRECK_STATUS", StringComparison.OrdinalIgnoreCase);
            })
            .ToList();

        if (statusObjects.Count == 0)
            return null;

        // Last match is authoritative
        var last = statusObjects[^1];
        return DeserializeStatus(last.Json);
    }

    private static WreckStatusBlock? DeserializeStatus(string json)
    {
        try
        {
            var dto = JsonSerializer.Deserialize<WreckStatusJson>(json, JsonOptions);
            if (dto == null)
                return null;

            return new WreckStatusBlock
            {
                Phase = TestingPhaseTypeExtensions.Parse(dto.Phase),
                RawPhase = dto.Phase,
                Status = dto.Status,
                NewFindingsThisLoop = dto.NewFindings,
                HighestSeverity = SeverityExtensions.Parse(dto.HighestSeverity),
                EndpointsTested = dto.EndpointsTested,
                EndpointsDiscovered = dto.EndpointsDiscovered,
                ExitSignal = dto.ExitSignal,
                SessionExpired = dto.SessionExpired,
                Recommendation = dto.Recommendation
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public IReadOnlyList<Finding> ParseFindings(string output, int iteration)
    {
        var findings = new List<Finding>();

        if (string.IsNullOrWhiteSpace(output))
            return findings;

        // Primary: look for typed JSON objects
        var typedObjects = ExtractTypedJsonObjects(output);
        var findingObjects = typedObjects
            .Where(o =>
            {
                var typeProp = o.Element.GetProperty("type").GetString();
                return typeProp != null && typeProp.Equals("WRECK_FINDING", StringComparison.OrdinalIgnoreCase);
            })
            .ToList();

        foreach (var obj in findingObjects)
        {
            var finding = DeserializeFinding(obj.Json, iteration);
            if (finding != null)
                findings.Add(finding);
        }

        return findings;
    }

    private static Finding? DeserializeFinding(string json, int iteration)
    {
        try
        {
            var dto = JsonSerializer.Deserialize<WreckFindingJson>(json, JsonOptions);
            if (dto == null || string.IsNullOrWhiteSpace(dto.Title))
                return null;

            var screenshotPath = ResolveScreenshotPath(dto.Screenshot);

            return new Finding
            {
                Title = dto.Title,
                Severity = SeverityExtensions.Parse(dto.Severity),
                Category = dto.Category,
                Url = dto.Url,
                Parameter = dto.Parameter,
                Payload = dto.Payload,
                Description = dto.Description,
                Evidence = dto.Evidence,
                ScreenshotPath = screenshotPath,
                Reproduction = dto.Reproduction,
                Recommendation = dto.Recommendation,
                Cwe = dto.Cwe,
                OwaspCategory = dto.Owasp,
                WstgId = dto.Wstg,
                Confidence = dto.Confidence,
                DiscoveredInIteration = iteration,
                DiscoveredAt = DateTime.Now,
                Request = dto.Request,
                Response = dto.Response,
                InjectionPoint = dto.InjectionPoint
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public IReadOnlyList<LearnedSkill> ParseLearnedSkills(string output, int iteration)
    {
        var skills = new List<LearnedSkill>();

        if (string.IsNullOrWhiteSpace(output))
            return skills;

        // Primary: look for typed JSON objects
        var typedObjects = ExtractTypedJsonObjects(output);
        var learnedObjects = typedObjects
            .Where(o =>
            {
                var typeProp = o.Element.GetProperty("type").GetString();
                return typeProp != null && typeProp.Equals("WRECK_LEARNED", StringComparison.OrdinalIgnoreCase);
            })
            .ToList();

        foreach (var obj in learnedObjects)
        {
            var skill = DeserializeSkill(obj.Json, iteration);
            if (skill != null)
                skills.Add(skill);
        }

        return skills;
    }

    private static LearnedSkill? DeserializeSkill(string json, int iteration)
    {
        try
        {
            var dto = JsonSerializer.Deserialize<WreckLearnedJson>(json, JsonOptions);
            if (dto == null || string.IsNullOrWhiteSpace(dto.SkillName))
                return null;

            var category = DetermineSkillCategory(dto.SkillName, dto.SkillDescription, dto.SkillContent);

            return new LearnedSkill
            {
                Name = SanitizeSkillName(dto.SkillName),
                Description = dto.SkillDescription,
                Content = dto.SkillContent,
                Category = category,
                LearnedAt = iteration,
                Timestamp = DateTime.UtcNow,
                Source = "claude",
                Confidence = 1.0,
                IsActive = true
            };
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string SanitizeSkillName(string name)
    {
        return name
            .ToLowerInvariant()
            .Trim()
            .Replace(" ", "-")
            .Replace("_", "-")
            .Replace("--", "-");
    }

    private static string DetermineSkillCategory(string name, string description, string content)
    {
        var combined = $"{name} {description} {content}".ToLowerInvariant();

        if (combined.Contains("waf") || combined.Contains("firewall") || combined.Contains("bypass"))
            return "waf-bypass";
        if (combined.Contains("auth") || combined.Contains("login") || combined.Contains("session"))
            return "authentication";
        if (combined.Contains("sql") || combined.Contains("injection") || combined.Contains("xss"))
            return "injection";
        if (combined.Contains("idor") || combined.Contains("access") || combined.Contains("privilege"))
            return "access-control";
        if (combined.Contains("api") || combined.Contains("endpoint") || combined.Contains("rest"))
            return "api";
        if (combined.Contains("encoding") || combined.Contains("payload") || combined.Contains("evasion"))
            return "evasion";

        return "general";
    }

    private static string? ResolveScreenshotPath(string? filename)
    {
        if (string.IsNullOrWhiteSpace(filename) ||
            filename.Equals("N/A", StringComparison.OrdinalIgnoreCase))
            return null;

        // Clean up filename
        filename = filename.Trim();

        // If it's already a full path and exists, use it
        if (Path.IsPathRooted(filename) && File.Exists(filename))
            return filename;

        // Get just the filename part
        var justFilename = Path.GetFileName(filename);

        // Try common locations
        var searchPaths = new[]
        {
            Directories.WorkingDir,
            Directories.Evidence,
            Directories.Screenshots,
            Directories.Logs,
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)
        };

        foreach (var basePath in searchPaths)
        {
            var fullPath = Path.Combine(basePath, justFilename);
            if (File.Exists(fullPath))
            {
                // Move to evidence directory if not already there
                var evidenceDir = Directories.Evidence;
                Directory.CreateDirectory(evidenceDir);

                var destPath = Path.Combine(evidenceDir, justFilename);
                if (fullPath != destPath)
                {
                    try
                    {
                        File.Copy(fullPath, destPath, overwrite: true);
                        return destPath;
                    }
                    catch
                    {
                        return fullPath;
                    }
                }
                return fullPath;
            }
        }

        // Not found - return the filename anyway so it's recorded
        return Path.Combine(Directories.Evidence, justFilename);
    }
}

/// <summary>
/// Interface for status parsing.
/// </summary>
public interface IWreckStatusParser
{
    /// <summary>
    /// Parse the WRECK_STATUS block from output.
    /// </summary>
    WreckStatusBlock? ParseStatus(string output);

    /// <summary>
    /// Parse all WRECK_FINDING blocks from output.
    /// </summary>
    IReadOnlyList<Finding> ParseFindings(string output, int iteration);

    /// <summary>
    /// Parse all WRECK_LEARNED blocks from output.
    /// </summary>
    IReadOnlyList<LearnedSkill> ParseLearnedSkills(string output, int iteration);
}

// ===== JSON DTOs =====

/// <summary>
/// JSON DTO for WRECK_STATUS blocks.
/// </summary>
public sealed record WreckStatusJson
{
    [JsonPropertyName("type")] public string Type { get; init; } = "";
    [JsonPropertyName("phase")] public string Phase { get; init; } = "";
    [JsonPropertyName("status")] public string Status { get; init; } = "";
    [JsonPropertyName("newFindings")] public int NewFindings { get; init; }
    [JsonPropertyName("highestSeverity")] public string HighestSeverity { get; init; } = "";
    [JsonPropertyName("endpointsTested")] public int EndpointsTested { get; init; }
    [JsonPropertyName("endpointsDiscovered")] public int EndpointsDiscovered { get; init; }
    [JsonPropertyName("exitSignal")] public bool ExitSignal { get; init; }
    [JsonPropertyName("sessionExpired")] public bool SessionExpired { get; init; }
    [JsonPropertyName("recommendation")] public string Recommendation { get; init; } = "";
}

/// <summary>
/// JSON DTO for WRECK_FINDING blocks.
/// </summary>
public sealed record WreckFindingJson
{
    [JsonPropertyName("type")] public string Type { get; init; } = "";
    [JsonPropertyName("title")] public string Title { get; init; } = "";
    [JsonPropertyName("severity")] public string Severity { get; init; } = "";
    [JsonPropertyName("category")] public string Category { get; init; } = "";
    [JsonPropertyName("url")] public string Url { get; init; } = "";
    [JsonPropertyName("parameter")] public string? Parameter { get; init; }
    [JsonPropertyName("payload")] public string? Payload { get; init; }
    [JsonPropertyName("description")] public string Description { get; init; } = "";
    [JsonPropertyName("evidence")] public string Evidence { get; init; } = "";
    [JsonPropertyName("screenshot")] public string? Screenshot { get; init; }
    [JsonPropertyName("reproduction")] public string Reproduction { get; init; } = "";
    [JsonPropertyName("recommendation")] public string Recommendation { get; init; } = "";
    [JsonPropertyName("cwe")] public string? Cwe { get; init; }
    [JsonPropertyName("owasp")] public string? Owasp { get; init; }
    [JsonPropertyName("wstg")] public string? Wstg { get; init; }
    [JsonPropertyName("confidence")] public double Confidence { get; init; } = 1.0;
    [JsonPropertyName("request")] public string? Request { get; init; }
    [JsonPropertyName("response")] public string? Response { get; init; }
    [JsonPropertyName("injectionPoint")] public string? InjectionPoint { get; init; }
}

/// <summary>
/// JSON DTO for WRECK_LEARNED blocks.
/// </summary>
public sealed record WreckLearnedJson
{
    [JsonPropertyName("type")] public string Type { get; init; } = "";
    [JsonPropertyName("skillName")] public string SkillName { get; init; } = "";
    [JsonPropertyName("skillDescription")] public string SkillDescription { get; init; } = "";
    [JsonPropertyName("skillContent")] public string SkillContent { get; init; } = "";
}
