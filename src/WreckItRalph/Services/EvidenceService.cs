using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Collects and stores evidence (HTTP request/response) for findings.
/// </summary>
public sealed class EvidenceService : IEvidenceService
{
    private readonly string _evidenceDirectory;
    private readonly bool _verbose;

    public EvidenceService(string workingDirectory, bool verbose = false)
    {
        _evidenceDirectory = Path.Combine(workingDirectory, "evidence");
        _verbose = verbose;
        Directory.CreateDirectory(_evidenceDirectory);
    }

    public string EvidenceDirectory => _evidenceDirectory;

    public async Task<string?> SaveEvidenceAsync(Finding finding, Evidence evidence, CancellationToken cancellationToken = default)
    {
        if (evidence.IsEmpty)
            return null;

        // Create finding-specific directory
        var findingDir = Path.Combine(_evidenceDirectory, SanitizeFileName(finding.Id));
        Directory.CreateDirectory(findingDir);

        // Save evidence JSON
        var evidencePath = Path.Combine(findingDir, "evidence.json");
        var json = JsonSerializer.Serialize(evidence, EvidenceJsonContext.Default.Evidence);
        await File.WriteAllTextAsync(evidencePath, json, cancellationToken);

        // Save raw request if present
        if (!string.IsNullOrWhiteSpace(evidence.RawRequest))
        {
            var requestPath = Path.Combine(findingDir, "request.txt");
            await File.WriteAllTextAsync(requestPath, evidence.RawRequest, cancellationToken);
        }

        // Save raw response if present
        if (!string.IsNullOrWhiteSpace(evidence.RawResponse))
        {
            var responsePath = Path.Combine(findingDir, "response.txt");
            await File.WriteAllTextAsync(responsePath, evidence.RawResponse, cancellationToken);
        }

        // Save response body separately if large
        if (!string.IsNullOrWhiteSpace(evidence.ResponseBody) && evidence.ResponseBody.Length > 1000)
        {
            var bodyPath = Path.Combine(findingDir, "response_body.html");
            await File.WriteAllTextAsync(bodyPath, evidence.ResponseBody, cancellationToken);
        }

        if (_verbose)
        {
            Console.Error.WriteLine($"[Evidence] Saved evidence for {finding.Id} to {findingDir}");
        }

        return findingDir;
    }

    public async Task<Evidence?> LoadEvidenceAsync(string findingId, CancellationToken cancellationToken = default)
    {
        var findingDir = Path.Combine(_evidenceDirectory, SanitizeFileName(findingId));
        var evidencePath = Path.Combine(findingDir, "evidence.json");

        if (!File.Exists(evidencePath))
            return null;

        try
        {
            var json = await File.ReadAllTextAsync(evidencePath, cancellationToken);
            return JsonSerializer.Deserialize(json, EvidenceJsonContext.Default.Evidence);
        }
        catch
        {
            return null;
        }
    }

    public Evidence ParseEvidenceFromFinding(Dictionary<string, string> properties)
    {
        return new Evidence
        {
            Method = GetValue(properties, "REQUEST_METHOD"),
            Url = GetValue(properties, "REQUEST_URL"),
            RequestHeaders = ParseHeaders(GetValue(properties, "REQUEST_HEADERS")),
            RequestBody = GetValue(properties, "REQUEST_BODY"),
            StatusCode = ParseInt(GetValue(properties, "RESPONSE_STATUS")),
            ResponseHeaders = ParseHeaders(GetValue(properties, "RESPONSE_HEADERS")),
            ResponseBody = GetValue(properties, "RESPONSE_BODY"),
            RawRequest = GetValue(properties, "RAW_REQUEST"),
            RawResponse = GetValue(properties, "RAW_RESPONSE"),
            Payload = GetValue(properties, "PAYLOAD"),
            InjectionPoint = GetValue(properties, "INJECTION_POINT"),
            CapturedAt = DateTime.Now
        };
    }

    private static string? GetValue(Dictionary<string, string> props, string key)
    {
        return props.TryGetValue(key, out var value) && !string.IsNullOrWhiteSpace(value)
            ? value
            : null;
    }

    private static int? ParseInt(string? value)
    {
        return int.TryParse(value, out var result) ? result : null;
    }

    private static Dictionary<string, string>? ParseHeaders(string? headerString)
    {
        if (string.IsNullOrWhiteSpace(headerString))
            return null;

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // Parse "Header: Value" or "Header=Value" format
        foreach (var line in headerString.Split(new[] { '\n', ';' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var trimmed = line.Trim();
            var separatorIndex = trimmed.IndexOfAny(new[] { ':', '=' });
            if (separatorIndex > 0)
            {
                var key = trimmed[..separatorIndex].Trim();
                var val = trimmed[(separatorIndex + 1)..].Trim();
                if (!string.IsNullOrEmpty(key))
                {
                    headers[key] = val;
                }
            }
        }

        return headers.Count > 0 ? headers : null;
    }

    private static string SanitizeFileName(string name)
    {
        var invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(name.Length);
        foreach (var c in name)
        {
            sb.Append(invalid.Contains(c) ? '_' : c);
        }
        return sb.ToString();
    }
}

/// <summary>
/// Interface for evidence collection.
/// </summary>
public interface IEvidenceService
{
    string EvidenceDirectory { get; }
    Task<string?> SaveEvidenceAsync(Finding finding, Evidence evidence, CancellationToken cancellationToken = default);
    Task<Evidence?> LoadEvidenceAsync(string findingId, CancellationToken cancellationToken = default);
    Evidence ParseEvidenceFromFinding(Dictionary<string, string> properties);
}

/// <summary>
/// HTTP request/response evidence for a finding.
/// </summary>
public sealed record Evidence
{
    // Request
    public string? Method { get; init; }
    public string? Url { get; init; }
    public Dictionary<string, string>? RequestHeaders { get; init; }
    public string? RequestBody { get; init; }
    public string? RawRequest { get; init; }

    // Response
    public int? StatusCode { get; init; }
    public Dictionary<string, string>? ResponseHeaders { get; init; }
    public string? ResponseBody { get; init; }
    public string? RawResponse { get; init; }

    // Exploitation details
    public string? Payload { get; init; }
    public string? InjectionPoint { get; init; }

    // Metadata
    public DateTime CapturedAt { get; init; }

    [JsonIgnore]
    public bool IsEmpty => string.IsNullOrWhiteSpace(RawRequest) &&
                           string.IsNullOrWhiteSpace(RawResponse) &&
                           string.IsNullOrWhiteSpace(Url) &&
                           string.IsNullOrWhiteSpace(Payload);

    /// <summary>
    /// Format evidence as readable text for reports.
    /// </summary>
    public string ToReadableText()
    {
        var sb = new StringBuilder();

        if (!string.IsNullOrWhiteSpace(Payload))
        {
            sb.AppendLine("=== PAYLOAD ===");
            sb.AppendLine(Payload);
            sb.AppendLine();
        }

        if (!string.IsNullOrWhiteSpace(InjectionPoint))
        {
            sb.AppendLine($"Injection Point: {InjectionPoint}");
            sb.AppendLine();
        }

        if (!string.IsNullOrWhiteSpace(RawRequest))
        {
            sb.AppendLine("=== REQUEST ===");
            sb.AppendLine(RawRequest);
            sb.AppendLine();
        }
        else if (!string.IsNullOrWhiteSpace(Url))
        {
            sb.AppendLine("=== REQUEST ===");
            sb.AppendLine($"{Method ?? "GET"} {Url}");
            if (RequestHeaders != null)
            {
                foreach (var (key, value) in RequestHeaders)
                {
                    sb.AppendLine($"{key}: {value}");
                }
            }
            if (!string.IsNullOrWhiteSpace(RequestBody))
            {
                sb.AppendLine();
                sb.AppendLine(RequestBody);
            }
            sb.AppendLine();
        }

        if (!string.IsNullOrWhiteSpace(RawResponse))
        {
            sb.AppendLine("=== RESPONSE ===");
            sb.AppendLine(RawResponse.Length > 2000 ? RawResponse[..2000] + "\n... (truncated)" : RawResponse);
        }
        else if (StatusCode.HasValue)
        {
            sb.AppendLine("=== RESPONSE ===");
            sb.AppendLine($"HTTP {StatusCode}");
            if (ResponseHeaders != null)
            {
                foreach (var (key, value) in ResponseHeaders)
                {
                    sb.AppendLine($"{key}: {value}");
                }
            }
            if (!string.IsNullOrWhiteSpace(ResponseBody))
            {
                sb.AppendLine();
                var body = ResponseBody.Length > 2000 ? ResponseBody[..2000] + "\n... (truncated)" : ResponseBody;
                sb.AppendLine(body);
            }
        }

        return sb.ToString();
    }
}

/// <summary>
/// JSON serialization context for evidence.
/// </summary>
[JsonSerializable(typeof(Evidence))]
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
public partial class EvidenceJsonContext : JsonSerializerContext { }
