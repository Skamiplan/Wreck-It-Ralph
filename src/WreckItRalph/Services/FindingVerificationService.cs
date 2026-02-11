using System.Text.RegularExpressions;
using WreckItRalph.Common;
using WreckItRalph.Models;

namespace WreckItRalph.Services;

/// <summary>
/// Category of security finding for verification purposes.
/// </summary>
public enum FindingCategory
{
    Unknown,
    Xss,
    Sqli,
    Idor,
    AuthBypass,
    Csrf,
    Ssrf,
    Xxe,
    Injection,
    Config,
    Info,
    Recon,
    Headers,
    Cors,
    Session,
    Crypto,
    FileUpload,
    Logic
}

/// <summary>
/// Service for verifying security findings by actively re-testing them.
/// Uses browser automation to reproduce findings and captures screenshot evidence.
/// </summary>
public sealed partial class FindingVerificationService : IFindingVerificationService
{
    private readonly IClaudeRunner _claudeRunner;
    private readonly string _evidenceDirectory;
    private readonly bool _verbose;

    [GeneratedRegex(@"---VERIFICATION---(.+?)---END_VERIFICATION---", RegexOptions.Singleline)]
    private static partial Regex VerificationBlockRegex();

    [GeneratedRegex(@"^\s*(\w+):\s*(.+?)\s*$", RegexOptions.Multiline)]
    private static partial Regex PropertyRegex();

    [GeneratedRegex(@"SCREENSHOT_TAKEN:\s*(.+\.png)", RegexOptions.IgnoreCase)]
    private static partial Regex ScreenshotRegex();

    public FindingVerificationService(IClaudeRunner claudeRunner, string? evidenceDirectory = null, bool verbose = false)
    {
        _claudeRunner = claudeRunner;
        _evidenceDirectory = evidenceDirectory ?? Directories.Evidence;
        _verbose = verbose;

        Directory.CreateDirectory(_evidenceDirectory);
    }

    public async Task<VerificationResult> VerifyFindingAsync(
        Finding finding,
        Target target,
        CancellationToken cancellationToken = default)
    {
        // Build active verification prompt with browser instructions
        var prompt = BuildActiveVerificationPrompt(finding, target);

        try
        {
            var result = await _claudeRunner.RunWithResultAsync(
                prompt,
                TimeSpan.FromMinutes(3),
                null,
                cancellationToken);

            if (!result.Success)
            {
                return new VerificationResult
                {
                    FindingId = finding.Id,
                    Verified = false,
                    Confidence = 0,
                    Reason = $"Verification failed to complete: {result.ErrorMessage}"
                };
            }

            // Parse verification result and extract screenshot path
            return ParseVerificationResult(result.Output, finding);
        }
        catch (Exception ex)
        {
            return new VerificationResult
            {
                FindingId = finding.Id,
                Verified = false,
                Confidence = 0,
                Reason = $"Verification error: {ex.Message}"
            };
        }
    }

    public async Task<IReadOnlyList<VerificationResult>> VerifyFindingsAsync(
        IReadOnlyList<Finding> findings,
        Target target,
        CancellationToken cancellationToken = default)
    {
        var results = new List<VerificationResult>();

        foreach (var finding in findings)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (ShouldVerify(finding))
            {
                var result = await VerifyFindingAsync(finding, target, cancellationToken);
                results.Add(result);

                // Delay between verifications to avoid rate limiting
                await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
            }
            else
            {
                results.Add(new VerificationResult
                {
                    FindingId = finding.Id,
                    Verified = true,
                    Confidence = finding.Confidence,
                    Reason = "Auto-verified (low-risk category or high confidence)"
                });
            }
        }

        return results;
    }

    public bool ShouldVerify(Finding finding)
    {
        // Always verify high and critical findings
        if (finding.Severity >= Severity.High)
            return true;

        // Verify findings with low confidence
        if (finding.Confidence < 0.8)
            return true;

        // Verify categories prone to false positives
        var category = ParseCategory(finding.Category);
        if (category is FindingCategory.Xss or FindingCategory.Sqli or FindingCategory.Injection)
            return true;

        // Skip verification for info/config findings
        if (finding.Severity == Severity.Info)
            return false;

        return false;
    }

    private static FindingCategory ParseCategory(string? category)
    {
        if (string.IsNullOrWhiteSpace(category))
            return FindingCategory.Unknown;

        return category.ToUpperInvariant() switch
        {
            "XSS" => FindingCategory.Xss,
            "SQLI" or "SQL_INJECTION" => FindingCategory.Sqli,
            "IDOR" => FindingCategory.Idor,
            "AUTH_BYPASS" or "AUTHBYPASS" => FindingCategory.AuthBypass,
            "CSRF" => FindingCategory.Csrf,
            "SSRF" => FindingCategory.Ssrf,
            "XXE" => FindingCategory.Xxe,
            "INJECTION" => FindingCategory.Injection,
            "CONFIG" => FindingCategory.Config,
            "INFO" => FindingCategory.Info,
            "RECON" => FindingCategory.Recon,
            "HEADERS" => FindingCategory.Headers,
            "CORS" => FindingCategory.Cors,
            "SESSION" => FindingCategory.Session,
            "CRYPTO" => FindingCategory.Crypto,
            "FILE_UPLOAD" or "FILEUPLOAD" => FindingCategory.FileUpload,
            "LOGIC" => FindingCategory.Logic,
            _ => FindingCategory.Unknown
        };
    }

    private string BuildActiveVerificationPrompt(Finding finding, Target target)
    {
        var category = ParseCategory(finding.Category);
        var categorySteps = GetCategoryVerificationSteps(category);
        var screenshotName = $"evidence_{finding.Id}_{DateTime.Now:yyyyMMdd_HHmmss}.png";
        var screenshotPath = Path.Combine(_evidenceDirectory, screenshotName).Replace("\\", "/");

        return $@"
FINDING VERIFICATION TASK

You are actively verifying a security finding by attempting to reproduce it.
Use browser automation tools to test the vulnerability.

FINDING TO VERIFY:
- ID: {finding.Id}
- Title: {finding.Title}
- Category: {finding.Category}
- Severity: {finding.Severity}
- URL: {finding.Url}
- Parameter: {finding.Parameter ?? "N/A"}
- Payload: {finding.Payload ?? "N/A"}
- Original Evidence: {finding.Evidence ?? "N/A"}
- Reproduction Steps: {finding.Reproduction ?? "N/A"}

TARGET SCOPE:
- Base URL: {target.BaseUrl}
- Stay within scope during verification

VERIFICATION STEPS:
{categorySteps}

SCREENSHOT REQUIREMENT:
- If the finding is CONFIRMED, take a screenshot as evidence
- Use: browser_take_screenshot with filename ""{screenshotName}""
- Save to: {screenshotPath}
- Include SCREENSHOT_TAKEN: {screenshotName} in your response

RESPOND WITH:
---VERIFICATION---
STATUS: CONFIRMED | NOT_REPRODUCED | INCONCLUSIVE
VERIFIED: true | false
CONFIDENCE: <0.0-1.0>
REASON: <detailed explanation of what you observed>
SCREENSHOT_TAKEN: <filename if taken, or N/A>
RECOMMENDATION: <next steps or mitigation advice>
---END_VERIFICATION---

IMPORTANT RULES:
- DO NOT discover or report new vulnerabilities
- ONLY verify this specific finding
- If you cannot reproduce, explain why (changed behavior, WAF blocking, etc.)
- Take screenshot BEFORE reporting if confirmed
";
    }

    private static string GetCategoryVerificationSteps(FindingCategory category)
    {
        return category switch
        {
            FindingCategory.Xss => @"
1. Navigate to the target URL
2. Locate the vulnerable parameter/input
3. Inject the exact payload from the finding
4. Check if the payload executes:
   - Look for alert/console output
   - Check if injected HTML renders
   - Inspect page source for unencoded payload
5. Take screenshot showing the XSS execution",

            FindingCategory.Sqli => @"
1. Navigate to the target URL
2. Inject the SQL payload into the parameter
3. Check for signs of SQL injection:
   - Database error messages
   - Unexpected data returned
   - Different response times (time-based)
   - Boolean-based response differences
5. Take screenshot of the evidence",

            FindingCategory.Idor => @"
1. Navigate to the target URL with the vulnerable ID
2. Try accessing resources with modified IDs
3. Verify if unauthorized data is returned
4. Compare responses for different IDs
5. Take screenshot showing unauthorized access",

            FindingCategory.AuthBypass => @"
1. Attempt to access the protected URL directly
2. Try the bypass technique from the finding
3. Verify if authentication is circumvented
4. Check for any access to protected content
5. Take screenshot of successful bypass",

            FindingCategory.Csrf => @"
1. Check if the action lacks CSRF protection
2. Verify token absence or improper validation
3. Check SameSite cookie attributes
4. Note: Full CSRF verification may require external request
5. Screenshot the missing protection evidence",

            FindingCategory.Ssrf => @"
1. Navigate to the vulnerable endpoint
2. Inject the SSRF payload
3. Check if internal resources are accessed
4. Look for response content from internal URLs
5. Take screenshot of SSRF evidence",

            FindingCategory.Session => @"
1. Inspect the session cookies
2. Check for missing security flags
3. Test session fixation if applicable
4. Verify session management issues
5. Screenshot the cookie details",

            FindingCategory.Cors => @"
1. Check the CORS headers on the endpoint
2. Test with different Origin headers
3. Verify if credentials are allowed
4. Check Access-Control-Allow-* headers
5. Screenshot the header response",

            FindingCategory.Config => @"
1. Navigate to or request the resource
2. Verify the misconfiguration exists
3. Document the actual vs expected behavior
4. Note any security implications
5. Screenshot the configuration evidence",

            _ => @"
1. Navigate to the target URL
2. Follow the reproduction steps from the finding
3. Observe if the vulnerability manifests
4. Document what you observe
5. Take screenshot of any evidence"
        };
    }

    private VerificationResult ParseVerificationResult(string output, Finding finding)
    {
        var verificationMatch = VerificationBlockRegex().Match(output);

        if (!verificationMatch.Success)
        {
            return new VerificationResult
            {
                FindingId = finding.Id,
                Verified = false,
                Confidence = 0,
                Reason = "Could not parse verification response"
            };
        }

        var content = verificationMatch.Groups[1].Value;
        var properties = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (Match match in PropertyRegex().Matches(content))
        {
            properties[match.Groups[1].Value] = match.Groups[2].Value;
        }

        // Parse status
        var status = properties.GetValueOrDefault("STATUS", "INCONCLUSIVE").ToUpperInvariant();
        var verified = status == "CONFIRMED" ||
                      (properties.TryGetValue("VERIFIED", out var v) &&
                       v.Equals("true", StringComparison.OrdinalIgnoreCase));

        // Parse confidence
        var confidence = properties.TryGetValue("CONFIDENCE", out var c) &&
                        double.TryParse(c, out var conf) ? conf : 0;

        // Parse reason and recommendation
        var reason = properties.GetValueOrDefault("REASON", "Unknown");
        var recommendation = properties.GetValueOrDefault("RECOMMENDATION");

        // Parse screenshot path
        string? screenshotPath = null;
        var screenshotMatch = ScreenshotRegex().Match(output);
        if (screenshotMatch.Success)
        {
            var filename = screenshotMatch.Groups[1].Value.Trim();
            if (filename != "N/A" && !string.IsNullOrWhiteSpace(filename))
            {
                screenshotPath = Path.Combine(_evidenceDirectory, filename);
                // Verify screenshot exists
                if (!File.Exists(screenshotPath))
                {
                    // Try without path prefix
                    var altPath = Path.Combine(Directories.WorkingDir, filename);
                    if (File.Exists(altPath))
                    {
                        // Move to evidence directory
                        var destPath = Path.Combine(_evidenceDirectory, Path.GetFileName(filename));
                        try
                        {
                            File.Move(altPath, destPath, overwrite: true);
                            screenshotPath = destPath;
                        }
                        catch
                        {
                            screenshotPath = altPath;
                        }
                    }
                }
            }
        }

        return new VerificationResult
        {
            FindingId = finding.Id,
            Verified = verified,
            Status = status switch
            {
                "CONFIRMED" => VerificationStatus.Confirmed,
                "NOT_REPRODUCED" => VerificationStatus.NotReproduced,
                _ => VerificationStatus.Inconclusive
            },
            Confidence = confidence,
            Reason = reason,
            Recommendation = recommendation,
            ScreenshotPath = screenshotPath,
            VerifiedAt = DateTime.Now
        };
    }
}

/// <summary>
/// Status of finding verification.
/// </summary>
public enum VerificationStatus
{
    /// <summary>Not yet verified.</summary>
    Pending,

    /// <summary>Finding was successfully reproduced.</summary>
    Confirmed,

    /// <summary>Finding could not be reproduced.</summary>
    NotReproduced,

    /// <summary>Verification was inconclusive.</summary>
    Inconclusive
}

/// <summary>
/// Result of finding verification.
/// </summary>
public sealed record VerificationResult
{
    public string? FindingId { get; init; }
    public bool Verified { get; init; }
    public VerificationStatus Status { get; init; }
    public double Confidence { get; init; }
    public string Reason { get; init; } = string.Empty;
    public string? Recommendation { get; init; }
    public string? ScreenshotPath { get; init; }
    public DateTime VerifiedAt { get; init; }
}

/// <summary>
/// Interface for finding verification service.
/// </summary>
public interface IFindingVerificationService
{
    /// <summary>
    /// Verify a single finding by actively re-testing it.
    /// </summary>
    Task<VerificationResult> VerifyFindingAsync(
        Finding finding,
        Target target,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Verify multiple findings.
    /// </summary>
    Task<IReadOnlyList<VerificationResult>> VerifyFindingsAsync(
        IReadOnlyList<Finding> findings,
        Target target,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Determine if a finding should be verified based on severity/confidence.
    /// </summary>
    bool ShouldVerify(Finding finding);
}
