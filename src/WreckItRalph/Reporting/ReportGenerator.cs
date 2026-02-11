using System.Text;
using WreckItRalph.Models;

namespace WreckItRalph.Reporting;

/// <summary>
/// Generates security assessment reports.
/// </summary>
public sealed class ReportGenerator : IReportGenerator
{
    public async Task GenerateMarkdownReportAsync(
        Target target,
        IReadOnlyList<Finding> findings,
        CoverageSummary coverage,
        string outputPath,
        CancellationToken cancellationToken = default)
    {
        var sb = new StringBuilder();
        var reportDir = Path.GetDirectoryName(outputPath) ?? ".";

        // Copy screenshot evidence files to report directory for self-contained report
        foreach (var finding in findings)
        {
            if (!string.IsNullOrEmpty(finding.ScreenshotPath) && File.Exists(finding.ScreenshotPath))
            {
                var fileName = Path.GetFileName(finding.ScreenshotPath);
                var destPath = Path.Combine(reportDir, fileName);
                try
                {
                    File.Copy(finding.ScreenshotPath, destPath, overwrite: true);
                }
                catch
                {
                    // Ignore copy failures - file may already exist or be locked
                }
            }
        }

        // Header
        sb.AppendLine("# Security Assessment Report");
        sb.AppendLine();
        sb.AppendLine($"**Target:** {target.Name}");
        sb.AppendLine($"**Base URL:** {target.BaseUrl}");
        sb.AppendLine($"**Generated:** {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine();

        // Executive Summary
        sb.AppendLine("## Executive Summary");
        sb.AppendLine();
        sb.AppendLine($"This security assessment identified **{findings.Count}** findings across the target application.");
        sb.AppendLine();

        var criticalCount = findings.Count(f => f.Severity == Severity.Critical);
        var highCount = findings.Count(f => f.Severity == Severity.High);
        var mediumCount = findings.Count(f => f.Severity == Severity.Medium);
        var lowCount = findings.Count(f => f.Severity == Severity.Low);
        var infoCount = findings.Count(f => f.Severity == Severity.Info);

        sb.AppendLine("| Severity | Count |");
        sb.AppendLine("|----------|-------|");
        sb.AppendLine($"| Critical | {criticalCount} |");
        sb.AppendLine($"| High | {highCount} |");
        sb.AppendLine($"| Medium | {mediumCount} |");
        sb.AppendLine($"| Low | {lowCount} |");
        sb.AppendLine($"| Info | {infoCount} |");
        sb.AppendLine();

        // Coverage Summary
        sb.AppendLine("## Coverage Summary");
        sb.AppendLine();
        sb.AppendLine($"- **Endpoints Tested:** {coverage.TestedEndpoints} / {coverage.TotalEndpoints} ({coverage.EndpointCoverage:F1}%)");
        sb.AppendLine($"- **Total Requests:** {coverage.TotalRequests}");
        sb.AppendLine($"- **Pages Analyzed:** {coverage.TotalPagesAnalyzed}");
        sb.AppendLine();

        // Tested Endpoints
        if (coverage.TestedEndpointsList.Count > 0 || coverage.DiscoveredEndpointsList.Count > 0)
        {
            sb.AppendLine("### Endpoints");
            sb.AppendLine();

            if (coverage.TestedEndpointsList.Count > 0)
            {
                sb.AppendLine("<details>");
                sb.AppendLine($"<summary>Tested Endpoints ({coverage.TestedEndpointsList.Count})</summary>");
                sb.AppendLine();
                foreach (var endpoint in coverage.TestedEndpointsList)
                {
                    sb.AppendLine($"- `{endpoint}`");
                }
                sb.AppendLine();
                sb.AppendLine("</details>");
                sb.AppendLine();
            }

            var untested = coverage.DiscoveredEndpointsList
                .Except(coverage.TestedEndpointsList, StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (untested.Count > 0)
            {
                sb.AppendLine("<details>");
                sb.AppendLine($"<summary>Discovered but Not Tested ({untested.Count})</summary>");
                sb.AppendLine();
                foreach (var endpoint in untested)
                {
                    sb.AppendLine($"- `{endpoint}`");
                }
                sb.AppendLine();
                sb.AppendLine("</details>");
                sb.AppendLine();
            }
        }

        // Findings by Category
        sb.AppendLine("## Findings by Category");
        sb.AppendLine();

        var byCategory = findings.GroupBy(f => f.Category).OrderByDescending(g => g.Max(f => f.Severity));
        foreach (var category in byCategory)
        {
            sb.AppendLine($"### {category.Key}");
            sb.AppendLine();
            sb.AppendLine($"**{category.Count()} finding(s)**");
            sb.AppendLine();
        }

        // Detailed Findings
        sb.AppendLine("## Detailed Findings");
        sb.AppendLine();

        var sortedFindings = findings.OrderByDescending(f => f.Severity).ThenBy(f => f.Category);
        var findingNumber = 1;

        foreach (var finding in sortedFindings)
        {
            sb.AppendLine($"### {findingNumber}. [{finding.Severity}] {finding.Title}");
            sb.AppendLine();
            sb.AppendLine($"**ID:** {finding.Id}");
            sb.AppendLine($"**Category:** {finding.Category}");
            sb.AppendLine($"**Severity:** {finding.Severity}");
            sb.AppendLine($"**Confidence:** {finding.Confidence:P0}");
            if (!string.IsNullOrEmpty(finding.Cwe))
            {
                sb.AppendLine($"**CWE:** [{finding.Cwe}](https://cwe.mitre.org/data/definitions/{finding.Cwe?.Replace("CWE-", "")}.html)");
            }
            if (!string.IsNullOrEmpty(finding.OwaspCategory))
            {
                sb.AppendLine($"**OWASP Top 10:** {finding.OwaspCategory}");
            }
            if (!string.IsNullOrEmpty(finding.WstgId))
            {
                sb.AppendLine($"**WSTG:** {finding.WstgId}");
            }
            sb.AppendLine($"**URL:** `{finding.Url}`");
            if (!string.IsNullOrEmpty(finding.Parameter))
            {
                sb.AppendLine($"**Parameter:** `{finding.Parameter}`");
            }
            sb.AppendLine();

            sb.AppendLine("#### Description");
            sb.AppendLine();
            sb.AppendLine(finding.Description);
            sb.AppendLine();

            if (!string.IsNullOrEmpty(finding.Payload))
            {
                sb.AppendLine("#### Payload");
                sb.AppendLine();
                sb.AppendLine("```");
                sb.AppendLine(finding.Payload);
                sb.AppendLine("```");
                sb.AppendLine();
            }

            if (!string.IsNullOrEmpty(finding.Evidence))
            {
                sb.AppendLine("#### Evidence");
                sb.AppendLine();
                sb.AppendLine(finding.Evidence);
                sb.AppendLine();
            }

            if (!string.IsNullOrEmpty(finding.Reproduction))
            {
                sb.AppendLine("#### Steps to Reproduce");
                sb.AppendLine();
                sb.AppendLine(finding.Reproduction);
                sb.AppendLine();
            }

            if (!string.IsNullOrEmpty(finding.Recommendation))
            {
                sb.AppendLine("#### Recommendation");
                sb.AppendLine();
                sb.AppendLine(finding.Recommendation);
                sb.AppendLine();
            }

            // Verification status and evidence
            if (finding.Verified)
            {
                sb.AppendLine("#### Verification");
                sb.AppendLine();
                sb.AppendLine("✅ **Verified:** This finding has been independently confirmed.");
                if (!string.IsNullOrEmpty(finding.VerificationNotes))
                {
                    sb.AppendLine();
                    sb.AppendLine($"*{finding.VerificationNotes}*");
                }
                sb.AppendLine();
            }

            // Screenshot evidence
            if (!string.IsNullOrEmpty(finding.ScreenshotPath) && File.Exists(finding.ScreenshotPath))
            {
                sb.AppendLine("#### Screenshot Evidence");
                sb.AppendLine();
                var relativePath = Path.GetFileName(finding.ScreenshotPath);
                sb.AppendLine($"![Evidence Screenshot]({relativePath})");
                sb.AppendLine();
            }

            // HTTP evidence (Request/Response)
            if (!string.IsNullOrEmpty(finding.Request) || !string.IsNullOrEmpty(finding.Response))
            {
                sb.AppendLine("#### HTTP Evidence");
                sb.AppendLine();

                if (!string.IsNullOrEmpty(finding.InjectionPoint))
                {
                    sb.AppendLine($"**Injection Point:** {finding.InjectionPoint}");
                    sb.AppendLine();
                }

                if (!string.IsNullOrEmpty(finding.Request))
                {
                    sb.AppendLine("<details>");
                    sb.AppendLine("<summary>Request</summary>");
                    sb.AppendLine();
                    sb.AppendLine("```http");
                    sb.AppendLine(finding.Request);
                    sb.AppendLine("```");
                    sb.AppendLine("</details>");
                    sb.AppendLine();
                }

                if (!string.IsNullOrEmpty(finding.Response))
                {
                    var response = finding.Response.Length > 3000
                        ? finding.Response[..3000] + "\n... (truncated)"
                        : finding.Response;
                    sb.AppendLine("<details>");
                    sb.AppendLine("<summary>Response</summary>");
                    sb.AppendLine();
                    sb.AppendLine("```http");
                    sb.AppendLine(response);
                    sb.AppendLine("```");
                    sb.AppendLine("</details>");
                    sb.AppendLine();
                }
            }

            // Evidence directory
            if (!string.IsNullOrEmpty(finding.EvidencePath) && Directory.Exists(finding.EvidencePath))
            {
                sb.AppendLine($"📁 *Full evidence saved to: `{finding.EvidencePath}`*");
                sb.AppendLine();
            }

            sb.AppendLine("---");
            sb.AppendLine();
            findingNumber++;
        }

        // Footer
        sb.AppendLine("## Appendix");
        sb.AppendLine();
        sb.AppendLine("### Scope");
        sb.AppendLine();
        sb.AppendLine("**In-Scope:**");
        foreach (var pattern in target.InScope)
        {
            sb.AppendLine($"- `{pattern}`");
        }
        sb.AppendLine();
        sb.AppendLine("**Out-of-Scope:**");
        foreach (var pattern in target.OutOfScope)
        {
            sb.AppendLine($"- `{pattern}`");
        }
        sb.AppendLine();
        sb.AppendLine("---");
        sb.AppendLine();
        sb.AppendLine("*Report generated by Wreck-It Ralph Security Testing Agent*");

        await File.WriteAllTextAsync(outputPath, sb.ToString(), cancellationToken);
    }

    public async Task GenerateHtmlReportAsync(
        Target target,
        IReadOnlyList<Finding> findings,
        CoverageSummary coverage,
        string outputPath,
        CancellationToken cancellationToken = default)
    {
        var sb = new StringBuilder();
        var reportDir = Path.GetDirectoryName(outputPath) ?? ".";

        // Copy screenshot evidence files to report directory for self-contained HTML
        var copiedScreenshots = new Dictionary<string, string>();
        foreach (var finding in findings)
        {
            if (!string.IsNullOrEmpty(finding.ScreenshotPath) && File.Exists(finding.ScreenshotPath))
            {
                var fileName = Path.GetFileName(finding.ScreenshotPath);
                var destPath = Path.Combine(reportDir, fileName);

                // Only copy if not already copied (avoid duplicates)
                if (!copiedScreenshots.ContainsKey(finding.ScreenshotPath))
                {
                    try
                    {
                        File.Copy(finding.ScreenshotPath, destPath, overwrite: true);
                        copiedScreenshots[finding.ScreenshotPath] = fileName;
                    }
                    catch
                    {
                        // If copy fails, we'll still try to reference the file
                        copiedScreenshots[finding.ScreenshotPath] = fileName;
                    }
                }
            }
        }

        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("    <meta charset=\"UTF-8\">");
        sb.AppendLine("    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">");
        sb.AppendLine($"    <title>Security Assessment - {EscapeHtml(target.Name)}</title>");
        sb.AppendLine("    <style>");
        sb.AppendLine(GetCssStyles());
        sb.AppendLine("    </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");

        // Header
        sb.AppendLine("<div class=\"header\">");
        sb.AppendLine("    <h1>Security Assessment Report</h1>");
        sb.AppendLine($"    <p class=\"subtitle\">{EscapeHtml(target.Name)} - {target.BaseUrl}</p>");
        sb.AppendLine($"    <p class=\"date\">Generated: {DateTime.Now:yyyy-MM-dd HH:mm:ss}</p>");
        sb.AppendLine("</div>");

        // Summary Cards
        var criticalCount = findings.Count(f => f.Severity == Severity.Critical);
        var highCount = findings.Count(f => f.Severity == Severity.High);
        var mediumCount = findings.Count(f => f.Severity == Severity.Medium);
        var lowCount = findings.Count(f => f.Severity == Severity.Low);
        var infoCount = findings.Count(f => f.Severity == Severity.Info);

        sb.AppendLine("<div class=\"summary-cards\">");
        sb.AppendLine($"    <div class=\"card critical\"><div class=\"count\">{criticalCount}</div><div class=\"label\">Critical</div></div>");
        sb.AppendLine($"    <div class=\"card high\"><div class=\"count\">{highCount}</div><div class=\"label\">High</div></div>");
        sb.AppendLine($"    <div class=\"card medium\"><div class=\"count\">{mediumCount}</div><div class=\"label\">Medium</div></div>");
        sb.AppendLine($"    <div class=\"card low\"><div class=\"count\">{lowCount}</div><div class=\"label\">Low</div></div>");
        sb.AppendLine($"    <div class=\"card info\"><div class=\"count\">{infoCount}</div><div class=\"label\">Info</div></div>");
        sb.AppendLine("</div>");

        // Coverage
        sb.AppendLine("<div class=\"section\">");
        sb.AppendLine("    <h2>Coverage</h2>");
        sb.AppendLine("    <div class=\"coverage-grid\">");
        sb.AppendLine($"        <div class=\"coverage-item\"><span class=\"value\">{coverage.EndpointCoverage:F1}%</span><span class=\"label\">Endpoint Coverage</span></div>");
        sb.AppendLine($"        <div class=\"coverage-item\"><span class=\"value\">{coverage.TotalRequests}</span><span class=\"label\">Total Requests</span></div>");
        sb.AppendLine("    </div>");

        // Endpoints lists
        if (coverage.TestedEndpointsList.Count > 0 || coverage.DiscoveredEndpointsList.Count > 0)
        {
            if (coverage.TestedEndpointsList.Count > 0)
            {
                sb.AppendLine($"    <details class=\"endpoints-list\">");
                sb.AppendLine($"        <summary>Tested Endpoints ({coverage.TestedEndpointsList.Count})</summary>");
                sb.AppendLine("        <ul>");
                foreach (var endpoint in coverage.TestedEndpointsList)
                {
                    sb.AppendLine($"            <li><code>{EscapeHtml(endpoint)}</code></li>");
                }
                sb.AppendLine("        </ul>");
                sb.AppendLine("    </details>");
            }

            var untested = coverage.DiscoveredEndpointsList
                .Except(coverage.TestedEndpointsList, StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (untested.Count > 0)
            {
                sb.AppendLine($"    <details class=\"endpoints-list\">");
                sb.AppendLine($"        <summary>Discovered but Not Tested ({untested.Count})</summary>");
                sb.AppendLine("        <ul>");
                foreach (var endpoint in untested)
                {
                    sb.AppendLine($"            <li><code>{EscapeHtml(endpoint)}</code></li>");
                }
                sb.AppendLine("        </ul>");
                sb.AppendLine("    </details>");
            }
        }

        sb.AppendLine("</div>");

        // Findings Table
        sb.AppendLine("<div class=\"section\">");
        sb.AppendLine("    <h2>Findings</h2>");
        sb.AppendLine("    <table class=\"findings-table\">");
        sb.AppendLine("        <thead><tr><th>Severity</th><th>Title</th><th>Category</th><th>OWASP</th><th>CWE</th></tr></thead>");
        sb.AppendLine("        <tbody>");

        foreach (var finding in findings.OrderByDescending(f => f.Severity))
        {
            var severityClass = finding.Severity.ToString().ToLower();
            sb.AppendLine($"        <tr class=\"{severityClass}\">");
            sb.AppendLine($"            <td><span class=\"severity-badge {severityClass}\">{finding.Severity}</span></td>");
            sb.AppendLine($"            <td><a href=\"#finding-{finding.Id}\">{EscapeHtml(finding.Title)}</a></td>");
            sb.AppendLine($"            <td>{EscapeHtml(finding.Category)}</td>");
            sb.AppendLine($"            <td>{EscapeHtml(finding.OwaspCategory ?? "-")}</td>");
            sb.AppendLine($"            <td>{EscapeHtml(finding.Cwe ?? "-")}</td>");
            sb.AppendLine("        </tr>");
        }

        sb.AppendLine("        </tbody>");
        sb.AppendLine("    </table>");
        sb.AppendLine("</div>");

        // Detailed Findings
        sb.AppendLine("<div class=\"section\">");
        sb.AppendLine("    <h2>Detailed Findings</h2>");

        foreach (var finding in findings.OrderByDescending(f => f.Severity))
        {
            var severityClass = finding.Severity.ToString().ToLower();
            sb.AppendLine($"    <div class=\"finding\" id=\"finding-{finding.Id}\">");
            sb.AppendLine($"        <div class=\"finding-header {severityClass}\">");
            sb.AppendLine($"            <span class=\"severity-badge {severityClass}\">{finding.Severity}</span>");
            sb.AppendLine($"            <h3>{EscapeHtml(finding.Title)}</h3>");
            sb.AppendLine("        </div>");
            sb.AppendLine("        <div class=\"finding-body\">");
            sb.AppendLine($"            <p><strong>URL:</strong> <code>{EscapeHtml(finding.Url)}</code></p>");
            if (!string.IsNullOrEmpty(finding.Parameter))
            {
                sb.AppendLine($"            <p><strong>Parameter:</strong> <code>{EscapeHtml(finding.Parameter)}</code></p>");
            }
            sb.AppendLine($"            <p><strong>Category:</strong> {EscapeHtml(finding.Category)}</p>");
            sb.AppendLine($"            <p><strong>Confidence:</strong> {finding.Confidence:P0}</p>");
            if (!string.IsNullOrEmpty(finding.Cwe))
            {
                var cweId = finding.Cwe.Replace("CWE-", "");
                sb.AppendLine($"            <p><strong>CWE:</strong> <a href=\"https://cwe.mitre.org/data/definitions/{cweId}.html\" target=\"_blank\">{EscapeHtml(finding.Cwe)}</a></p>");
            }
            if (!string.IsNullOrEmpty(finding.OwaspCategory))
            {
                sb.AppendLine($"            <p><strong>OWASP Top 10:</strong> {EscapeHtml(finding.OwaspCategory)}</p>");
            }
            if (!string.IsNullOrEmpty(finding.WstgId))
            {
                sb.AppendLine($"            <p><strong>WSTG:</strong> <a href=\"https://owasp.org/www-project-web-security-testing-guide/\" target=\"_blank\">{EscapeHtml(finding.WstgId)}</a></p>");
            }
            sb.AppendLine($"            <h4>Description</h4><p>{EscapeHtml(finding.Description)}</p>");
            if (!string.IsNullOrEmpty(finding.Payload))
            {
                sb.AppendLine($"            <h4>Payload</h4><pre><code>{EscapeHtml(finding.Payload)}</code></pre>");
            }
            if (!string.IsNullOrEmpty(finding.Evidence))
            {
                sb.AppendLine($"            <h4>Evidence</h4><p>{EscapeHtml(finding.Evidence)}</p>");
            }
            if (!string.IsNullOrEmpty(finding.Reproduction))
            {
                sb.AppendLine($"            <h4>Steps to Reproduce</h4><p>{EscapeHtml(finding.Reproduction)}</p>");
            }
            if (!string.IsNullOrEmpty(finding.Recommendation))
            {
                sb.AppendLine($"            <h4>Recommendation</h4><p>{EscapeHtml(finding.Recommendation)}</p>");
            }

            // Verification status
            if (finding.Verified)
            {
                sb.AppendLine("            <h4>Verification</h4>");
                sb.AppendLine("            <p style=\"color: #2e7d32;\">✅ <strong>Verified:</strong> This finding has been independently confirmed.</p>");
                if (!string.IsNullOrEmpty(finding.VerificationNotes))
                {
                    sb.AppendLine($"            <p><em>{EscapeHtml(finding.VerificationNotes)}</em></p>");
                }
            }

            // Screenshot evidence
            if (!string.IsNullOrEmpty(finding.ScreenshotPath) && File.Exists(finding.ScreenshotPath))
            {
                var relativePath = Path.GetFileName(finding.ScreenshotPath);
                sb.AppendLine("            <h4>Screenshot Evidence</h4>");
                sb.AppendLine($"            <a href=\"{relativePath}\" target=\"_blank\"><img src=\"{relativePath}\" alt=\"Evidence\" style=\"max-width: 100%; border: 1px solid #ddd; border-radius: 4px; margin-top: 0.5rem;\"></a>");
            }

            // HTTP Evidence (Request/Response) - collapsible
            if (!string.IsNullOrEmpty(finding.Request) || !string.IsNullOrEmpty(finding.Response))
            {
                sb.AppendLine("            <h4>HTTP Evidence</h4>");
                sb.AppendLine($"            <details class=\"http-evidence\">");
                sb.AppendLine($"                <summary>Click to expand request/response details</summary>");

                if (!string.IsNullOrEmpty(finding.InjectionPoint))
                {
                    sb.AppendLine($"                <p><strong>Injection Point:</strong> {EscapeHtml(finding.InjectionPoint)}</p>");
                }

                if (!string.IsNullOrEmpty(finding.Request))
                {
                    sb.AppendLine("                <div class=\"http-block\">");
                    sb.AppendLine("                    <h5>Request</h5>");
                    sb.AppendLine($"                    <pre><code>{EscapeHtml(finding.Request)}</code></pre>");
                    sb.AppendLine("                </div>");
                }

                if (!string.IsNullOrEmpty(finding.Response))
                {
                    var response = finding.Response.Length > 3000
                        ? finding.Response[..3000] + "\n... (truncated)"
                        : finding.Response;
                    sb.AppendLine("                <div class=\"http-block\">");
                    sb.AppendLine("                    <h5>Response</h5>");
                    sb.AppendLine($"                    <pre><code>{EscapeHtml(response)}</code></pre>");
                    sb.AppendLine("                </div>");
                }

                sb.AppendLine("            </details>");
            }

            // Evidence directory link
            if (!string.IsNullOrEmpty(finding.EvidencePath) && Directory.Exists(finding.EvidencePath))
            {
                sb.AppendLine($"            <p><small>📁 Full evidence: <code>{EscapeHtml(finding.EvidencePath)}</code></small></p>");
            }

            sb.AppendLine("        </div>");
            sb.AppendLine("    </div>");
        }

        sb.AppendLine("</div>");

        // Footer
        sb.AppendLine("<div class=\"footer\">");
        sb.AppendLine("    <p>Report generated by Wreck-It Ralph Security Testing Agent</p>");
        sb.AppendLine("</div>");

        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        await File.WriteAllTextAsync(outputPath, sb.ToString(), cancellationToken);
    }

    private static string EscapeHtml(string text)
    {
        return text
            .Replace("&", "&amp;")
            .Replace("<", "&lt;")
            .Replace(">", "&gt;")
            .Replace("\"", "&quot;")
            .Replace("'", "&#39;");
    }

    private static string TruncateUrl(string url)
    {
        return url.Length > 60 ? url[..57] + "..." : url;
    }

    private static string GetCssStyles() => @"
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; background: #f5f5f5; }
        .header { background: linear-gradient(135deg, #d32f2f, #b71c1c); color: white; padding: 2rem; text-align: center; }
        .header h1 { font-size: 2rem; margin-bottom: 0.5rem; }
        .header .subtitle { font-size: 1.1rem; opacity: 0.9; }
        .header .date { font-size: 0.9rem; opacity: 0.7; margin-top: 0.5rem; }
        .summary-cards { display: flex; justify-content: center; gap: 1rem; padding: 1rem; margin-top: -2rem; }
        .card { background: white; border-radius: 8px; padding: 1rem 1.5rem; text-align: center; box-shadow: 0 2px 8px rgba(0,0,0,0.1); min-width: 100px; }
        .card .count { font-size: 2rem; font-weight: bold; }
        .card .label { font-size: 0.85rem; color: #666; }
        .card.critical .count { color: #d32f2f; }
        .card.high .count { color: #f57c00; }
        .card.medium .count { color: #fbc02d; }
        .card.low .count { color: #0288d1; }
        .card.info .count { color: #757575; }
        .section { max-width: 1200px; margin: 2rem auto; padding: 0 1rem; }
        .section h2 { color: #d32f2f; margin-bottom: 1rem; padding-bottom: 0.5rem; border-bottom: 2px solid #d32f2f; }
        .coverage-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; }
        .coverage-item { background: white; border-radius: 8px; padding: 1rem; text-align: center; }
        .coverage-item .value { display: block; font-size: 1.5rem; font-weight: bold; color: #d32f2f; }
        .coverage-item .label { font-size: 0.85rem; color: #666; }
        .findings-table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
        .findings-table th, .findings-table td { padding: 0.75rem 1rem; text-align: left; border-bottom: 1px solid #eee; }
        .findings-table th { background: #f5f5f5; font-weight: 600; }
        .findings-table .url { font-family: monospace; font-size: 0.85rem; }
        .severity-badge { display: inline-block; padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
        .severity-badge.critical { background: #ffebee; color: #d32f2f; }
        .severity-badge.high { background: #fff3e0; color: #f57c00; }
        .severity-badge.medium { background: #fffde7; color: #f9a825; }
        .severity-badge.low { background: #e3f2fd; color: #0288d1; }
        .severity-badge.info { background: #f5f5f5; color: #757575; }
        .finding { background: white; border-radius: 8px; margin-bottom: 1rem; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
        .finding-header { padding: 1rem; display: flex; align-items: center; gap: 1rem; }
        .finding-header.critical { background: #ffebee; }
        .finding-header.high { background: #fff3e0; }
        .finding-header.medium { background: #fffde7; }
        .finding-header.low { background: #e3f2fd; }
        .finding-header.info { background: #f5f5f5; }
        .finding-header h3 { margin: 0; font-size: 1rem; }
        .finding-body { padding: 1rem; }
        .finding-body h4 { color: #d32f2f; margin: 1rem 0 0.5rem; font-size: 0.9rem; }
        .finding-body p { margin-bottom: 0.5rem; }
        .finding-body code { background: #f5f5f5; padding: 0.2rem 0.4rem; border-radius: 4px; font-family: monospace; }
        .finding-body pre { background: #263238; color: #aed581; padding: 1rem; border-radius: 4px; overflow-x: auto; }
        .finding-body pre code { background: none; padding: 0; }
        .http-evidence { margin-top: 1rem; border: 1px solid #ddd; border-radius: 4px; }
        .endpoints-list { margin-top: 1rem; background: white; border-radius: 8px; border: 1px solid #ddd; overflow: hidden; }
        .endpoints-list summary { padding: 0.75rem 1rem; background: #f5f5f5; cursor: pointer; font-weight: 500; }
        .endpoints-list summary:hover { background: #eeeeee; }
        .endpoints-list ul { list-style: none; padding: 0.5rem 1rem; max-height: 300px; overflow-y: auto; }
        .endpoints-list li { padding: 0.25rem 0; border-bottom: 1px solid #f0f0f0; font-size: 0.85rem; }
        .endpoints-list li:last-child { border-bottom: none; }
        .http-evidence summary { padding: 0.75rem 1rem; background: #f5f5f5; cursor: pointer; font-weight: 500; }
        .http-evidence summary:hover { background: #eeeeee; }
        .http-evidence .http-block { padding: 0 1rem 1rem; }
        .http-evidence h5 { color: #1976d2; margin: 1rem 0 0.5rem; font-size: 0.85rem; text-transform: uppercase; }
        .http-evidence pre { max-height: 400px; overflow-y: auto; font-size: 0.8rem; margin: 0; }
        .footer { text-align: center; padding: 2rem; color: #666; font-size: 0.85rem; }
        a { color: #d32f2f; text-decoration: none; }
        a:hover { text-decoration: underline; }
    ";
}

/// <summary>
/// Interface for report generation.
/// </summary>
public interface IReportGenerator
{
    Task GenerateMarkdownReportAsync(
        Target target,
        IReadOnlyList<Finding> findings,
        CoverageSummary coverage,
        string outputPath,
        CancellationToken cancellationToken = default);

    Task GenerateHtmlReportAsync(
        Target target,
        IReadOnlyList<Finding> findings,
        CoverageSummary coverage,
        string outputPath,
        CancellationToken cancellationToken = default);
}
