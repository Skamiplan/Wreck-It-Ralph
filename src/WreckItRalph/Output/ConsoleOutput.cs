using System.Text;
using Spectre.Console;
using WreckItRalph.Models;
using WreckItRalph.Services;

namespace WreckItRalph.Output;

/// <summary>
/// Rich console output using Spectre.Console for Wreck-It Ralph.
/// </summary>
public sealed class ConsoleOutput
{
    private bool _verboseMode;

    public bool VerboseMode
    {
        get => _verboseMode;
        set => _verboseMode = value;
    }

    public void ShowBanner()
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule("[red]WRECK-IT RALPH - Security Testing Agent[/]").RuleStyle("red"));
        AnsiConsole.MarkupLine("[grey]Autonomous Web Application Security Testing[/]");
        AnsiConsole.WriteLine();
    }

    public void ShowInfo(string message)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss");
        AnsiConsole.MarkupLine($"[grey][[{timestamp}]][/] [cyan]{Markup.Escape(message)}[/]");
    }

    public void ShowWarning(string message)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss");
        AnsiConsole.MarkupLine($"[grey][[{timestamp}]][/] [yellow]{Markup.Escape(message)}[/]");
    }

    public void ShowError(string message)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss");
        AnsiConsole.MarkupLine($"[grey][[{timestamp}]][/] [red]{Markup.Escape(message)}[/]");
    }

    public void ShowSuccess(string message)
    {
        var timestamp = DateTime.Now.ToString("HH:mm:ss");
        AnsiConsole.MarkupLine($"[grey][[{timestamp}]][/] [green]{Markup.Escape(message)}[/]");
    }

    public void ShowIterationHeader(int current, int max)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule($"[red]ITERATION {current} / {max}[/]").RuleStyle("red"));
        AnsiConsole.MarkupLine($"[grey]Started: {DateTime.Now:yyyy-MM-dd HH:mm:ss}[/]");
        AnsiConsole.WriteLine();
    }

    public void ShowTargetInfo(Target target)
    {
        var table = new Table()
            .Border(TableBorder.Rounded)
            .BorderColor(Color.Red)
            .AddColumn(new TableColumn("[red]Property[/]").Width(15))
            .AddColumn(new TableColumn("[red]Value[/]").Width(50));

        table.AddRow("Target", Markup.Escape(target.Name));
        table.AddRow("Base URL", Markup.Escape(target.BaseUrl));
        table.AddRow("Type", target.Type.ToString());
        table.AddRow("In-Scope", target.InScope.Count.ToString() + " patterns");
        table.AddRow("Out-of-Scope", target.OutOfScope.Count.ToString() + " patterns");

        if (target.Authentication != null)
        {
            table.AddRow("Auth", target.Authentication.Type.ToString());
        }

        AnsiConsole.Write(new Panel(table)
        {
            Header = new PanelHeader(" [white]TARGET CONFIGURATION[/] "),
            Border = BoxBorder.Rounded,
            BorderStyle = new Style(Color.Red)
        });
    }

    public void ShowTestingProgress(TestingProgress progress)
    {
        var panel = new Panel(
            new Markup(
                $"[green]Completed: {progress.Completed}[/] / [white]{progress.Total}[/]   " +
                $"[yellow]Remaining: {progress.Pending}[/]"))
        {
            Header = new PanelHeader($" [cyan]{progress.Percentage:F1}%[/] Complete "),
            Border = BoxBorder.Rounded,
            BorderStyle = new Style(Color.DarkCyan),
            Padding = new Padding(1, 0)
        };

        AnsiConsole.WriteLine();
        AnsiConsole.Write(panel);
    }

    public void ShowPhaseStatus(TestingPhaseType phase, string status)
    {
        var color = phase.GetColor();
        AnsiConsole.MarkupLine($"  [{color}]PHASE: {phase.GetDisplayName()}[/] - [white]{status}[/]");
    }

    public void ShowNewFinding(Finding finding)
    {
        var severityColor = finding.Severity.GetColor();
        var severityEmoji = finding.Severity.GetEmoji();

        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine($"  [{severityColor}]{severityEmoji} NEW FINDING: {Markup.Escape(finding.Title)}[/]");
        AnsiConsole.MarkupLine($"    [grey]Severity:[/] [{severityColor}]{finding.Severity}[/]");
        AnsiConsole.MarkupLine($"    [grey]Category:[/] {Markup.Escape(finding.Category)}");
        AnsiConsole.MarkupLine($"    [grey]URL:[/] {Markup.Escape(finding.Url)}");

        if (!string.IsNullOrEmpty(finding.Parameter))
        {
            AnsiConsole.MarkupLine($"    [grey]Parameter:[/] {Markup.Escape(finding.Parameter)}");
        }

        if (finding.Confidence < 1.0)
        {
            AnsiConsole.MarkupLine($"    [grey]Confidence:[/] {finding.Confidence:P0}");
        }
    }

    public void ShowFindingsSummary(IReadOnlyList<Finding> findings)
    {
        if (findings.Count == 0)
        {
            AnsiConsole.MarkupLine("  [grey]No findings this iteration[/]");
            return;
        }

        var table = new Table()
            .Border(TableBorder.Rounded)
            .BorderColor(Color.Red)
            .AddColumn(new TableColumn("[white]Severity[/]").Width(12))
            .AddColumn(new TableColumn("[white]Count[/]").Width(8));

        var bySeverity = findings
            .GroupBy(f => f.Severity)
            .OrderByDescending(g => g.Key);

        foreach (var group in bySeverity)
        {
            var color = group.Key.GetColor();
            table.AddRow($"[{color}]{group.Key}[/]", $"[{color}]{group.Count()}[/]");
        }

        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Panel(table)
        {
            Header = new PanelHeader($" [white]FINDINGS ({findings.Count} total)[/] "),
            Border = BoxBorder.Rounded,
            BorderStyle = new Style(Color.Red)
        });
    }

    public void ShowIterationResults(IterationResult result)
    {
        var table = new Table()
            .Border(TableBorder.Rounded)
            .BorderColor(Color.Grey)
            .AddColumn(new TableColumn("Property").Width(20))
            .AddColumn(new TableColumn("Value").Width(35));

        var statusColor = result.Status?.Status switch
        {
            "COMPLETE" => "green",
            "BLOCKED" => "red",
            _ => "yellow"
        };

        table.AddRow("Phase", $"[{result.Status?.Phase.GetColor() ?? "white"}]{result.Status?.Phase.GetDisplayName() ?? "N/A"}[/]");
        table.AddRow("Status", $"[{statusColor}]{result.Status?.Status ?? "N/A"}[/]");
        table.AddRow("New Findings", result.Status?.NewFindingsThisLoop.ToString() ?? "0");
        table.AddRow("Highest Severity", $"[{result.Status?.HighestSeverity.GetColor() ?? "grey"}]{result.Status?.HighestSeverity.ToString() ?? "NONE"}[/]");
        table.AddRow("Endpoints Tested", result.Status?.EndpointsTested.ToString() ?? "0");
        table.AddRow("Endpoints Discovered", result.Status?.EndpointsDiscovered.ToString() ?? "0");
        table.AddRow("Duration", $"{result.Duration.TotalMinutes:F1} minutes");

        if (!string.IsNullOrEmpty(result.Status?.Recommendation))
        {
            var rec = result.Status.Recommendation;
            var truncated = rec.Length > 30 ? rec[..27] + "..." : rec;
            table.AddRow("Next", $"[cyan]{Markup.Escape(truncated)}[/]");
        }

        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Panel(table)
        {
            Header = new PanelHeader($" [white]ITERATION {result.Iteration} RESULTS[/] "),
            Border = BoxBorder.Rounded,
            BorderStyle = new Style(Color.Grey)
        });
    }

    public void ShowExitSignal()
    {
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine("[green]  *** EXIT_SIGNAL RECEIVED - TESTING COMPLETE! ***[/]");
        AnsiConsole.WriteLine();
    }

    public void ShowScopeViolation(string url, string reason)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine($"  [red]SCOPE VIOLATION:[/] {Markup.Escape(url)}");
        AnsiConsole.MarkupLine($"    [grey]Reason: {Markup.Escape(reason)}[/]");
    }

    public void ShowRateLimitHit(int currentRpm, int limitRpm)
    {
        AnsiConsole.MarkupLine($"  [yellow]Rate limit reached ({currentRpm}/{limitRpm} rpm). Waiting...[/]");
    }

    public void ShowSessionComplete(SessionStatistics stats)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule("[red]WRECK-IT RALPH SESSION COMPLETE[/]").RuleStyle("red"));
        AnsiConsole.WriteLine();

        var exitColor = stats.ExitReason.Contains("EXIT_SIGNAL") ? "green" :
                        stats.ExitReason.Contains("Max") ? "yellow" :
                        stats.ExitReason.Contains("waited") ? "red" :
                        "cyan";
        AnsiConsole.MarkupLine($"  Exit reason: [{exitColor}]{Markup.Escape(stats.ExitReason)}[/]");
        AnsiConsole.WriteLine();

        // Statistics table
        var statsTable = new Table()
            .Border(TableBorder.Simple)
            .HideHeaders()
            .AddColumn("Stat")
            .AddColumn("Value");

        statsTable.AddRow("Total iterations", stats.TotalIterations.ToString());
        statsTable.AddRow("Total time", $"{stats.TotalDuration.TotalMinutes:F1} minutes ({stats.TotalDuration.TotalHours:F2} hours)");
        statsTable.AddRow("Avg time/iteration", $"{stats.AverageIterationTime.TotalMinutes:F1} minutes");
        statsTable.AddRow("Total findings", stats.TotalFindings.ToString());
        statsTable.AddRow("Critical/High", $"[red]{stats.CriticalAndHighFindings}[/]");
        statsTable.AddRow("Verified findings", stats.VerifiedFindings.ToString());

        AnsiConsole.MarkupLine("  [white]STATISTICS[/]");
        AnsiConsole.Write(statsTable);

        // Findings by severity
        if (stats.FindingsBySeverity.Count > 0)
        {
            AnsiConsole.WriteLine();
            AnsiConsole.MarkupLine("  [white]FINDINGS BY SEVERITY[/]");

            foreach (var (severity, count) in stats.FindingsBySeverity.OrderByDescending(kv => kv.Key))
            {
                var color = severity.GetColor();
                var bar = new string('█', Math.Min(count, 20));
                AnsiConsole.MarkupLine($"    [{color}]{severity,-10} {bar} {count}[/]");
            }
        }

        // Coverage
        if (stats.Coverage != null)
        {
            AnsiConsole.WriteLine();
            AnsiConsole.MarkupLine("  [white]COVERAGE[/]");
            AnsiConsole.MarkupLine($"    Endpoints: {stats.Coverage.TestedEndpoints}/{stats.Coverage.TotalEndpoints} ({stats.Coverage.EndpointCoverage:F1}%)");
            AnsiConsole.MarkupLine($"    Total Requests: {stats.Coverage.TotalRequests}");
        }

        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule().RuleStyle("red"));
        AnsiConsole.WriteLine();
    }

    public void ShowConfigLoaded(string configPath)
    {
        ShowSuccess($"Loaded config from: {configPath}");
    }

    public void ShowHealthCheck(HealthCheckResult result)
    {
        if (result.IsHealthy)
        {
            ShowSuccess($"Health check passed ({result.Duration.TotalMilliseconds:F0}ms)");
            if (!string.IsNullOrEmpty(result.Version))
            {
                AnsiConsole.MarkupLine($"[grey]    Claude version: {Markup.Escape(result.Version)}[/]");
            }
        }
        else
        {
            ShowError($"Health check failed: {result.ErrorMessage}");
        }
    }

    public void ShowRetry(int attempt, int maxRetries, string reason, int delaySeconds)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine($"[yellow]  Retry {attempt}/{maxRetries}: {Markup.Escape(reason)}[/]");
        AnsiConsole.MarkupLine($"[grey]    Waiting {delaySeconds} seconds before retry...[/]");
    }

    public void ShowTimeout(int timeoutMinutes)
    {
        ShowWarning($"Iteration timed out after {timeoutMinutes} minutes");
    }

    public async Task<string> RunWithLiveStatusAsync(
        Func<Action<string>, CancellationToken, Task<ClaudeRunResult>> runFunc,
        int iteration,
        int timeoutMinutes,
        CancellationToken cancellationToken)
    {
        ClaudeRunResult? result = null;
        var startTime = DateTime.Now;
        var lastStatusLine = "";

        int SafeWindowWidth()
        {
            try
            {
                var width = Console.WindowWidth;
                return width > 0 ? width : 120;
            }
            catch
            {
                return 120; // Default fallback
            }
        }

        void PrintStatusLine(string status)
        {
            var clearWidth = Math.Min(lastStatusLine.Length, SafeWindowWidth() - 1);
            if (clearWidth > 0)
                Console.Write($"\r{new string(' ', clearWidth)}\r");
            Console.Write(status);
            lastStatusLine = status;
        }

        void OnOutputLine(string line)
        {
            if (!string.IsNullOrEmpty(lastStatusLine))
            {
                var clearWidth = Math.Min(lastStatusLine.Length, SafeWindowWidth() - 1);
                if (clearWidth > 0)
                    Console.Write($"\r{new string(' ', clearWidth)}\r");
                lastStatusLine = "";
            }

            AnsiConsole.MarkupLine($"[grey]│[/] {Markup.Escape(line)}");
        }

        var statusTask = Task.Run(async () =>
        {
            while (!cancellationToken.IsCancellationRequested && result == null)
            {
                var elapsed = DateTime.Now - startTime;
                var status = $"[{elapsed:mm\\:ss}] Testing in progress...";
                PrintStatusLine(status);
                await Task.Delay(500, CancellationToken.None);
            }
        }, CancellationToken.None);

        result = await runFunc(OnOutputLine, cancellationToken);

        if (!string.IsNullOrEmpty(lastStatusLine))
        {
            Console.Write($"\r{new string(' ', Math.Min(lastStatusLine.Length, Console.WindowWidth - 1))}\r");
        }

        AnsiConsole.WriteLine();

        return result?.Output ?? string.Empty;
    }

    public async Task<T> WithStatusAsync<T>(string status, Func<Task<T>> action)
    {
        return await AnsiConsole.Status()
            .Spinner(Spinner.Known.Dots)
            .SpinnerStyle(Style.Parse("red"))
            .StartAsync(status, async _ => await action());
    }

    public async Task WithStatusAsync(string status, Func<Task> action)
    {
        await AnsiConsole.Status()
            .Spinner(Spinner.Known.Dots)
            .SpinnerStyle(Style.Parse("red"))
            .StartAsync(status, async _ => await action());
    }

    public void ShowIterationFailed(string reason)
    {
        ShowError($"Iteration failed: {reason}");
    }

    public void ShowRetriesExhausted(int maxRetries)
    {
        ShowError($"All {maxRetries} retries exhausted. Moving to next iteration.");
    }

    public void ShowOutputLine(string line)
    {
        AnsiConsole.WriteLine(line);
    }

    public void ShowEmptyIteration(int consecutiveCount,
        EmptyIterationClassification classification, TimeSpan backoffDelay)
    {
        AnsiConsole.WriteLine();

        switch (classification)
        {
            case EmptyIterationClassification.UsageLimit:
                AnsiConsole.Write(new Rule("[red]API USAGE LIMIT DETECTED[/]").RuleStyle("red"));
                ShowWarning("Claude appears to have hit an API usage or rate limit.");
                ShowInfo("Ralph will retry with backoff until the limit resets.");
                break;

            case EmptyIterationClassification.ShortEmpty:
                AnsiConsole.Write(new Rule("[yellow]EMPTY ITERATION[/]").RuleStyle("yellow"));
                AnsiConsole.MarkupLine("[grey]  Possible causes: API usage limit, transient error, or Claude startup failure[/]");
                break;

            case EmptyIterationClassification.LongNoStatus:
                AnsiConsole.Write(new Rule("[yellow]MISSING STATUS BLOCK[/]").RuleStyle("yellow"));
                AnsiConsole.MarkupLine("[grey]  Claude ran but did not output a WRECK_STATUS block[/]");
                break;

            default:
                break;
        }

        AnsiConsole.MarkupLine($"[grey]  Consecutive empty iterations: {consecutiveCount}[/]");

        if (backoffDelay > TimeSpan.Zero)
        {
            var delayText = backoffDelay.TotalMinutes >= 1
                ? $"{backoffDelay.TotalMinutes:F0} minute(s)"
                : $"{backoffDelay.TotalSeconds:F0} second(s)";
            ShowInfo($"Waiting {delayText} before retrying...");
        }

        AnsiConsole.WriteLine();
    }

    public void ShowEmptyIterationSessionStop(TimeSpan totalWaitTime)
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule("[red]SESSION STOPPED - EMPTY ITERATION LIMIT[/]").RuleStyle("red"));
        ShowError($"Waited {totalWaitTime.TotalHours:F1} hours for Claude to recover with no success.");
        ShowInfo("Likely cause: API usage quota exhausted or persistent service issue.");
        ShowInfo("Check your API usage dashboard and try again later.");
        AnsiConsole.WriteLine();
    }
}
