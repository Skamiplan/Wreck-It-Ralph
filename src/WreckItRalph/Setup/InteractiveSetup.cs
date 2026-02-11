using Spectre.Console;
using WreckItRalph.Config;
using WreckItRalph.Setup.FileCreation;

namespace WreckItRalph.Setup;

/// <summary>
/// Interactive setup wizard for Wreck-It Ralph.
/// Shown when run without any command-line arguments.
/// </summary>
public static class InteractiveSetup
{
    public static WreckOptions Run()
    {
        AnsiConsole.Clear();

        // Banner
        AnsiConsole.Write(new FigletText("WRECK-IT").Color(Color.Red));
        AnsiConsole.Write(new FigletText("RALPH").Color(Color.Red));
        AnsiConsole.MarkupLine("[grey]Autonomous Web Application Security Testing Agent[/]");
        AnsiConsole.WriteLine();

        // Mode selection
        var mode = AnsiConsole.Prompt(
            new SelectionPrompt<string>()
                .Title("[red]How would you like to configure Wreck-It Ralph?[/]")
                .AddChoices(new[]
                {
                    "🚀 Interactive Setup (recommended)",
                    "⚙️  Advanced Setup (all options)",
                    "⚡ Quick Start (use defaults)",
                    "📝 Create Project Files",
                    "📖 Show CLI Options (exit)"
                }));

        if (mode.Contains("Show CLI Options"))
        {
            ShowCliHelp();
            Environment.Exit(0);
        }

        if (mode.Contains("Create Project Files"))
        {
            var service = new FileCreationService();
            var result = service.CreateFiles();
            if (result.Success)
            {
                AnsiConsole.MarkupLine("[green]Files created! Run wreck again to start.[/]");
            }
            else
            {
                AnsiConsole.MarkupLine($"[yellow]{result.ErrorMessage}[/]");
            }
            Environment.Exit(result.Success ? 0 : 1);
        }

        if (mode.Contains("Quick Start"))
        {
            return QuickStart();
        }

        var advancedMode = mode.Contains("Advanced Setup");

        AnsiConsole.Write(new Rule("[red]Interactive Setup[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        var options = new WreckOptions();

        // Step 1: Ask whether to configure new target or use existing files
        var targetFiles = FindFiles("*targets*.md", "*scope*.md", "@targets.md");
        var briefFiles = FindFiles("*BRIEF*.md", "*SECURITY*.md", "SECURITY_BRIEF.md");

        var setupChoice = AnsiConsole.Prompt(
            new SelectionPrompt<string>()
                .Title("[red]What would you like to do?[/]")
                .AddChoices(new[]
                {
                    "🎯 Configure a new target (guided setup)",
                    "📂 Use existing project files" + (targetFiles.Count > 0 ? $" ({targetFiles.Count} found)" : " (none found)")
                }));

        if (setupChoice.Contains("Configure a new target"))
        {
            AnsiConsole.WriteLine();
            var service = new FileCreationService();
            var result = service.CreateFiles();
            if (result.Success)
            {
                options.TargetsFile = result.TargetsFilePath!;
                options.BriefFile = result.BriefFilePath!;
                AnsiConsole.WriteLine();
                goto FeatureSelection;
            }
            else
            {
                AnsiConsole.MarkupLine($"[yellow]{result.ErrorMessage}[/]");
                Environment.Exit(1);
            }
        }

        // Use existing files
        if (targetFiles.Count > 0)
        {
            const string customPathOption = "__ Enter custom path __";
            options.TargetsFile = AnsiConsole.Prompt(
                new SelectionPrompt<string>()
                    .Title("[red]Select targets/scope file:[/]")
                    .PageSize(10)
                    .UseConverter(path => path == customPathOption ? "[grey]Enter custom path...[/]" : Markup.Escape(path))
                    .AddChoices(targetFiles)
                    .AddChoices(customPathOption));

            if (options.TargetsFile == customPathOption)
            {
                options.TargetsFile = AnsiConsole.Prompt(
                    new TextPrompt<string>("[red]Enter targets file path:[/]")
                        .DefaultValue("@targets.md"));
            }
        }
        else
        {
            AnsiConsole.MarkupLine("[yellow]No targets files found in current directory.[/]");
            options.TargetsFile = AnsiConsole.Prompt(
                new TextPrompt<string>("[red]Enter targets file path:[/]")
                    .DefaultValue("@targets.md"));
        }

        AnsiConsole.MarkupLine($"[green]✓[/] Targets file: [white]{Markup.Escape(options.TargetsFile)}[/]");
        AnsiConsole.WriteLine();

        // Step 2: Detect and select brief file (briefFiles already detected above)
        if (briefFiles.Count > 0)
        {
            const string customBriefPathOption = "__ Enter custom path __";
            options.BriefFile = AnsiConsole.Prompt(
                new SelectionPrompt<string>()
                    .Title("[red]Select security brief file:[/]")
                    .PageSize(10)
                    .UseConverter(path => path == customBriefPathOption ? "[grey]Enter custom path...[/]" : Markup.Escape(path))
                    .AddChoices(briefFiles)
                    .AddChoices(customBriefPathOption));

            if (options.BriefFile == customBriefPathOption)
            {
                options.BriefFile = AnsiConsole.Prompt(
                    new TextPrompt<string>("[red]Enter security brief path:[/]")
                        .DefaultValue("SECURITY_BRIEF.md"));
            }
        }
        else
        {
            options.BriefFile = AnsiConsole.Prompt(
                new TextPrompt<string>("[red]Enter security brief path:[/]")
                    .DefaultValue("SECURITY_BRIEF.md"));
        }

        AnsiConsole.MarkupLine($"[green]✓[/] Brief file: [white]{Markup.Escape(options.BriefFile)}[/]");
        AnsiConsole.WriteLine();

    FeatureSelection:
        // Step 3: Safety features
        AnsiConsole.Write(new Rule("[red]Safety Features[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        var features = AnsiConsole.Prompt(
            new MultiSelectionPrompt<string>()
                .Title("[red]Enable safety features:[/]")
                .PageSize(10)
                .InstructionsText("[grey](Press [blue]<space>[/] to toggle, [green]<enter>[/] to confirm)[/]")
                .AddChoiceGroup("✅ [green]Recommended (Security)[/]", new[]
                {
                    "🛡️  Scope Enforcement (block out-of-scope URLs)",
                    "⏱️  Rate Limiting (prevent DoS)",
                    "🚫 Block Destructive Payloads",
                    "🔍 Finding Verification"
                })
                .AddChoiceGroup("🔧 [yellow]Optional[/]", new[]
                {
                    "💓 Health Checks",
                    "📝 Verbose Output"
                })
                .Select("🛡️  Scope Enforcement (block out-of-scope URLs)")
                .Select("⏱️  Rate Limiting (prevent DoS)")
                .Select("🚫 Block Destructive Payloads")
                .Select("🔍 Finding Verification")
                .Select("💓 Health Checks"));

        options.HooksEnabled = features.Any(f => f.Contains("Scope Enforcement") || f.Contains("Rate Limiting") || f.Contains("Block Destructive"));
        options.VerifyFindings = features.Any(f => f.Contains("Finding Verification"));
        options.HealthCheckEnabled = features.Any(f => f.Contains("Health Checks"));
        options.Verbose = features.Any(f => f.Contains("Verbose Output"));

        if (options.HooksEnabled)
        {
            options.HooksConfig = new HooksConfig
            {
                Enabled = true,
                ScopeEnforcement = features.Any(f => f.Contains("Scope Enforcement")),
                RateLimiting = features.Any(f => f.Contains("Rate Limiting")),
                BlockDestructive = features.Any(f => f.Contains("Block Destructive")),
                ActivityTracking = true,
                ContextInjection = true
            };
        }

        AnsiConsole.MarkupLine($"[green]✓[/] Safety features configured");
        AnsiConsole.WriteLine();

        // Step 4: Rate limiting
        AnsiConsole.Write(new Rule("[red]Rate Limiting[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        options.RateLimitRpm = AnsiConsole.Prompt(
            new TextPrompt<int>("[red]Max requests per minute:[/]")
                .DefaultValue(30)
                .Validate(n => n > 0 ? ValidationResult.Success() : ValidationResult.Error("Must be > 0")));

        AnsiConsole.WriteLine();

        // Step 5: Iteration settings
        AnsiConsole.Write(new Rule("[red]Iteration Settings[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        options.MaxIterations = AnsiConsole.Prompt(
            new TextPrompt<int>("[red]Max iterations:[/]")
                .DefaultValue(50)
                .Validate(n => n > 0 ? ValidationResult.Success() : ValidationResult.Error("Must be > 0")));

        options.IterationTimeoutMinutes = AnsiConsole.Prompt(
            new TextPrompt<int>("[red]Timeout per iteration (minutes):[/]")
                .DefaultValue(30)
                .Validate(n => n > 0 ? ValidationResult.Success() : ValidationResult.Error("Must be > 0")));

        options.DelaySeconds = AnsiConsole.Prompt(
            new TextPrompt<int>("[red]Delay between iterations (seconds):[/]")
                .DefaultValue(5)
                .Validate(n => n >= 0 ? ValidationResult.Success() : ValidationResult.Error("Must be >= 0")));

        AnsiConsole.WriteLine();

        // Step 6: Report settings
        AnsiConsole.Write(new Rule("[red]Reporting[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        options.ReportDirectory = AnsiConsole.Prompt(
            new TextPrompt<string>("[red]Report output directory:[/]")
                .DefaultValue("reports"));

        AnsiConsole.WriteLine();

        // Advanced options
        if (advancedMode)
        {
            AnsiConsole.Write(new Rule("[red]Advanced Options[/]").RuleStyle("grey"));
            AnsiConsole.WriteLine();

            options.MaxRetries = AnsiConsole.Prompt(
                new TextPrompt<int>("[red]Max retries per iteration:[/]")
                    .DefaultValue(3)
                    .Validate(n => n >= 0 ? ValidationResult.Success() : ValidationResult.Error("Must be >= 0")));

            options.SafeMode = AnsiConsole.Confirm("[red]Enable safe mode (no streaming)?[/]", false);

            AnsiConsole.WriteLine();
        }

        // Summary
        AnsiConsole.Write(new Rule("[green]Configuration Summary[/]").RuleStyle("green"));
        AnsiConsole.WriteLine();

        var table = new Table()
            .Border(TableBorder.Rounded)
            .BorderColor(Color.Red)
            .AddColumn("Setting")
            .AddColumn("Value");

        table.AddRow("Targets File", $"[white]{Markup.Escape(options.TargetsFile)}[/]");
        table.AddRow("Brief File", $"[white]{Markup.Escape(options.BriefFile)}[/]");
        table.AddRow("Max Iterations", $"[white]{options.MaxIterations}[/]");
        table.AddRow("Timeout", $"[white]{options.IterationTimeoutMinutes} min[/]");
        table.AddRow("Rate Limit", $"[white]{options.RateLimitRpm} req/min[/]");
        table.AddRow("Report Directory", $"[white]{Markup.Escape(options.ReportDirectory)}[/]");
        table.AddRow("", "");
        table.AddRow("Scope Enforcement", options.HooksConfig?.ScopeEnforcement == true ? "[green]ON[/]" : "[grey]OFF[/]");
        table.AddRow("Rate Limiting", options.HooksConfig?.RateLimiting == true ? "[green]ON[/]" : "[grey]OFF[/]");
        table.AddRow("Block Destructive", options.HooksConfig?.BlockDestructive == true ? "[green]ON[/]" : "[grey]OFF[/]");
        table.AddRow("Finding Verification", options.VerifyFindings ? "[green]ON[/]" : "[grey]OFF[/]");
        table.AddRow("Health Checks", options.HealthCheckEnabled ? "[green]ON[/]" : "[grey]OFF[/]");

        AnsiConsole.Write(table);
        AnsiConsole.WriteLine();

        // Confirm
        if (!AnsiConsole.Confirm("[green]Start security testing with these settings?[/]", true))
        {
            AnsiConsole.MarkupLine("[yellow]Setup cancelled.[/]");
            Environment.Exit(0);
        }

        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule().RuleStyle("red"));
        AnsiConsole.WriteLine();

        return options;
    }

    private static List<string> FindFiles(params string[] patterns)
    {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var workingDir = Directory.GetCurrentDirectory();

        foreach (var pattern in patterns)
        {
            try
            {
                foreach (var file in Directory.GetFiles(workingDir, pattern, SearchOption.TopDirectoryOnly))
                {
                    files.Add(Path.GetRelativePath(workingDir, file));
                }
            }
            catch { }
        }

        return files.OrderBy(f => f).ToList();
    }


    private static WreckOptions QuickStart()
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule("[green]Quick Start[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        var options = new WreckOptions();

        // Auto-detect files
        var targetFiles = FindFiles("*targets*.md", "@targets.md");
        var briefFiles = FindFiles("*BRIEF*.md", "*SECURITY*.md", "SECURITY_BRIEF.md");

        options.TargetsFile = targetFiles.FirstOrDefault() ?? "@targets.md";
        options.BriefFile = briefFiles.FirstOrDefault() ?? "SECURITY_BRIEF.md";

        var table = new Table()
            .Border(TableBorder.Rounded)
            .BorderColor(Color.Green)
            .AddColumn("Setting")
            .AddColumn("Value");

        table.AddRow("Targets File", File.Exists(options.TargetsFile)
            ? $"[green]{Markup.Escape(options.TargetsFile)}[/]"
            : $"[red]{Markup.Escape(options.TargetsFile)} (not found)[/]");
        table.AddRow("Brief File", File.Exists(options.BriefFile)
            ? $"[green]{Markup.Escape(options.BriefFile)}[/]"
            : $"[red]{Markup.Escape(options.BriefFile)} (not found)[/]");
        table.AddRow("Rate Limit", "[white]30 req/min[/]");
        table.AddRow("Scope Enforcement", "[green]ON[/]");
        table.AddRow("Block Destructive", "[green]ON[/]");

        AnsiConsole.Write(table);
        AnsiConsole.WriteLine();

        if (!File.Exists(options.TargetsFile) || !File.Exists(options.BriefFile))
        {
            AnsiConsole.MarkupLine("[yellow]Required files not found.[/]");
            AnsiConsole.WriteLine();

            if (AnsiConsole.Confirm("[cyan]Create project files now?[/]", true))
            {
                AnsiConsole.WriteLine();
                var service = new FileCreationService();
                var result = service.CreateFiles();
                if (result.Success)
                {
                    options.TargetsFile = result.TargetsFilePath!;
                    options.BriefFile = result.BriefFilePath!;
                }
                else
                {
                    AnsiConsole.MarkupLine($"[red]Error:[/] {result.ErrorMessage}");
                    Environment.Exit(1);
                }
            }
            else
            {
                Environment.Exit(1);
            }
        }

        if (!AnsiConsole.Confirm("[green]Start security testing?[/]", true))
        {
            AnsiConsole.MarkupLine("[yellow]Cancelled.[/]");
            Environment.Exit(0);
        }

        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule().RuleStyle("red"));
        AnsiConsole.WriteLine();

        return options;
    }

    private static void ShowCliHelp()
    {
        AnsiConsole.WriteLine();
        AnsiConsole.Write(new Rule("[red]CLI Options[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        AnsiConsole.MarkupLine("[white]Usage:[/] wreck [[options]]");
        AnsiConsole.WriteLine();

        var table = new Table()
            .Border(TableBorder.Simple)
            .AddColumn(new TableColumn("[red]Option[/]").NoWrap())
            .AddColumn(new TableColumn("[red]Description[/]"))
            .AddColumn(new TableColumn("[red]Default[/]"));

        table.AddRow("[yellow]-t, --targets[/]", "Path to targets/scope file", "@targets.md");
        table.AddRow("[yellow]-b, --brief[/]", "Path to security brief file", "SECURITY_BRIEF.md");
        table.AddRow("[yellow]-m, --max-iterations[/]", "Maximum iterations", "50");
        table.AddRow("[yellow]-d, --delay[/]", "Seconds between iterations", "5");
        table.AddRow("[yellow]--timeout[/]", "Timeout per iteration (minutes)", "30");
        table.AddRow("[yellow]--rate-limit[/]", "Max requests per minute", "30");
        table.AddRow("", "", "");
        table.AddRow("[yellow]--no-verify[/]", "Skip finding verification", "OFF");
        table.AddRow("[yellow]--no-hooks[/]", "Disable safety hooks", "OFF");
        table.AddRow("[yellow]--report-dir[/]", "Report output directory", "reports");
        table.AddRow("[yellow]--dry-run[/]", "Validate config only", "OFF");
        table.AddRow("", "", "");
        table.AddRow("[yellow]-c, --config[/]", "Path to config file", "wreck.json");
        table.AddRow("[yellow]-v, --verbose[/]", "Show detailed output", "OFF");
        table.AddRow("[yellow]-s, --safe-mode[/]", "Disable streaming", "OFF");

        AnsiConsole.Write(table);
        AnsiConsole.WriteLine();

        AnsiConsole.MarkupLine("[white]Examples:[/]");
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine("  [grey]# Validate configuration[/]");
        AnsiConsole.MarkupLine("  wreck --dry-run");
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine("  [grey]# Run with custom rate limit[/]");
        AnsiConsole.MarkupLine("  wreck --rate-limit 60");
        AnsiConsole.WriteLine();
        AnsiConsole.MarkupLine("  [grey]# Limited iterations with verbose output[/]");
        AnsiConsole.MarkupLine("  wreck -m 10 -v");
        AnsiConsole.WriteLine();
    }

}
