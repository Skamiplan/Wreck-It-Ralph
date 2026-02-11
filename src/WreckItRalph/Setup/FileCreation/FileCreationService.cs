using Spectre.Console;

namespace WreckItRalph.Setup.FileCreation;

/// <summary>
/// Result of file creation operation.
/// </summary>
public record FileCreationResult(
    bool Success,
    string? TargetsFilePath,
    string? BriefFilePath,
    string? ErrorMessage);

/// <summary>
/// Orchestrates project file creation via templates or guided wizard.
/// </summary>
public class FileCreationService
{
    private const string DefaultTargetsFile = "@targets.md";
    private const string DefaultBriefFile = "SECURITY_BRIEF.md";
    private const string DefaultConfigFile = "wreck.json";

    /// <summary>
    /// Run the file creation flow.
    /// </summary>
    public FileCreationResult CreateFiles()
    {
        AnsiConsole.Write(new Rule("[red]Create Project Files[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        // Check for existing files
        var targetsExists = File.Exists(DefaultTargetsFile);
        var briefExists = File.Exists(DefaultBriefFile);

        if (targetsExists || briefExists)
        {
            AnsiConsole.MarkupLine("[yellow]Warning: Files already exist:[/]");
            if (targetsExists) AnsiConsole.MarkupLine($"  - {DefaultTargetsFile}");
            if (briefExists) AnsiConsole.MarkupLine($"  - {DefaultBriefFile}");
            AnsiConsole.WriteLine();

            if (!AnsiConsole.Confirm("[yellow]Overwrite existing files?[/]", false))
            {
                return new FileCreationResult(false, null, null, "Cancelled - files already exist");
            }
            AnsiConsole.WriteLine();
        }

        // Select creation method
        var method = AnsiConsole.Prompt(
            new SelectionPrompt<string>()
                .Title("[red]How would you like to create your files?[/]")
                .AddChoices(new[]
                {
                    "🔧 Guided creation (recommended)",
                    "⚡ Quick setup (minimal questions)",
                    "📄 Start blank (defaults only)"
                }));

        AnsiConsole.WriteLine();

        TemplateContext context;

        if (method.Contains("Guided"))
        {
            context = GuidedCreationWizard.Run();
        }
        else if (method.Contains("Quick"))
        {
            context = GuidedCreationWizard.RunMinimal();
        }
        else // blank
        {
            context = new TemplateContext(
                TargetName: "Web Application",
                BaseUrl: "https://example.com",
                ApplicationType: "Web Application",
                AuthType: "None (public)",
                LoginUrl: null,
                InScopePatterns: ["https://example.com/**"],
                OutOfScopePatterns: ["https://example.com/admin/**", "DELETE operations"],
                TestingPhases: ["Reconnaissance", "Authentication Testing", "Input Validation (XSS, SQLi)", "Access Control (IDOR)"]);
        }

        // Generate file contents
        var targetsContent = ProjectTemplates.GenerateTargetsFile(context);
        var briefContent = ProjectTemplates.GenerateBriefFile(context);

        // Preview
        if (!ShowPreviewAndConfirm(targetsContent, briefContent))
        {
            return new FileCreationResult(false, null, null, "Cancelled by user");
        }

        // Write files
        try
        {
            File.WriteAllText(DefaultTargetsFile, targetsContent);
            File.WriteAllText(DefaultBriefFile, briefContent);

            // Also create config file if it doesn't exist
            if (!File.Exists(DefaultConfigFile))
            {
                File.WriteAllText(DefaultConfigFile, ProjectTemplates.GenerateConfigFile());
                AnsiConsole.MarkupLine($"[green]✓[/] Created [white]{DefaultConfigFile}[/]");
            }

            AnsiConsole.WriteLine();
            AnsiConsole.MarkupLine($"[green]✓[/] Created [white]{DefaultTargetsFile}[/]");
            AnsiConsole.MarkupLine($"[green]✓[/] Created [white]{DefaultBriefFile}[/]");
            AnsiConsole.WriteLine();

            return new FileCreationResult(true, DefaultTargetsFile, DefaultBriefFile, null);
        }
        catch (Exception ex)
        {
            return new FileCreationResult(false, null, null, $"Failed to write files: {ex.Message}");
        }
    }

    private static bool ShowPreviewAndConfirm(string targetsContent, string briefContent)
    {
        AnsiConsole.Write(new Rule("[red]Preview[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        // Show @targets.md preview
        AnsiConsole.MarkupLine("[red]@targets.md:[/]");
        var targetsPanel = new Panel(Markup.Escape(TruncatePreview(targetsContent, 20)))
            .Border(BoxBorder.Rounded)
            .BorderColor(Color.Grey);
        AnsiConsole.Write(targetsPanel);
        AnsiConsole.WriteLine();

        // Show SECURITY_BRIEF.md preview
        AnsiConsole.MarkupLine("[red]SECURITY_BRIEF.md:[/]");
        var briefPanel = new Panel(Markup.Escape(TruncatePreview(briefContent, 15)))
            .Border(BoxBorder.Rounded)
            .BorderColor(Color.Grey);
        AnsiConsole.Write(briefPanel);
        AnsiConsole.WriteLine();

        // Offer full preview
        if (AnsiConsole.Confirm("[grey]Show full content?[/]", false))
        {
            AnsiConsole.WriteLine();
            AnsiConsole.Write(new Rule("[red]Full @targets.md[/]").RuleStyle("grey"));
            AnsiConsole.WriteLine(Markup.Escape(targetsContent));
            AnsiConsole.WriteLine();
            AnsiConsole.Write(new Rule("[red]Full SECURITY_BRIEF.md[/]").RuleStyle("grey"));
            AnsiConsole.WriteLine(Markup.Escape(briefContent));
            AnsiConsole.WriteLine();
        }

        return AnsiConsole.Confirm("[green]Write files to current directory?[/]", true);
    }

    private static string TruncatePreview(string content, int maxLines)
    {
        var lines = content.Split('\n');
        if (lines.Length <= maxLines)
            return content;

        var preview = string.Join('\n', lines.Take(maxLines));
        var remaining = lines.Length - maxLines;
        return $"{preview}\n... ({remaining} more lines)";
    }
}
