using Spectre.Console;

namespace WreckItRalph.Setup.FileCreation;

/// <summary>
/// Guided wizard to collect target information via Spectre.Console prompts.
/// </summary>
public static class GuidedCreationWizard
{
    private static readonly string[] ApplicationTypes =
    [
        "Web Application",
        "REST API",
        "Single Page App (SPA)",
        "Mobile Backend",
        "GraphQL API"
    ];

    private static readonly string[] AuthTypes =
    [
        "None (public)",
        "Form Login",
        "Basic Auth",
        "Bearer Token / JWT",
        "OAuth2 / SSO",
        "API Key"
    ];

    private static readonly string[] TestingPhases =
    [
        "Reconnaissance",
        "Authentication Testing",
        "Input Validation (XSS, SQLi)",
        "Access Control (IDOR)",
        "Business Logic",
        "API Security",
        "File Upload Testing",
        "Session Management",
        "Cryptography Testing",
        "Error Handling",
        "Client-Side Security",
        "SSRF Testing"
    ];

    private static readonly string[] CommonExclusions =
    [
        "/admin/**",
        "/backup/**",
        "/internal/**",
        "DELETE operations",
        "Production database endpoints",
        "Third-party integrations",
        "Payment processing endpoints"
    ];

    /// <summary>
    /// Run the full guided creation wizard.
    /// </summary>
    public static TemplateContext Run()
    {
        AnsiConsole.Write(new Rule("[red]Target Configuration[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        // Target name
        var targetName = AnsiConsole.Prompt(
            new TextPrompt<string>("[red]Target name[/] [grey](e.g., Internal HR Portal)[/]:")
                .DefaultValue("Web Application")
                .Validate(name =>
                    string.IsNullOrWhiteSpace(name)
                        ? ValidationResult.Error("Name cannot be empty")
                        : ValidationResult.Success()));

        AnsiConsole.MarkupLine($"[green]✓[/] Target: [white]{Markup.Escape(targetName)}[/]");
        AnsiConsole.WriteLine();

        // Base URL
        var baseUrl = AnsiConsole.Prompt(
            new TextPrompt<string>("[red]Base URL[/] [grey](e.g., https://app.company.com)[/]:")
                .Validate(url =>
                {
                    if (string.IsNullOrWhiteSpace(url))
                        return ValidationResult.Error("URL is required");
                    if (!url.StartsWith("http://") && !url.StartsWith("https://"))
                        return ValidationResult.Error("URL must start with http:// or https://");
                    return ValidationResult.Success();
                }));

        // Normalize URL
        baseUrl = baseUrl.TrimEnd('/');
        AnsiConsole.MarkupLine($"[green]✓[/] URL: [white]{Markup.Escape(baseUrl)}[/]");
        AnsiConsole.WriteLine();

        // Application type
        var appType = AnsiConsole.Prompt(
            new SelectionPrompt<string>()
                .Title("[red]Application type:[/]")
                .AddChoices(ApplicationTypes));

        AnsiConsole.MarkupLine($"[green]✓[/] Type: [white]{appType}[/]");
        AnsiConsole.WriteLine();

        // Authentication
        AnsiConsole.Write(new Rule("[red]Authentication[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        var authType = AnsiConsole.Prompt(
            new SelectionPrompt<string>()
                .Title("[red]Authentication type:[/]")
                .AddChoices(AuthTypes));

        string? loginUrl = null;
        if (authType == "Form Login")
        {
            loginUrl = AnsiConsole.Prompt(
                new TextPrompt<string>("[red]Login URL path[/] [grey](e.g., /login)[/]:")
                    .DefaultValue("/login"));
            AnsiConsole.MarkupLine($"[green]✓[/] Login URL: [white]{Markup.Escape(loginUrl)}[/]");
        }
        else
        {
            AnsiConsole.MarkupLine($"[green]✓[/] Auth: [white]{authType}[/]");
        }
        AnsiConsole.WriteLine();

        // Scope
        AnsiConsole.Write(new Rule("[red]Testing Scope[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        AnsiConsole.MarkupLine("[grey]Define what URLs are in-scope for testing.[/]");
        AnsiConsole.MarkupLine("[grey]Use ** for recursive matching (e.g., /api/** matches all API endpoints)[/]");
        AnsiConsole.WriteLine();

        // In-scope patterns
        var inScopePatterns = new List<string> { $"{baseUrl}/**" };
        AnsiConsole.MarkupLine($"[green]✓[/] Default in-scope: [white]{baseUrl}/**[/]");

        if (AnsiConsole.Confirm("[cyan]Add additional in-scope patterns?[/]", false))
        {
            while (true)
            {
                var pattern = AnsiConsole.Prompt(
                    new TextPrompt<string>("[red]In-scope pattern[/] [grey](empty to finish)[/]:")
                        .AllowEmpty());

                if (string.IsNullOrWhiteSpace(pattern))
                    break;

                inScopePatterns.Add(pattern);
                AnsiConsole.MarkupLine($"[green]✓[/] Added: [white]{Markup.Escape(pattern)}[/]");
            }
        }
        AnsiConsole.WriteLine();

        // Out-of-scope patterns
        AnsiConsole.MarkupLine("[grey]Select common exclusions (out-of-scope):[/]");

        // Build choices with URL prefix
        var exclusionChoices = CommonExclusions
            .Select(e => e.StartsWith("/") ? $"{baseUrl}{e}" : e)
            .ToArray();

        var outOfScopePatterns = AnsiConsole.Prompt(
            new MultiSelectionPrompt<string>()
                .Title("[red]Out-of-scope patterns:[/]")
                .PageSize(10)
                .InstructionsText("[grey](Press [blue]<space>[/] to toggle, [green]<enter>[/] to confirm)[/]")
                .AddChoices(exclusionChoices)
                .Select(exclusionChoices[0])  // admin
                .Select(exclusionChoices[3])); // DELETE operations

        if (AnsiConsole.Confirm("[cyan]Add custom out-of-scope patterns?[/]", false))
        {
            while (true)
            {
                var pattern = AnsiConsole.Prompt(
                    new TextPrompt<string>("[red]Out-of-scope pattern[/] [grey](empty to finish)[/]:")
                        .AllowEmpty());

                if (string.IsNullOrWhiteSpace(pattern))
                    break;

                outOfScopePatterns.Add(pattern);
                AnsiConsole.MarkupLine($"[green]✓[/] Added: [white]{Markup.Escape(pattern)}[/]");
            }
        }
        AnsiConsole.WriteLine();

        // Testing phases
        AnsiConsole.Write(new Rule("[red]Testing Phases[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        var selectedPhases = AnsiConsole.Prompt(
            new MultiSelectionPrompt<string>()
                .Title("[red]Which testing phases to include?[/]")
                .PageSize(10)
                .InstructionsText("[grey](Press [blue]<space>[/] to toggle, [green]<enter>[/] to confirm)[/]")
                .AddChoices(TestingPhases)
                .Select("Reconnaissance")
                .Select("Authentication Testing")
                .Select("Input Validation (XSS, SQLi)")
                .Select("Access Control (IDOR)"));

        AnsiConsole.MarkupLine($"[green]✓[/] Selected {selectedPhases.Count} testing phases");
        AnsiConsole.WriteLine();

        // Testing capabilities
        AnsiConsole.Write(new Rule("[red]Testing Capabilities[/]").RuleStyle("grey"));
        AnsiConsole.WriteLine();

        var enableTempEmail = AnsiConsole.Confirm(
            "[cyan]Enable temp email account creation?[/] [grey](for authenticated testing via 10minutemail.net)[/]",
            defaultValue: authType != "None (public)");

        if (enableTempEmail)
        {
            AnsiConsole.MarkupLine("[green]✓[/] Temp email enabled - Claude will create accounts for authenticated testing");
        }
        else
        {
            AnsiConsole.MarkupLine("[grey]✓[/] Temp email disabled - unauthenticated testing only");
        }
        AnsiConsole.WriteLine();

        return new TemplateContext(
            TargetName: targetName,
            BaseUrl: baseUrl,
            ApplicationType: appType,
            AuthType: authType,
            LoginUrl: loginUrl,
            InScopePatterns: inScopePatterns.ToArray(),
            OutOfScopePatterns: outOfScopePatterns.ToArray(),
            TestingPhases: selectedPhases.ToArray(),
            EnableTempEmailAccounts: enableTempEmail);
    }

    /// <summary>
    /// Run a minimal version (just name and URL).
    /// </summary>
    public static TemplateContext RunMinimal()
    {
        var targetName = AnsiConsole.Prompt(
            new TextPrompt<string>("[red]Target name:[/]")
                .DefaultValue("Web Application"));

        var baseUrl = AnsiConsole.Prompt(
            new TextPrompt<string>("[red]Base URL:[/]")
                .Validate(url =>
                {
                    if (string.IsNullOrWhiteSpace(url))
                        return ValidationResult.Error("URL is required");
                    if (!url.StartsWith("http://") && !url.StartsWith("https://"))
                        return ValidationResult.Error("URL must start with http:// or https://");
                    return ValidationResult.Success();
                }));

        baseUrl = baseUrl.TrimEnd('/');

        return new TemplateContext(
            TargetName: targetName,
            BaseUrl: baseUrl,
            ApplicationType: "Web Application",
            AuthType: "None (public)",
            LoginUrl: null,
            InScopePatterns: [$"{baseUrl}/**"],
            OutOfScopePatterns: [$"{baseUrl}/admin/**", "DELETE operations"],
            TestingPhases: ["Reconnaissance", "Authentication Testing", "Input Validation (XSS, SQLi)", "Access Control (IDOR)"],
            EnableTempEmailAccounts: false);
    }
}
