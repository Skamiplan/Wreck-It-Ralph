using System.CommandLine;
using System.CommandLine.Parsing;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Spectre.Console;
using WreckItRalph.Config;
using WreckItRalph.Hooks;
using WreckItRalph.Orchestration;
using WreckItRalph.Output;
using WreckItRalph.Reporting;
using WreckItRalph.Services;
using WreckItRalph.Setup;
using WreckItRalph.Tray;
using WreckItRalph.Hooks.Skills;

// Enable UTF-8 output for emoji support
Console.OutputEncoding = Encoding.UTF8;

// Tell Spectre.Console to use ANSI
AnsiConsole.Profile.Capabilities.Ansi = true;
AnsiConsole.Profile.Capabilities.Links = true;

// If no arguments, run interactive setup
if (args.Length == 0)
{
    return await RunWithOptions(InteractiveSetup.Run());
}

// Define CLI options
var targetsOption = new Option<string>("--targets", "-t") { Description = "Path to the targets/scope file" };
targetsOption.DefaultValueFactory = _ => "@targets.md";

var briefOption = new Option<string>("--brief", "-b") { Description = "Path to the security brief file" };
briefOption.DefaultValueFactory = _ => "SECURITY_BRIEF.md";

var maxIterationsOption = new Option<int>("--max-iterations", "-m") { Description = "Maximum number of iterations before stopping" };
maxIterationsOption.DefaultValueFactory = _ => 50;

var delayOption = new Option<int>("--delay", "-d") { Description = "Seconds to wait between iterations" };
delayOption.DefaultValueFactory = _ => 5;

var timeoutOption = new Option<int>("--timeout") { Description = "Timeout per iteration in minutes" };
timeoutOption.DefaultValueFactory = _ => 30;

var rateLimitOption = new Option<int>("--rate-limit") { Description = "Maximum requests per minute" };
rateLimitOption.DefaultValueFactory = _ => 30;

var noVerifyOption = new Option<bool>("--no-verify") { Description = "Skip finding verification" };
noVerifyOption.DefaultValueFactory = _ => false;

var reportDirOption = new Option<string>("--report-dir") { Description = "Report output directory" };
reportDirOption.DefaultValueFactory = _ => "reports";

var configFileOption = new Option<string?>("--config", "-c") { Description = "Path to config file (default: wreck.json)" };
configFileOption.DefaultValueFactory = _ => null;

var safeModeOption = new Option<bool>("--safe-mode", "-s") { Description = "Use cmd.exe without streaming (safer but less responsive)" };
safeModeOption.DefaultValueFactory = _ => false;

var modelOption = new Option<string?>("--model") { Description = "Model to use" };
modelOption.DefaultValueFactory = _ => null;

var apiKeyOption = new Option<string?>("--api-key") { Description = "API key for the model provider" };
apiKeyOption.DefaultValueFactory = _ => null;

var verboseOption = new Option<bool>("--verbose", "-v") { Description = "Show verbose output" };
verboseOption.DefaultValueFactory = _ => false;

var noHooksOption = new Option<bool>("--no-hooks") { Description = "Disable safety hooks" };
noHooksOption.DefaultValueFactory = _ => false;

var dryRunOption = new Option<bool>("--dry-run") { Description = "Validate configuration without testing" };
dryRunOption.DefaultValueFactory = _ => false;

var headlessOption = new Option<bool>("--headless") { Description = "Run Playwright browser in headless mode" };
headlessOption.DefaultValueFactory = _ => false;

// Create root command
var rootCommand = new RootCommand("Wreck-It Ralph - Autonomous Web Application Security Testing Agent")
{
    targetsOption,
    briefOption,
    maxIterationsOption,
    delayOption,
    timeoutOption,
    rateLimitOption,
    noVerifyOption,
    reportDirOption,
    configFileOption,
    safeModeOption,
    modelOption,
    apiKeyOption,
    verboseOption,
    noHooksOption,
    dryRunOption,
    headlessOption
};

// Set handler
rootCommand.SetAction(async (parseResult, cancellationToken) =>
{
    var console = new ConsoleOutput();

    // Load config file
    var configPath = parseResult.GetValue(configFileOption);
    var configFile = configPath ?? WreckConfig.DefaultFileName;
    var config = WreckConfig.Load(configFile);

    if (File.Exists(configFile))
    {
        console.ShowConfigLoaded(configFile);
    }

    // Build options from CLI args (CLI takes precedence over config)
    var cliOptions = new WreckOptions
    {
        TargetsFile = parseResult.GetValue(targetsOption)!,
        BriefFile = parseResult.GetValue(briefOption)!,
        MaxIterations = parseResult.GetValue(maxIterationsOption),
        DelaySeconds = parseResult.GetValue(delayOption),
        IterationTimeoutMinutes = parseResult.GetValue(timeoutOption),
        RateLimitRpm = parseResult.GetValue(rateLimitOption),
        VerifyFindings = !parseResult.GetValue(noVerifyOption),
        ReportDirectory = parseResult.GetValue(reportDirOption)!,
        SafeMode = parseResult.GetValue(safeModeOption),
        Model = parseResult.GetValue(modelOption),
        ApiKey = parseResult.GetValue(apiKeyOption),
        Verbose = parseResult.GetValue(verboseOption),
        HooksEnabled = !parseResult.GetValue(noHooksOption),
        DryRun = parseResult.GetValue(dryRunOption),
        Headless = parseResult.GetValue(headlessOption)
    };

    // Merge with config
    var options = config.ToOptions(cliOptions);

    // Build services
    var services = new ServiceCollection();
    ConfigureServices(services, options, console);
    var serviceProvider = services.BuildServiceProvider();

    // Get orchestrator and run
    var orchestrator = serviceProvider.GetRequiredService<WreckOrchestrator>();

    return await orchestrator.RunAsync(cancellationToken);
});

// Run
return await rootCommand.Parse(args).InvokeAsync();

// Helper method to run with pre-configured options (used by interactive setup)
static async Task<int> RunWithOptions(WreckOptions options)
{
    var console = new ConsoleOutput();

    var services = new ServiceCollection();
    ConfigureServices(services, options, console);
    var serviceProvider = services.BuildServiceProvider();

    var orchestrator = serviceProvider.GetRequiredService<WreckOrchestrator>();

    using var cts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        cts.Cancel();
    };

    return await orchestrator.RunAsync(cts.Token);
}

// Shared service registration (eliminates duplication between CLI and interactive modes)
static void ConfigureServices(ServiceCollection services, WreckOptions options, ConsoleOutput console)
{
    var workingDir = Directory.GetCurrentDirectory();

    services.AddSingleton(options);
    services.AddSingleton<IClaudeRunner>(new ClaudeRunner(
        options.SafeMode,
        options.Model,
        options.ApiKey,
        options.AuthToken,
        options.BaseUrl,
        options.Verbose));
    services.AddSingleton<ITargetFileService, TargetFileService>();
    services.AddSingleton<IWreckStatusParser, WreckStatusParser>();
    services.AddSingleton<ILoggingService, LoggingService>();
    services.AddSingleton<IHealthCheckService, HealthCheckService>();
    services.AddSingleton<ISessionHealthService>(sp =>
        new SessionHealthService(Path.Combine(workingDir, "logs", "wreck-hooks")));
    services.AddSingleton<ICheckpointService>(sp =>
        new CheckpointService(workingDir, options.Verbose));
    services.AddSingleton<ISafetyHookManager>(sp =>
        new SafetyHookManager(options, sp.GetRequiredService<ISessionHealthService>()));
    services.AddSingleton<ISkillManager, SkillManager>();
    services.AddSingleton<IFindingService, FindingService>();
    services.AddSingleton<IEvidenceService>(sp =>
        new EvidenceService(workingDir, options.Verbose));
    services.AddSingleton<IReconArtifactService>(sp =>
        new ReconArtifactService(workingDir, options.PreserveReconArtifacts, options.Verbose));
    services.AddSingleton<IScopeLearningService>(sp =>
        new ScopeLearningService(workingDir));
    services.AddSingleton<ITempEmailService>(sp =>
        new TempEmailService(workingDir));
    services.AddSingleton<IFindingVerificationService>(sp =>
        new FindingVerificationService(
            sp.GetRequiredService<IClaudeRunner>(),
            Path.Combine(workingDir, "evidence"),
            options.Verbose));
    services.AddSingleton<IReportGenerator, ReportGenerator>();
    services.AddSingleton(console);

    // Tray and audio services (Windows-only features with graceful fallback)
    services.AddSingleton<ITrayService>(sp =>
    {
#if WINDOWS
        return options.TrayEnabled ? new TrayIconService(options.NotificationsEnabled) : new NullTrayService();
#else
        return new NullTrayService();
#endif
    });
    services.AddSingleton(sp => new AudioNotificationService(options.AudioEnabled));

    services.AddSingleton<WreckOrchestrator>();
}
