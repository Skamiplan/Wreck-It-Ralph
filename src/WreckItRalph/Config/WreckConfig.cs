using System.Text.Json;
using System.Text.Json.Serialization;

namespace WreckItRalph.Config;

/// <summary>
/// JSON configuration file for Wreck-It Ralph.
/// </summary>
public sealed class WreckConfig
{
    public const string DefaultFileName = "wreck.json";

    /// <summary>
    /// Path to the targets file.
    /// </summary>
    [JsonPropertyName("targetsFile")]
    public string? TargetsFile { get; set; }

    /// <summary>
    /// Path to the security brief file.
    /// </summary>
    [JsonPropertyName("briefFile")]
    public string? BriefFile { get; set; }

    /// <summary>
    /// Maximum iterations.
    /// </summary>
    [JsonPropertyName("maxIterations")]
    public int? MaxIterations { get; set; }

    /// <summary>
    /// Delay between iterations in seconds.
    /// </summary>
    [JsonPropertyName("delaySeconds")]
    public int? DelaySeconds { get; set; }

    /// <summary>
    /// Timeout per iteration in minutes.
    /// </summary>
    [JsonPropertyName("iterationTimeoutMinutes")]
    public int? IterationTimeoutMinutes { get; set; }

    /// <summary>
    /// Rate limit in requests per minute.
    /// </summary>
    [JsonPropertyName("rateLimitRpm")]
    public int? RateLimitRpm { get; set; }

    /// <summary>
    /// Enable finding verification.
    /// </summary>
    [JsonPropertyName("verifyFindings")]
    public bool? VerifyFindings { get; set; }

    /// <summary>
    /// Report output directory.
    /// </summary>
    [JsonPropertyName("reportDirectory")]
    public string? ReportDirectory { get; set; }

    /// <summary>
    /// Model to use.
    /// </summary>
    [JsonPropertyName("model")]
    public string? Model { get; set; }

    /// <summary>
    /// Verbose output.
    /// </summary>
    [JsonPropertyName("verbose")]
    public bool? Verbose { get; set; }

    /// <summary>
    /// Hooks configuration.
    /// </summary>
    [JsonPropertyName("hooks")]
    public HooksConfig? HooksConfig { get; set; }

    /// <summary>
    /// Load configuration from a JSON file.
    /// </summary>
    public static WreckConfig Load(string path)
    {
        if (!File.Exists(path))
        {
            return new WreckConfig();
        }

        try
        {
            var json = File.ReadAllText(path);
            return JsonSerializer.Deserialize(json, WreckConfigJsonContext.Default.WreckConfig) ?? new WreckConfig();
        }
        catch
        {
            return new WreckConfig();
        }
    }

    /// <summary>
    /// Convert to options, merging with CLI options (CLI takes precedence).
    /// </summary>
    public WreckOptions ToOptions(WreckOptions? cliOptions = null)
    {
        var options = new WreckOptions();

        // Apply config file values
        if (TargetsFile != null) options.TargetsFile = TargetsFile;
        if (BriefFile != null) options.BriefFile = BriefFile;
        if (MaxIterations.HasValue) options.MaxIterations = MaxIterations.Value;
        if (DelaySeconds.HasValue) options.DelaySeconds = DelaySeconds.Value;
        if (IterationTimeoutMinutes.HasValue) options.IterationTimeoutMinutes = IterationTimeoutMinutes.Value;
        if (RateLimitRpm.HasValue) options.RateLimitRpm = RateLimitRpm.Value;
        if (VerifyFindings.HasValue) options.VerifyFindings = VerifyFindings.Value;
        if (ReportDirectory != null) options.ReportDirectory = ReportDirectory;
        if (Model != null) options.Model = Model;
        if (Verbose.HasValue) options.Verbose = Verbose.Value;
        if (HooksConfig != null) options.HooksConfig = HooksConfig;

        // Apply CLI options (take precedence)
        if (cliOptions != null)
        {
            if (cliOptions.TargetsFile != "@targets.md") options.TargetsFile = cliOptions.TargetsFile;
            if (cliOptions.BriefFile != "SECURITY_BRIEF.md") options.BriefFile = cliOptions.BriefFile;
            if (cliOptions.MaxIterations != 50) options.MaxIterations = cliOptions.MaxIterations;
            if (cliOptions.DelaySeconds != 5) options.DelaySeconds = cliOptions.DelaySeconds;
            if (cliOptions.IterationTimeoutMinutes != 30) options.IterationTimeoutMinutes = cliOptions.IterationTimeoutMinutes;
            if (cliOptions.RateLimitRpm != 30) options.RateLimitRpm = cliOptions.RateLimitRpm;
            if (!cliOptions.VerifyFindings) options.VerifyFindings = false;
            if (cliOptions.ReportDirectory != "reports") options.ReportDirectory = cliOptions.ReportDirectory;
            if (cliOptions.Model != null) options.Model = cliOptions.Model;
            if (cliOptions.ApiKey != null) options.ApiKey = cliOptions.ApiKey;
            if (cliOptions.AuthToken != null) options.AuthToken = cliOptions.AuthToken;
            if (cliOptions.BaseUrl != null) options.BaseUrl = cliOptions.BaseUrl;
            if (cliOptions.Verbose) options.Verbose = true;
            if (cliOptions.SafeMode) options.SafeMode = true;
            if (!cliOptions.HooksEnabled) options.HooksEnabled = false;
            if (cliOptions.DryRun) options.DryRun = true;
            if (cliOptions.Headless) options.Headless = true;
        }

        return options;
    }
}

/// <summary>
/// JSON serialization context for config.
/// </summary>
[JsonSerializable(typeof(WreckConfig))]
[JsonSerializable(typeof(HooksConfig))]
public partial class WreckConfigJsonContext : JsonSerializerContext
{
}
