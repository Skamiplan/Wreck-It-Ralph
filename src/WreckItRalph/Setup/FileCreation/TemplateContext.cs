namespace WreckItRalph.Setup.FileCreation;

/// <summary>
/// Context collected from user for generating project files.
/// </summary>
public record TemplateContext(
    string TargetName,
    string BaseUrl,
    string ApplicationType,
    string AuthType,
    string? LoginUrl,
    string[] InScopePatterns,
    string[] OutOfScopePatterns,
    string[] TestingPhases,
    bool EnableTempEmailAccounts = false);
