namespace WreckItRalph.Common;

/// <summary>
/// Centralized directory path helpers for consistent path construction.
/// </summary>
public static class Directories
{
    /// <summary>
    /// The working directory (current directory).
    /// </summary>
    public static string WorkingDir => Directory.GetCurrentDirectory();

    /// <summary>
    /// The logs directory.
    /// </summary>
    public static string Logs => Path.Combine(WorkingDir, "logs");

    /// <summary>
    /// The wreck-hooks data directory (inside logs).
    /// </summary>
    public static string HooksData => Path.Combine(Logs, "wreck-hooks");

    /// <summary>
    /// The wreck-hooks scripts directory.
    /// </summary>
    public static string HookScripts => Path.Combine(WorkingDir, "wreck-hooks");

    /// <summary>
    /// The evidence directory.
    /// </summary>
    public static string Evidence => Path.Combine(WorkingDir, "evidence");

    /// <summary>
    /// The screenshots directory.
    /// </summary>
    public static string Screenshots => Path.Combine(WorkingDir, "screenshots");

    /// <summary>
    /// The findings directory.
    /// </summary>
    public static string Findings => Path.Combine(WorkingDir, "findings");

    /// <summary>
    /// The reports directory.
    /// </summary>
    public static string Reports => Path.Combine(WorkingDir, "reports");

    /// <summary>
    /// The .claude directory for settings.
    /// </summary>
    public static string Claude => Path.Combine(WorkingDir, ".claude");

    /// <summary>
    /// The current iteration log file path.
    /// </summary>
    public static string CurrentIterationLog => Path.Combine(Logs, "current_iteration.log");
}
