namespace WreckItRalph.Tray;

/// <summary>
/// Plays audio notifications for Wreck-It Ralph events.
/// On non-Windows platforms, audio notifications are silently disabled.
/// </summary>
public sealed class AudioNotificationService
{
    private readonly bool _enabled;

    public AudioNotificationService(bool enabled = true)
    {
        // Only enable on Windows where System.Media is available
        _enabled = enabled && OperatingSystem.IsWindows();
    }

    /// <summary>
    /// Play sound for iteration complete.
    /// </summary>
    public void PlayIterationComplete()
    {
        if (!_enabled) return;
        PlaySystemSound("Asterisk");
    }

    /// <summary>
    /// Play sound for all tasks complete (success).
    /// </summary>
    public void PlayComplete()
    {
        if (!_enabled) return;
        PlaySystemSound("Exclamation");
    }

    /// <summary>
    /// Play sound for error.
    /// </summary>
    public void PlayError()
    {
        if (!_enabled) return;
        PlaySystemSound("Hand");
    }

    /// <summary>
    /// Play sound for warning/blocked.
    /// </summary>
    public void PlayWarning()
    {
        if (!_enabled) return;
        PlaySystemSound("Beep");
    }

    /// <summary>
    /// Play sound when Wreck starts.
    /// </summary>
    public void PlayStartup()
    {
        if (!_enabled) return;
        try
        {
            Console.Beep(800, 150);
        }
        catch
        {
            // Console.Beep may not be supported on all platforms
        }
    }

    /// <summary>
    /// Play sound for new finding discovered.
    /// </summary>
    public void PlayFindingDiscovered()
    {
        if (!_enabled) return;
        try
        {
            Console.Beep(1000, 100);
            Thread.Sleep(50);
            Console.Beep(1200, 100);
        }
        catch
        {
            // Console.Beep may not be supported on all platforms
        }
    }

#if WINDOWS
    private static void PlaySystemSound(string soundName)
    {
        try
        {
            var sound = soundName switch
            {
                "Asterisk" => System.Media.SystemSounds.Asterisk,
                "Exclamation" => System.Media.SystemSounds.Exclamation,
                "Hand" => System.Media.SystemSounds.Hand,
                "Beep" => System.Media.SystemSounds.Beep,
                _ => System.Media.SystemSounds.Beep
            };
            sound.Play();
        }
        catch
        {
            // Ignore audio errors - not critical
        }
    }
#else
    private static void PlaySystemSound(string soundName)
    {
        // System sounds not available on non-Windows platforms
    }
#endif
}
