using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace WreckItRalph.Services;

/// <summary>
/// Service for managing temporary email addresses during testing.
/// Works with browser automation - Claude uses this to track emails.
/// </summary>
public sealed partial class TempEmailService : ITempEmailService
{
    private readonly string _dataDirectory;
    private readonly object _lock = new();
    private readonly List<TempEmailSession> _sessions = new();

    // Common temp email providers with their characteristics
    public static readonly IReadOnlyList<TempEmailProvider> Providers = new List<TempEmailProvider>
    {
        new()
        {
            Name = "10MinuteMail",
            Url = "https://10minutemail.net/",
            EmailSelector = "#mail-address, .mail-address, input[readonly]",
            RefreshSelector = "#refresh, .refresh-btn",
            InboxSelector = ".mail-list, #mail-list, .inbox",
            EmailItemSelector = ".mail-item, .email-item, tr.mail",
            LifetimeMinutes = 10,
            CanExtend = true,
            Notes = "Click 'Get 10 more minutes' to extend"
        },
        new()
        {
            Name = "TempMail",
            Url = "https://temp-mail.org/",
            EmailSelector = "#mail",
            RefreshSelector = "#refresh",
            InboxSelector = ".inbox-dataList",
            EmailItemSelector = ".mail",
            LifetimeMinutes = 60,
            CanExtend = false,
            Notes = "Longer lifetime, may have ads"
        },
        new()
        {
            Name = "Guerrilla Mail",
            Url = "https://www.guerrillamail.com/",
            EmailSelector = "#email-widget",
            RefreshSelector = "#refresh-button",
            InboxSelector = "#email_list",
            EmailItemSelector = ".email-row",
            LifetimeMinutes = 60,
            CanExtend = true,
            Notes = "Can set custom email prefix"
        }
    };

    // Regex patterns for extracting verification links from emails
    [GeneratedRegex(@"https?://[^\s""'<>]+(?:verify|confirm|activate|registration|token|validate)[^\s""'<>]*", RegexOptions.IgnoreCase)]
    private static partial Regex VerificationLinkRegex();

    [GeneratedRegex(@"(?:code|pin|otp)[\s:]+(\d{4,8})", RegexOptions.IgnoreCase)]
    private static partial Regex VerificationCodeRegex();

    public TempEmailService(string workingDirectory)
    {
        _dataDirectory = Path.Combine(workingDirectory, "logs", "temp-emails");
        Directory.CreateDirectory(_dataDirectory);
    }

    public string SessionsFilePath => Path.Combine(_dataDirectory, "email-sessions.json");

    /// <summary>
    /// Start tracking a new temp email session.
    /// </summary>
    public TempEmailSession StartSession(string email, string provider, int iteration)
    {
        var session = new TempEmailSession
        {
            Id = Guid.NewGuid().ToString("N")[..8],
            Email = email,
            Provider = provider,
            CreatedAt = DateTime.Now,
            Iteration = iteration,
            ExpiresAt = DateTime.Now.AddMinutes(GetProviderLifetime(provider))
        };

        lock (_lock)
        {
            _sessions.Add(session);
        }

        return session;
    }

    /// <summary>
    /// Record that a verification email was received.
    /// </summary>
    public void RecordEmailReceived(string sessionId, string subject, string? verificationLink, string? verificationCode)
    {
        lock (_lock)
        {
            var session = _sessions.FirstOrDefault(s => s.Id == sessionId);
            if (session != null)
            {
                session.EmailsReceived.Add(new ReceivedEmail
                {
                    Subject = subject,
                    ReceivedAt = DateTime.Now,
                    VerificationLink = verificationLink,
                    VerificationCode = verificationCode
                });
            }
        }
    }

    /// <summary>
    /// Record that an account was registered with this email.
    /// </summary>
    public void RecordRegistration(string sessionId, string targetUrl, string? username, string? password)
    {
        lock (_lock)
        {
            var session = _sessions.FirstOrDefault(s => s.Id == sessionId);
            if (session != null)
            {
                session.Registrations.Add(new AccountRegistration
                {
                    TargetUrl = targetUrl,
                    Username = username,
                    Password = password,
                    RegisteredAt = DateTime.Now
                });
            }
        }
    }

    /// <summary>
    /// Mark session as verified (verification link clicked successfully).
    /// </summary>
    public void MarkVerified(string sessionId)
    {
        lock (_lock)
        {
            var session = _sessions.FirstOrDefault(s => s.Id == sessionId);
            if (session != null)
            {
                session.IsVerified = true;
                session.VerifiedAt = DateTime.Now;
            }
        }
    }

    /// <summary>
    /// Get all active sessions.
    /// </summary>
    public IReadOnlyList<TempEmailSession> GetActiveSessions()
    {
        lock (_lock)
        {
            return _sessions
                .Where(s => s.ExpiresAt > DateTime.Now)
                .OrderByDescending(s => s.CreatedAt)
                .ToList();
        }
    }

    /// <summary>
    /// Get all sessions (including expired).
    /// </summary>
    public IReadOnlyList<TempEmailSession> GetAllSessions()
    {
        lock (_lock)
        {
            return _sessions.ToList();
        }
    }

    /// <summary>
    /// Get verified accounts that can be used for testing.
    /// </summary>
    public IReadOnlyList<TestAccount> GetVerifiedAccounts()
    {
        lock (_lock)
        {
            return _sessions
                .Where(s => s.IsVerified)
                .SelectMany(s => s.Registrations.Select(r => new TestAccount
                {
                    Email = s.Email,
                    Username = r.Username,
                    Password = r.Password,
                    TargetUrl = r.TargetUrl,
                    RegisteredAt = r.RegisteredAt,
                    VerifiedAt = s.VerifiedAt
                }))
                .ToList();
        }
    }

    /// <summary>
    /// Extract verification links from email content.
    /// </summary>
    public static IReadOnlyList<string> ExtractVerificationLinks(string emailContent)
    {
        return VerificationLinkRegex()
            .Matches(emailContent)
            .Select(m => m.Value)
            .Distinct()
            .ToList();
    }

    /// <summary>
    /// Extract verification codes from email content.
    /// </summary>
    public static string? ExtractVerificationCode(string emailContent)
    {
        var match = VerificationCodeRegex().Match(emailContent);
        return match.Success ? match.Groups[1].Value : null;
    }

    /// <summary>
    /// Get recommended provider for the situation.
    /// </summary>
    public TempEmailProvider GetRecommendedProvider()
    {
        // Prefer 10minutemail for quick tests
        return Providers[0];
    }

    public async Task SaveStateAsync(CancellationToken cancellationToken = default)
    {
        List<TempEmailSession> sessions;
        lock (_lock)
        {
            sessions = _sessions.ToList();
        }

        var json = JsonSerializer.Serialize(sessions, TempEmailJsonContext.Default.ListTempEmailSession);
        await File.WriteAllTextAsync(SessionsFilePath, json, cancellationToken);
    }

    public async Task LoadStateAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(SessionsFilePath))
            return;

        try
        {
            var json = await File.ReadAllTextAsync(SessionsFilePath, cancellationToken);
            var sessions = JsonSerializer.Deserialize(json, TempEmailJsonContext.Default.ListTempEmailSession);

            if (sessions != null)
            {
                lock (_lock)
                {
                    _sessions.Clear();
                    _sessions.AddRange(sessions);
                }
            }
        }
        catch
        {
            // Ignore corrupt state
        }
    }

    private static int GetProviderLifetime(string provider)
    {
        var p = Providers.FirstOrDefault(x => x.Name.Equals(provider, StringComparison.OrdinalIgnoreCase));
        return p?.LifetimeMinutes ?? 10;
    }
}

/// <summary>
/// Interface for temp email service.
/// </summary>
public interface ITempEmailService
{
    TempEmailSession StartSession(string email, string provider, int iteration);
    void RecordEmailReceived(string sessionId, string subject, string? verificationLink, string? verificationCode);
    void RecordRegistration(string sessionId, string targetUrl, string? username, string? password);
    void MarkVerified(string sessionId);
    IReadOnlyList<TempEmailSession> GetActiveSessions();
    IReadOnlyList<TempEmailSession> GetAllSessions();
    IReadOnlyList<TestAccount> GetVerifiedAccounts();
    TempEmailProvider GetRecommendedProvider();
    Task SaveStateAsync(CancellationToken cancellationToken = default);
    Task LoadStateAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// A temp email provider configuration.
/// </summary>
public sealed record TempEmailProvider
{
    public string Name { get; init; } = "";
    public string Url { get; init; } = "";
    public string EmailSelector { get; init; } = "";
    public string RefreshSelector { get; init; } = "";
    public string InboxSelector { get; init; } = "";
    public string EmailItemSelector { get; init; } = "";
    public int LifetimeMinutes { get; init; }
    public bool CanExtend { get; init; }
    public string? Notes { get; init; }
}

/// <summary>
/// A temp email session.
/// </summary>
public sealed class TempEmailSession
{
    public string Id { get; init; } = "";
    public string Email { get; init; } = "";
    public string Provider { get; init; } = "";
    public DateTime CreatedAt { get; init; }
    public DateTime ExpiresAt { get; set; }
    public int Iteration { get; init; }
    public bool IsVerified { get; set; }
    public DateTime? VerifiedAt { get; set; }
    public List<ReceivedEmail> EmailsReceived { get; init; } = new();
    public List<AccountRegistration> Registrations { get; init; } = new();
}

/// <summary>
/// An email received in a temp inbox.
/// </summary>
public sealed class ReceivedEmail
{
    public string Subject { get; init; } = "";
    public DateTime ReceivedAt { get; init; }
    public string? VerificationLink { get; init; }
    public string? VerificationCode { get; init; }
}

/// <summary>
/// An account registration.
/// </summary>
public sealed class AccountRegistration
{
    public string TargetUrl { get; init; } = "";
    public string? Username { get; init; }
    public string? Password { get; init; }
    public DateTime RegisteredAt { get; init; }
}

/// <summary>
/// A verified test account ready for use.
/// </summary>
public sealed record TestAccount
{
    public string Email { get; init; } = "";
    public string? Username { get; init; }
    public string? Password { get; init; }
    public string TargetUrl { get; init; } = "";
    public DateTime RegisteredAt { get; init; }
    public DateTime? VerifiedAt { get; init; }
}

/// <summary>
/// JSON serialization context.
/// </summary>
[JsonSerializable(typeof(List<TempEmailSession>))]
[JsonSerializable(typeof(TempEmailSession))]
[JsonSerializable(typeof(TempEmailProvider))]
[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
public partial class TempEmailJsonContext : JsonSerializerContext { }
