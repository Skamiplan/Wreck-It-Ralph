using WreckItRalph.Config;
using WreckItRalph.Hooks;
using WreckItRalph.Models;

namespace WreckItRalph.Tests.Hooks;

public class SafetyHookManagerTests
{
    private readonly WreckOptions _options = new()
    {
        HooksEnabled = true,
        RateLimitRpm = 30,
        HooksConfig = new HooksConfig
        {
            Enabled = true,
            ScopeEnforcement = true,
            RateLimiting = true,
            BlockDestructive = true
        }
    };

    [Fact]
    public void CheckUrlInScope_InScopeUrl_ReturnsAllowed()
    {
        var manager = new SafetyHookManager(_options);
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string> { "https://example.com/**" },  // ** for recursive matching
            OutOfScope = new List<string>()
        };

        // Initialize with target (normally done via InitializeAsync)
        var field = typeof(SafetyHookManager).GetField("_currentTarget",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        field!.SetValue(manager, target);

        var (allowed, reason) = manager.CheckUrlInScope("https://example.com/api/users");

        Assert.True(allowed);
        Assert.Null(reason);
    }

    [Fact]
    public void CheckUrlInScope_OutOfScopeUrl_ReturnsBlocked()
    {
        var manager = new SafetyHookManager(_options);
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string> { "https://example.com/*" },
            OutOfScope = new List<string> { "https://example.com/admin/*" }
        };

        var field = typeof(SafetyHookManager).GetField("_currentTarget",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        field!.SetValue(manager, target);

        var (allowed, reason) = manager.CheckUrlInScope("https://example.com/admin/settings");

        Assert.False(allowed);
        Assert.NotNull(reason);
        Assert.Contains("out-of-scope", reason);
    }

    [Fact]
    public void CheckUrlInScope_ExternalUrl_ReturnsBlocked()
    {
        var manager = new SafetyHookManager(_options);
        var target = new Target
        {
            BaseUrl = "https://example.com",
            InScope = new List<string> { "https://example.com/*" },
            OutOfScope = new List<string>()
        };

        var field = typeof(SafetyHookManager).GetField("_currentTarget",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        field!.SetValue(manager, target);

        var (allowed, reason) = manager.CheckUrlInScope("https://malicious.com/attack");

        Assert.False(allowed);
        Assert.NotNull(reason);
    }

    [Fact]
    public void CheckPayloadSafety_SafePayload_ReturnsAllowed()
    {
        var manager = new SafetyHookManager(_options);

        var (allowed, reason) = manager.CheckPayloadSafety("<img src=x onerror=alert(1)>");

        Assert.True(allowed);
        Assert.Null(reason);
    }

    [Fact]
    public void CheckPayloadSafety_CookieStealingPayload_ReturnsBlocked()
    {
        var manager = new SafetyHookManager(_options);

        var (allowed, reason) = manager.CheckPayloadSafety("<script>document.cookie</script>");

        Assert.False(allowed);
        Assert.NotNull(reason);
        Assert.Contains("destructive", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CheckPayloadSafety_SqlDropTable_ReturnsBlocked()
    {
        var manager = new SafetyHookManager(_options);

        var (allowed, reason) = manager.CheckPayloadSafety("'; DROP TABLE users; --");

        Assert.False(allowed);
        Assert.NotNull(reason);
    }

    [Fact]
    public void CheckPayloadSafety_RmRf_ReturnsBlocked()
    {
        var manager = new SafetyHookManager(_options);

        var (allowed, reason) = manager.CheckPayloadSafety("rm -rf /");

        Assert.False(allowed);
        Assert.NotNull(reason);
    }

    [Fact]
    public void CheckPayloadSafety_XpCmdshell_ReturnsBlocked()
    {
        var manager = new SafetyHookManager(_options);

        var (allowed, reason) = manager.CheckPayloadSafety("'; EXEC xp_cmdshell 'whoami'; --");

        Assert.False(allowed);
        Assert.NotNull(reason);
    }

    [Fact]
    public void CheckRateLimit_UnderLimit_ReturnsAllowed()
    {
        var options = new WreckOptions
        {
            HooksEnabled = true,
            RateLimitRpm = 100
        };
        var manager = new SafetyHookManager(options);

        // Make a few requests
        for (int i = 0; i < 10; i++)
        {
            var (allowed, _) = manager.CheckRateLimit();
            Assert.True(allowed);
        }
    }

    [Fact]
    public void CheckRateLimit_OverLimit_ReturnsBlocked()
    {
        var options = new WreckOptions
        {
            HooksEnabled = true,
            RateLimitRpm = 5
        };
        var manager = new SafetyHookManager(options);

        // Make requests up to the limit
        for (int i = 0; i < 5; i++)
        {
            manager.CheckRateLimit();
        }

        // Next request should be blocked
        var (allowed, reason) = manager.CheckRateLimit();

        Assert.False(allowed);
        Assert.NotNull(reason);
        Assert.Contains("Rate limit", reason);
    }

    [Fact]
    public void CheckHttpMethod_AllowedMethod_ReturnsAllowed()
    {
        var manager = new SafetyHookManager(_options);
        var target = new Target
        {
            BaseUrl = "https://example.com",
            ExcludedMethods = new List<string> { "DELETE" }
        };

        var field = typeof(SafetyHookManager).GetField("_currentTarget",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        field!.SetValue(manager, target);

        var (allowed, reason) = manager.CheckHttpMethod("GET");

        Assert.True(allowed);
        Assert.Null(reason);
    }

    [Fact]
    public void CheckHttpMethod_ExcludedMethod_ReturnsBlocked()
    {
        var manager = new SafetyHookManager(_options);
        var target = new Target
        {
            BaseUrl = "https://example.com",
            ExcludedMethods = new List<string> { "DELETE", "PUT" }
        };

        var field = typeof(SafetyHookManager).GetField("_currentTarget",
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance);
        field!.SetValue(manager, target);

        var (allowed, reason) = manager.CheckHttpMethod("DELETE");

        Assert.False(allowed);
        Assert.NotNull(reason);
        Assert.Contains("excluded", reason);
    }

    [Fact]
    public void IsEnabled_HooksDisabled_ReturnsFalse()
    {
        var options = new WreckOptions { HooksEnabled = false };
        var manager = new SafetyHookManager(options);

        Assert.False(manager.IsEnabled);
    }

    [Fact]
    public void IsEnabled_HooksEnabled_ReturnsTrue()
    {
        var options = new WreckOptions
        {
            HooksEnabled = true,
            HooksConfig = new HooksConfig { Enabled = true }
        };
        var manager = new SafetyHookManager(options);

        Assert.True(manager.IsEnabled);
    }
}
