using System.Text;
using System.Text.Json;
using WreckItRalph.Hooks.Models;

namespace WreckItRalph.Hooks.Skills;

/// <summary>
/// Manages learned skills for security testing - CRUD, decay, confidence tracking.
/// </summary>
public sealed class SkillManager : ISkillManager
{
    private readonly string _workingDirectory;
    private readonly double _decayRate;
    private readonly double _minConfidence;
    private readonly int _maxIdleIterations;

    public SkillManager(double decayRate = 0.15, double minConfidence = 0.2, int maxIdleIterations = 5)
    {
        _workingDirectory = Directory.GetCurrentDirectory();
        _decayRate = decayRate;
        _minConfidence = minConfidence;
        _maxIdleIterations = maxIdleIterations;
    }

    private string HooksDataDirectory => Path.Combine(_workingDirectory, "logs", "wreck-hooks");
    private string LearnedSkillsPath => Path.Combine(HooksDataDirectory, "learned-skills.json");

    public async Task<List<LearnedSkill>> LoadSkillsAsync()
    {
        if (!File.Exists(LearnedSkillsPath))
            return new List<LearnedSkill>();

        try
        {
            var json = await File.ReadAllTextAsync(LearnedSkillsPath);
            return JsonSerializer.Deserialize(json, HookDataJsonContext.Default.ListLearnedSkill) ?? new List<LearnedSkill>();
        }
        catch
        {
            return new List<LearnedSkill>();
        }
    }

    public async Task SaveSkillAsync(LearnedSkill skill, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(HooksDataDirectory);
        var skills = await LoadSkillsAsync();

        // Check if skill with same name exists - update it
        var existing = skills.FindIndex(s => s.Name.Equals(skill.Name, StringComparison.OrdinalIgnoreCase));
        if (existing >= 0)
        {
            skills[existing] = skill;
        }
        else
        {
            skills.Add(skill);
        }

        // Keep only the last 30 skills to avoid bloat
        if (skills.Count > 30)
        {
            skills = skills.OrderByDescending(s => s.Timestamp).Take(30).ToList();
        }

        var json = JsonSerializer.Serialize(skills, HookDataJsonContext.Default.ListLearnedSkill);
        await File.WriteAllTextAsync(LearnedSkillsPath, json, Encoding.UTF8, cancellationToken);
    }

    public async Task RecordUsageAsync(string skillName, int iteration, CancellationToken cancellationToken = default)
    {
        var skills = await LoadSkillsAsync();
        var skill = skills.FirstOrDefault(s => s.Name.Equals(skillName, StringComparison.OrdinalIgnoreCase));

        if (skill == null)
            return;

        skill.UsedCount++;
        skill.LastUsedIteration = iteration;

        // Boost confidence on use (up to max of 1.0)
        skill.Confidence = Math.Min(1.0, skill.Confidence + 0.1);

        // Reactivate if it was inactive
        if (!skill.IsActive)
            skill.IsActive = true;

        var json = JsonSerializer.Serialize(skills, HookDataJsonContext.Default.ListLearnedSkill);
        await File.WriteAllTextAsync(LearnedSkillsPath, json, Encoding.UTF8, cancellationToken);
    }

    public async Task ApplyDecayAsync(int currentIteration, CancellationToken cancellationToken = default)
    {
        var skills = await LoadSkillsAsync();
        if (skills.Count == 0)
            return;

        var modified = false;
        foreach (var skill in skills)
        {
            // Skip if skill was just learned this iteration
            if (skill.LearnedAt == currentIteration)
                continue;

            // Calculate iterations since last use (or since learned if never used)
            var lastActiveIteration = skill.LastUsedIteration > 0 ? skill.LastUsedIteration : skill.LearnedAt;
            var idleIterations = currentIteration - lastActiveIteration;

            if (idleIterations > 0)
            {
                // Apply exponential decay
                var decayFactor = Math.Pow(1 - _decayRate, Math.Min(idleIterations, 3));
                var newConfidence = skill.Confidence * decayFactor;

                // Boost from usage count (more used = slower decay)
                var usageBoost = Math.Min(skill.UsedCount * 0.05, 0.3);
                newConfidence = Math.Min(1.0, newConfidence + usageBoost);

                if (Math.Abs(skill.Confidence - newConfidence) > 0.01)
                {
                    skill.Confidence = Math.Round(newConfidence, 2);
                    modified = true;
                }

                // Deactivate if below threshold and idle too long
                if (skill.Confidence < _minConfidence && idleIterations >= _maxIdleIterations && skill.IsActive)
                {
                    skill.IsActive = false;
                    modified = true;
                }
            }
        }

        if (modified)
        {
            var json = JsonSerializer.Serialize(skills, HookDataJsonContext.Default.ListLearnedSkill);
            await File.WriteAllTextAsync(LearnedSkillsPath, json, Encoding.UTF8, cancellationToken);
        }
    }

    public async Task GenerateFailureSkillsAsync(IReadOnlyList<BlockedOpSummary> blockedOps, int iteration, CancellationToken cancellationToken = default)
    {
        if (blockedOps.Count == 0)
            return;

        var existingSkills = await LoadSkillsAsync();

        // Find blocks that happened multiple times
        var repeatedBlocks = blockedOps.Where(b => b.Count >= 2).ToList();

        foreach (var block in repeatedBlocks)
        {
            var skillName = GenerateFailureSkillName(block.Type, block.Target);

            // Skip if we already have this skill
            if (existingSkills.Any(s => s.Name.Equals(skillName, StringComparison.OrdinalIgnoreCase)))
                continue;

            var skill = CreateFailureSkill(skillName, block, iteration);
            await SaveSkillAsync(skill, cancellationToken);
        }
    }

    private static string GenerateFailureSkillName(string blockType, string target)
    {
        var baseName = blockType switch
        {
            "scope-enforcer" => $"avoid-{SanitizeTarget(target)}",
            "rate-limiter" => $"rate-limit-{SanitizeTarget(target)}",
            "payload-validator" => $"blocked-payload-{SanitizeTarget(target)}",
            "waf-block" => $"waf-blocks-{SanitizeTarget(target)}",
            _ => $"avoid-{blockType}-{SanitizeTarget(target)}"
        };

        return baseName
            .ToLowerInvariant()
            .Replace(" ", "-")
            .Replace(".", "-")
            .Replace("_", "-")
            .Replace("--", "-")
            .Trim('-');
    }

    private static string SanitizeTarget(string target)
    {
        if (string.IsNullOrEmpty(target))
            return "unknown";

        // Extract domain from URL
        if (target.StartsWith("http"))
        {
            try
            {
                var uri = new Uri(target);
                return uri.Host.Replace(".", "-");
            }
            catch { }
        }

        // Truncate and sanitize
        var sanitized = target.Length > 30 ? target[..27] + "..." : target;
        return sanitized
            .Replace("://", "-")
            .Replace("/", "-")
            .Replace("?", "-")
            .Replace("&", "-")
            .Replace("=", "-")
            .Replace("--", "-")
            .Trim('-');
    }

    private static LearnedSkill CreateFailureSkill(string name, BlockedOpSummary block, int iteration)
    {
        var (description, content, category) = block.Type switch
        {
            "scope-enforcer" => (
                $"Auto-learned: {block.Target} is out of scope",
                $"""
                **What happened:** Attempted to access `{block.Target}` {block.Count} times, but it was blocked as out-of-scope.

                **Why it's blocked:** This URL/domain is not in the authorized testing scope.

                **What to do instead:**
                - Focus testing on in-scope targets defined in @targets.md
                - If you believe this should be in scope, note it in your WRECK_STATUS recommendation
                - Do not attempt to bypass scope restrictions
                """,
                "scope"
            ),
            "rate-limiter" => (
                $"Auto-learned: Rate limiting triggered on {block.Target}",
                $"""
                **What happened:** Rate limit was triggered {block.Count} times.

                **Why it matters:** Excessive requests may trigger WAF blocks or get the testing IP banned.

                **What to do instead:**
                - Add delays between requests (minimum 2-3 seconds)
                - Use targeted testing rather than broad scanning
                - If you need faster testing, ask the user to adjust rate limits
                """,
                "rate-limit"
            ),
            "payload-validator" => (
                $"Auto-learned: Payload pattern blocked - {block.Target}",
                $"""
                **What happened:** A potentially destructive payload pattern was blocked {block.Count} times.

                **Why it's blocked:** This payload could cause data loss or system damage.

                **What to do instead:**
                - Use non-destructive testing payloads
                - For SQL injection: use UNION SELECT or boolean-based instead of DROP/DELETE
                - For command injection: use harmless commands like `whoami` or `id`
                - Report the vulnerability without exploiting destructively
                """,
                "payload"
            ),
            "waf-block" => (
                $"Auto-learned: WAF blocked requests to {block.Target}",
                $"""
                **What happened:** The Web Application Firewall blocked {block.Count} requests.

                **Techniques to try:**
                - Encode payloads differently (URL encoding, double encoding, Unicode)
                - Use case variation (SeLeCt instead of SELECT)
                - Add whitespace or comments to break up patterns
                - Try alternative syntax for the same attack
                - Note WAF presence in findings for manual follow-up
                """,
                "waf-bypass"
            ),
            _ => (
                $"Auto-learned: {block.Target} operations restricted",
                $"This operation was blocked {block.Count} times. Type: {block.Type}",
                "general"
            )
        };

        return new LearnedSkill
        {
            Name = name,
            Description = description,
            Content = content,
            Category = category,
            LearnedAt = iteration,
            Timestamp = DateTime.UtcNow,
            Source = "auto-failure",
            Confidence = 1.0,
            IsActive = true
        };
    }
}
