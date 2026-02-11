using WreckItRalph.Hooks.Models;

namespace WreckItRalph.Hooks.Skills;

/// <summary>
/// Manages learned skills for security testing - CRUD, decay, confidence tracking.
/// </summary>
public interface ISkillManager
{
    /// <summary>
    /// Load all learned skills from storage.
    /// </summary>
    Task<List<LearnedSkill>> LoadSkillsAsync();

    /// <summary>
    /// Save a newly learned skill.
    /// </summary>
    Task SaveSkillAsync(LearnedSkill skill, CancellationToken cancellationToken = default);

    /// <summary>
    /// Record that a skill was used/referenced.
    /// </summary>
    Task RecordUsageAsync(string skillName, int iteration, CancellationToken cancellationToken = default);

    /// <summary>
    /// Apply confidence decay to skills not used recently.
    /// </summary>
    Task ApplyDecayAsync(int currentIteration, CancellationToken cancellationToken = default);

    /// <summary>
    /// Auto-generate skills from repeated blocked operations.
    /// </summary>
    Task GenerateFailureSkillsAsync(IReadOnlyList<BlockedOpSummary> blockedOps, int iteration, CancellationToken cancellationToken = default);
}
