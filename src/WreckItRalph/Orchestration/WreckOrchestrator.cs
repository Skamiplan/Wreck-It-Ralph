using WreckItRalph.Config;
using WreckItRalph.Hooks;
using WreckItRalph.Hooks.Models;
using WreckItRalph.Hooks.Skills;
using WreckItRalph.Models;
using WreckItRalph.Output;
using WreckItRalph.Reporting;
using WreckItRalph.Services;
using WreckItRalph.Tray;
using System.Linq;

namespace WreckItRalph.Orchestration;

/// <summary>
/// Main orchestrator for the Wreck-It Ralph security testing loop.
/// </summary>
public sealed class WreckOrchestrator
{
    private readonly WreckOptions _options;
    private readonly IClaudeRunner _claudeRunner;
    private readonly ITargetFileService _targetFileService;
    private readonly IWreckStatusParser _statusParser;
    private readonly ILoggingService _loggingService;
    private readonly IHealthCheckService _healthCheckService;
    private readonly ISafetyHookManager _hookManager;
    private readonly ISessionHealthService _sessionHealthService;
    private readonly ICheckpointService _checkpointService;
    private readonly IFindingService _findingService;
    private readonly IEvidenceService _evidenceService;
    private readonly IScopeLearningService _scopeLearningService;
    private readonly ITempEmailService _tempEmailService;
    private readonly IFindingVerificationService _verificationService;
    private readonly IReconArtifactService _reconArtifactService;
    private readonly IReportGenerator _reportGenerator;
    private readonly ISkillManager _skillManager;
    private readonly ITrayService _trayService;
    private readonly AudioNotificationService _audioService;
    private readonly ConsoleOutput _console;

    private Target? _currentTarget;
    private MultiTargetConfig? _multiTargetConfig;
    private readonly AttackSurfaceCoverage _coverage = new();
    private readonly EmptyIterationTracker _emptyTracker = new();
    private int _totalBlockedOperations;

    public WreckOrchestrator(
        WreckOptions options,
        IClaudeRunner claudeRunner,
        ITargetFileService targetFileService,
        IWreckStatusParser statusParser,
        ILoggingService loggingService,
        IHealthCheckService healthCheckService,
        ISafetyHookManager hookManager,
        ISessionHealthService sessionHealthService,
        ICheckpointService checkpointService,
        IFindingService findingService,
        IEvidenceService evidenceService,
        IScopeLearningService scopeLearningService,
        ITempEmailService tempEmailService,
        IFindingVerificationService verificationService,
        IReconArtifactService reconArtifactService,
        IReportGenerator reportGenerator,
        ISkillManager skillManager,
        ITrayService trayService,
        AudioNotificationService audioService,
        ConsoleOutput console)
    {
        _options = options;
        _claudeRunner = claudeRunner;
        _targetFileService = targetFileService;
        _statusParser = statusParser;
        _loggingService = loggingService;
        _healthCheckService = healthCheckService;
        _hookManager = hookManager;
        _sessionHealthService = sessionHealthService;
        _checkpointService = checkpointService;
        _findingService = findingService;
        _evidenceService = evidenceService;
        _scopeLearningService = scopeLearningService;
        _tempEmailService = tempEmailService;
        _verificationService = verificationService;
        _reconArtifactService = reconArtifactService;
        _reportGenerator = reportGenerator;
        _skillManager = skillManager;
        _trayService = trayService;
        _audioService = audioService;
        _console = console;
    }

    /// <summary>
    /// Run the security testing loop.
    /// </summary>
    public async Task<int> RunAsync(CancellationToken cancellationToken)
    {
        var startTime = DateTime.Now;
        var iteration = 0;
        var exitSignal = false;
        var exitReason = "Unknown";
        WreckStatusBlock? lastStatus = null;  // Track last iteration's status for continuity

        _console.VerboseMode = _options.Verbose;

        try
        {
            // Validate prerequisites
            if (!await ValidatePrerequisitesAsync(cancellationToken))
            {
                return 1;
            }

            // Parse target file (with multi-target support)
            _multiTargetConfig = _targetFileService.ParseMultiTargetFile(_options.TargetsFile);
            if (_multiTargetConfig == null || _multiTargetConfig.Targets.Count == 0)
            {
                _console.ShowError($"Failed to parse targets file: {_options.TargetsFile}");
                return 1;
            }

            // Primary target for backward compatibility
            _currentTarget = _multiTargetConfig.PrimaryTarget;

            // Initialize scope learning with combined scopes from all targets
            var primaryUrl = _currentTarget?.BaseUrl ?? _multiTargetConfig.Targets[0].BaseUrl;
            _scopeLearningService.Initialize(
                primaryUrl,
                _multiTargetConfig.CombinedInScope,
                _multiTargetConfig.CombinedOutOfScope);
            await _scopeLearningService.LoadStateAsync(cancellationToken);
            await _tempEmailService.LoadStateAsync(cancellationToken);

            // Load any existing findings from previous runs
            await _findingService.LoadFindingsAsync(cancellationToken);
            var existingFindings = _findingService.GetAllFindings();
            if (existingFindings.Count > 0)
            {
                _console.ShowInfo($"Loaded {existingFindings.Count} existing findings from disk");
            }

            // Show banner and configuration
            _console.ShowBanner();
            _console.ShowInfo($"Starting security testing loop (max {_options.MaxIterations} iterations)");
            _console.ShowInfo($"Brief file: {_options.BriefFile}");
            _console.ShowInfo($"Targets file: {_options.TargetsFile}");
            _console.ShowInfo($"Rate limit: {_options.RateLimitRpm} requests/minute");
            _console.ShowInfo($"Iteration timeout: {_options.IterationTimeoutMinutes} minutes");

            // Show target info
            if (_multiTargetConfig.IsMultiTarget)
            {
                _console.ShowInfo($"Multi-target engagement: {_multiTargetConfig.Targets.Count} targets");
                foreach (var target in _multiTargetConfig.Targets)
                {
                    var marker = target.IsPrimary ? " [PRIMARY]" : "";
                    var deps = target.DependsOn.Count > 0 ? $" → depends on: {string.Join(", ", target.DependsOn)}" : "";
                    _console.ShowInfo($"  • {target.Name} ({target.Type}): {target.BaseUrl}{marker}{deps}");
                }
            }
            else
            {
                _console.ShowTargetInfo(_currentTarget!);
            }

            if (_options.DryRun)
            {
                _console.ShowInfo("DRY RUN MODE - Validating configuration only");
                _console.ShowSuccess("Configuration validated successfully");
                return 0;
            }

            _console.ShowWarning("Press Ctrl+C to stop");

            // Ensure logs directory exists
            _loggingService.EnsureLogsDirectoryExists();

            // Initialize hooks with multi-target config
            if (_options.HooksEnabled && _hookManager.IsEnabled)
            {
                await _console.WithStatusAsync(
                    "Initializing safety hooks...",
                    () => _hookManager.InitializeAsync(_multiTargetConfig!, cancellationToken));
                _claudeRunner.McpConfigPath = _hookManager.McpConfigPath;
                _console.ShowSuccess("Safety hooks initialized");
                _console.ShowInfo($"Hook scripts: {_hookManager.HookScriptsDirectory}");
            }

            // Initialize tray icon and play startup sound
            if (_trayService.IsEnabled)
            {
                _trayService.Initialize();
                _trayService.StopRequested += (_, _) =>
                {
                    _console.ShowWarning("Stop requested from tray menu");
                    // Note: we can't directly cancel here, but we can set a flag
                };
            }
            _audioService.PlayStartup();

            // Show initial testing progress
            var initialProgress = _targetFileService.GetProgress(_options.TargetsFile);
            _console.ShowTestingProgress(initialProgress);

            // Update tray with initial status
            UpdateTrayStatus(TrayState.Running, 0, initialProgress);

            // Check for checkpoint to resume from
            var checkpoint = await _checkpointService.LoadLastCheckpointAsync(cancellationToken);
            if (checkpoint != null && checkpoint.TargetsFile == Path.GetFullPath(_options.TargetsFile))
            {
                iteration = checkpoint.Iteration;
                _console.ShowWarning($"Resuming from checkpoint: iteration {iteration}, phase {checkpoint.Phase}");
                _console.ShowInfo($"Checkpoint saved at: {checkpoint.SavedAt:yyyy-MM-dd HH:mm:ss}");

                // Restore last status for continuity
                lastStatus = new WreckStatusBlock
                {
                    RawPhase = checkpoint.Phase,
                    Status = checkpoint.Status,
                    EndpointsDiscovered = checkpoint.EndpointsDiscovered,
                    EndpointsTested = checkpoint.EndpointsTested,
                    Recommendation = checkpoint.Recommendation
                };
            }

            // Main loop
            while (iteration < _options.MaxIterations && !exitSignal)
            {
                cancellationToken.ThrowIfCancellationRequested();

                iteration++;

                // Health check
                if (_options.HealthCheckEnabled)
                {
                    var healthResult = await PerformHealthCheckAsync(cancellationToken);
                    if (!healthResult.IsHealthy)
                    {
                        _console.ShowError("Claude is not responding. Waiting before retry...");
                        await Task.Delay(TimeSpan.FromSeconds(10), cancellationToken);
                        continue;
                    }
                }

                // Reset session health counters for this iteration
                _sessionHealthService.ResetForIteration();

                // Prepare hooks with continuity state from last iteration
                if (_options.HooksEnabled && _hookManager.IsEnabled)
                {
                    var continuityState = BuildContinuityState(lastStatus);
                    await _hookManager.PrepareIterationAsync(iteration, continuityState, cancellationToken);
                }

                var result = await RunIterationWithRetryAsync(iteration, lastStatus, cancellationToken);

                // Process hook data
                if (_options.HooksEnabled && _hookManager.IsEnabled)
                {
                    await ProcessHookDataAsync(iteration, cancellationToken);
                }

                // Process learned skills from output
                await ProcessLearnedSkillsAsync(result.Output, iteration, cancellationToken);

                // Detect and record skill usage references in output
                await DetectAndRecordSkillUsageAsync(result.Output, iteration, cancellationToken);

                // Empty iteration detection
                var classification = _emptyTracker.RecordIteration(result);
                if (classification != EmptyIterationClassification.Success)
                {
                    var backoff = _emptyTracker.GetBackoffDelay();
                    _emptyTracker.AccumulateWaitTime(backoff);

                    _console.ShowEmptyIteration(
                        _emptyTracker.ConsecutiveEmptyCount,
                        classification, backoff);

                    if (_emptyTracker.ShouldStopSession)
                    {
                        _console.ShowEmptyIterationSessionStop(_emptyTracker.TotalEmptyWaitTime);
                        _audioService.PlayError();
                        exitSignal = true;
                        exitReason = $"Stopped: waited {_emptyTracker.TotalEmptyWaitTime.TotalHours:F1}h for Claude to recover";
                        break;
                    }

                    await Task.Delay(backoff, cancellationToken);

                    _console.ShowInfo($"Log saved: {result.LogFilePath}");
                    continue; // Skip checkpoint save, progress display, normal delay
                }

                // Process reconnaissance artifacts
                if (result.Status != null)
                {
                    var artifactsProcessed = await _reconArtifactService.ProcessIterationArtifactsAsync(
                        iteration, result.Status.Phase.ToString(), cancellationToken);

                    if (artifactsProcessed > 0 && _options.Verbose)
                    {
                        _console.ShowInfo($"Processed {artifactsProcessed} reconnaissance artifact(s)");
                    }
                }

                // Process findings
                if (result.NewFindings.Count > 0)
                {
                    var added = _findingService.AddFindings(result.NewFindings);
                    _console.ShowInfo($"Added {added} new findings ({result.NewFindings.Count - added} duplicates)");

                    // Play sound for new findings
                    if (added > 0)
                    {
                        _audioService.PlayFindingDiscovered();
                    }

                    foreach (var finding in result.NewFindings)
                    {
                        _console.ShowNewFinding(finding);

                        // Save HTTP evidence if present
                        var findingWithEvidence = finding;
                        if (!string.IsNullOrWhiteSpace(finding.Request) || !string.IsNullOrWhiteSpace(finding.Response))
                        {
                            var evidence = new Evidence
                            {
                                Url = finding.Url,
                                Payload = finding.Payload,
                                InjectionPoint = finding.InjectionPoint,
                                RawRequest = finding.Request,
                                RawResponse = finding.Response,
                                CapturedAt = finding.DiscoveredAt
                            };

                            var evidencePath = await _evidenceService.SaveEvidenceAsync(finding, evidence, cancellationToken);
                            if (evidencePath != null)
                            {
                                findingWithEvidence = finding with { EvidencePath = evidencePath };
                                if (_options.Verbose)
                                {
                                    _console.ShowInfo($"Evidence saved to: {evidencePath}");
                                }
                            }
                        }

                        await _findingService.SaveFindingAsync(findingWithEvidence, cancellationToken);

                        // Track finding in coverage metrics
                        _coverage.RecordFinding(findingWithEvidence.Category.ToString());

                        // Track tested endpoint if we have a URL
                        if (!string.IsNullOrWhiteSpace(findingWithEvidence.Url))
                        {
                            _coverage.AddTestedEndpoint(findingWithEvidence.Url);
                        }
                    }
                }

                // Update coverage and save status for next iteration
                if (result.Status != null)
                {
                    // Update coverage metrics from status block
                    UpdateCoverageFromStatus(result.Status);
                    lastStatus = result.Status;  // Save for continuity in next iteration
                }

                // Check for exit signal - but validate checkbox state first
                if (result.Status?.ExitSignal == true)
                {
                    // Validate that all phases are actually checked before accepting EXIT_SIGNAL
                    var progress = _targetFileService.GetProgress(_options.TargetsFile);
                    if (progress.Pending > 0)
                    {
                        _console.ShowWarning($"EXIT_SIGNAL ignored: {progress.Pending} phase(s) still unchecked in {_options.TargetsFile}");
                        _console.ShowInfo($"Unchecked phases: {string.Join(", ", progress.PendingPhases)}");
                        _console.ShowInfo("Continuing to next iteration...");
                        // Don't set exitSignal - force another iteration
                    }
                    else
                    {
                        exitSignal = true;
                        exitReason = "Testing complete (EXIT_SIGNAL)";
                        _console.ShowExitSignal();

                        // Notify completion
                        _audioService.PlayComplete();
                        UpdateTrayStatus(TrayState.Complete, iteration, progress);
                        _trayService.ShowNotification(
                            "Security Testing Complete",
                            $"Found {_findingService.GetAllFindings().Count} findings",
                            TrayNotificationType.Success);
                        Thread.Sleep(1000); // Give toast time to display before exit
                    }
                }

                // Check if Claude reported session expired
                if (result.Status?.SessionExpired == true)
                {
                    _console.ShowWarning("Session expired - Claude will re-authenticate in the next iteration");
                    _sessionHealthService.RecordAuthFailure(401, "Session expired (reported by Claude)");
                }

                // Show progress
                var currentProgress = _targetFileService.GetProgress(_options.TargetsFile);
                _console.ShowTestingProgress(currentProgress);

                // Update tray and play iteration sound
                UpdateTrayStatus(TrayState.Running, iteration, currentProgress, result.Status?.RawPhase);
                _audioService.PlayIterationComplete();

                _console.ShowInfo($"Log saved: {result.LogFilePath}");

                // Save checkpoint for crash recovery
                var currentCheckpoint = new Checkpoint
                {
                    Iteration = iteration,
                    Phase = result.Status?.RawPhase ?? "UNKNOWN",
                    Status = result.Status?.Status ?? "UNKNOWN",
                    TotalFindings = _findingService.GetAllFindings().Count,
                    EndpointsDiscovered = _coverage.DiscoveredEndpoints.Count,
                    EndpointsTested = _coverage.TestedEndpoints.Count,
                    HighestSeverity = result.Status?.HighestSeverity.ToString(),
                    Recommendation = result.Status?.Recommendation ?? "",
                    CompletedPhases = currentProgress.CompletedPhases,
                    SavedAt = DateTime.Now,
                    TargetName = _currentTarget?.Name ?? "",
                    TargetsFile = Path.GetFullPath(_options.TargetsFile)
                };
                await _checkpointService.SaveCheckpointAsync(currentCheckpoint, cancellationToken);

                // Save scope learning state
                await _scopeLearningService.SaveStateAsync(cancellationToken);

                // Save temp email sessions
                await _tempEmailService.SaveStateAsync(cancellationToken);

                // Delay before next iteration
                if (!exitSignal && iteration < _options.MaxIterations)
                {
                    _console.ShowInfo($"Waiting {_options.DelaySeconds} seconds before next iteration...");
                    await Task.Delay(TimeSpan.FromSeconds(_options.DelaySeconds), cancellationToken);
                }
            }

            if (!exitSignal && iteration >= _options.MaxIterations)
            {
                exitReason = "Max iterations reached";
            }
        }
        catch (OperationCanceledException)
        {
            exitReason = "Manually interrupted (Ctrl+C)";
        }
        catch (Exception ex)
        {
            _console.ShowError($"Error: {ex.Message}");
            exitReason = $"Error: {ex.Message}";

            // Notify error
            _audioService.PlayError();
            var progress = _targetFileService.GetProgress(_options.TargetsFile);
            UpdateTrayStatus(TrayState.Error, iteration, progress);
            _trayService.ShowNotification("Testing Error", ex.Message, TrayNotificationType.Error);
        }

        // Clear checkpoint on successful completion (not crash)
        if (exitSignal || exitReason == "Max iterations reached")
        {
            _checkpointService.ClearCheckpoints();
            if (_options.Verbose)
            {
                _console.ShowInfo("Checkpoints cleared");
            }
        }

        // Verify high-severity findings before report generation (skip if cancelled)
        if (_options.VerifyFindings && _currentTarget != null && !cancellationToken.IsCancellationRequested)
        {
            await VerifyFindingsAsync(cancellationToken);
        }

        // Generate reports - ALWAYS generate even on Ctrl+C (use CancellationToken.None)
        if (cancellationToken.IsCancellationRequested)
        {
            _console.ShowInfo("Generating final report before shutdown...");
        }
        await GenerateReportsAsync(CancellationToken.None);

        // Cleanup reconnaissance artifacts if configured
        await _reconArtifactService.CleanupArtifactsAsync(CancellationToken.None);

        // Show scope suggestions
        ShowScopeSuggestions();

        // Show final statistics
        var totalDuration = DateTime.Now - startTime;
        var stats = new SessionStatistics
        {
            TotalIterations = iteration,
            TotalDuration = totalDuration,
            ExitReason = exitReason,
            FindingsBySeverity = _findingService.GetFindingCountsBySeverity(),
            FindingsByCategory = _findingService.GetFindingCountsByCategory(),
            Coverage = _coverage.GetSummary(),
            BlockedOperations = _totalBlockedOperations,
            VerifiedFindings = _findingService.GetAllFindings().Count(f => f.Verified)
        };

        _console.ShowSessionComplete(stats);
        _console.ShowInfo($"Logs saved to: {_loggingService.LogsDirectory}");
        _console.ShowInfo($"Reports saved to: {_options.ReportDirectory}");

        // Show reconnaissance artifacts summary
        var reconSummary = _reconArtifactService.GetSummary();
        if (reconSummary.TotalArtifacts > 0)
        {
            _console.ShowInfo($"Reconnaissance artifacts: {reconSummary.TotalArtifacts} files ({reconSummary.TotalSizeFormatted})");
            if (reconSummary.NetworkArtifacts > 0)
                _console.ShowInfo($"  Network captures: {reconSummary.NetworkArtifacts}");
            if (reconSummary.SnapshotArtifacts > 0)
                _console.ShowInfo($"  Page snapshots: {reconSummary.SnapshotArtifacts}");
            if (reconSummary.ScreenshotArtifacts > 0)
                _console.ShowInfo($"  Screenshots: {reconSummary.ScreenshotArtifacts}");
            _console.ShowInfo($"  Artifacts saved to: {_reconArtifactService.ReconDirectory}");
        }

        // Cleanup tray service
        _trayService.Dispose();

        return exitReason.Contains("EXIT_SIGNAL") || exitReason.Contains("complete") ? 0 : 1;
    }

    private async Task<bool> ValidatePrerequisitesAsync(CancellationToken cancellationToken)
    {
        var isAvailable = await _console.WithStatusAsync(
            "Checking Claude CLI...",
            () => _claudeRunner.IsAvailableAsync(cancellationToken));

        if (!isAvailable)
        {
            _console.ShowError("Claude CLI not found. Install from: https://claude.ai/code");
            return false;
        }

        _console.ShowSuccess("Claude CLI found");

        if (!File.Exists(_options.BriefFile))
        {
            _console.ShowError($"Security brief not found: {_options.BriefFile}");
            _console.ShowInfo("Create a SECURITY_BRIEF.md file with testing instructions.");
            return false;
        }

        if (!File.Exists(_options.TargetsFile))
        {
            _console.ShowError($"Targets file not found: {_options.TargetsFile}");
            _console.ShowInfo("Create an @targets.md file with target scope configuration.");
            return false;
        }

        return true;
    }

    private async Task<HealthCheckResult> PerformHealthCheckAsync(CancellationToken cancellationToken)
    {
        var result = await _console.WithStatusAsync(
            "Performing health check...",
            () => _healthCheckService.CheckAsync(_options.HealthCheckTimeoutSeconds, cancellationToken));

        _console.ShowHealthCheck(result);
        return result;
    }

    private async Task ProcessHookDataAsync(int iteration, CancellationToken cancellationToken)
    {
        try
        {
            var blockedOps = await _hookManager.ReadBlockedOperationsAsync(iteration);
            if (blockedOps.Count > 0)
            {
                _totalBlockedOperations += blockedOps.Count;
                foreach (var op in blockedOps)
                {
                    _console.ShowScopeViolation(op.Operation, op.Reason);
                    await _loggingService.SaveScopeViolationAsync(op.Operation, op.Reason, cancellationToken);

                    // Feed blocked operations to scope learning service
                    // Extract URL from operation string (e.g., "navigate to https://api.example.com/users")
                    var urlMatch = System.Text.RegularExpressions.Regex.Match(
                        op.Operation,
                        @"https?://[^\s""'<>]+",
                        System.Text.RegularExpressions.RegexOptions.IgnoreCase);

                    if (urlMatch.Success)
                    {
                        _scopeLearningService.RecordBlockedAttempt(urlMatch.Value, op.Reason, iteration);
                    }
                }
            }

            // Generate failure skills from repeated blocked operations
            var summaries = blockedOps
                .Select(b => ClassifyBlockedOperation(b))
                .GroupBy(b => new { b.Type, b.Target })
                .Where(g => g.Count() >= 2)
                .Select(g => new Hooks.Models.BlockedOpSummary
                {
                    Type = g.Key.Type,
                    Target = g.Key.Target,
                    Count = g.Count()
                })
                .ToList();

            if (summaries.Count > 0)
            {
                await _skillManager.GenerateFailureSkillsAsync(summaries, iteration, cancellationToken);
            }
        }
        catch (Exception ex)
        {
            _console.ShowWarning($"Failed to process hook data: {ex.Message}");
        }
    }

    /// <summary>
    /// Derives a typed summary from a raw blocked operation record.
    /// Hook scripts write free-text Operation/Reason fields; this classifies them
    /// into the Type/Target shape that GenerateFailureSkillsAsync expects.
    /// </summary>
    private static Hooks.Models.BlockedOpSummary ClassifyBlockedOperation(BlockedOperationRecord record)
    {
        // Extract URL from Operation field (e.g. "Navigate to: https://...")
        var urlMatch = System.Text.RegularExpressions.Regex.Match(
            record.Operation, @"https?://[^\s""'<>]+",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);

        var reason = record.Reason ?? "";

        // Classify by reason text patterns written by hook scripts
        if (reason.Contains("out-of-scope", StringComparison.OrdinalIgnoreCase)
            || reason.Contains("in-scope pattern", StringComparison.OrdinalIgnoreCase)
            || reason.Contains("outside target base", StringComparison.OrdinalIgnoreCase))
        {
            return new Hooks.Models.BlockedOpSummary
            {
                Type = "scope-enforcer",
                Target = urlMatch.Success ? urlMatch.Value : reason
            };
        }

        if (reason.Contains("rate limit", StringComparison.OrdinalIgnoreCase))
        {
            return new Hooks.Models.BlockedOpSummary
            {
                Type = "rate-limiter",
                Target = urlMatch.Success ? urlMatch.Value : "requests"
            };
        }

        if (reason.Contains("payload", StringComparison.OrdinalIgnoreCase)
            || reason.Contains("destructive", StringComparison.OrdinalIgnoreCase))
        {
            // For payloads, the Operation field has the payload content
            var payload = record.Operation.StartsWith("Payload:", StringComparison.OrdinalIgnoreCase)
                ? record.Operation["Payload:".Length..].Trim()
                : record.Operation;
            return new Hooks.Models.BlockedOpSummary
            {
                Type = "payload-validator",
                Target = payload.Length > 60 ? payload[..57] + "..." : payload
            };
        }

        // Default fallback
        return new Hooks.Models.BlockedOpSummary
        {
            Type = "blocked",
            Target = urlMatch.Success ? urlMatch.Value : (reason.Length > 60 ? reason[..57] + "..." : reason)
        };
    }

    private async Task ProcessLearnedSkillsAsync(string output, int iteration, CancellationToken cancellationToken)
    {
        try
        {
            // Parse learned skills from output (supports multiple blocks)
            var learnedSkills = _statusParser.ParseLearnedSkills(output, iteration);
            foreach (var learnedSkill in learnedSkills)
            {
                await _skillManager.SaveSkillAsync(learnedSkill, cancellationToken);
                _console.ShowInfo($"Learned new skill: {learnedSkill.Name} [{learnedSkill.Category}]");

                if (_options.Verbose)
                {
                    _console.ShowInfo($"  Description: {learnedSkill.Description}");
                }
            }

            // Apply confidence decay to older skills
            await _skillManager.ApplyDecayAsync(iteration, cancellationToken);
        }
        catch (Exception ex)
        {
            if (_options.Verbose)
            {
                _console.ShowWarning($"Failed to process learned skills: {ex.Message}");
            }
        }
    }

    private async Task DetectAndRecordSkillUsageAsync(string output, int iteration, CancellationToken cancellationToken)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(output))
                return;

            var skills = await _skillManager.LoadSkillsAsync();
            var activeSkills = skills.Where(s => s.IsActive).ToList();

            if (activeSkills.Count == 0)
                return;

            foreach (var skill in activeSkills)
            {
                if (output.Contains(skill.Name, StringComparison.OrdinalIgnoreCase))
                {
                    await _skillManager.RecordUsageAsync(skill.Name, iteration, cancellationToken);

                    if (_options.Verbose)
                    {
                        _console.ShowInfo($"Skill referenced in output: {skill.Name}");
                    }
                }
            }
        }
        catch (Exception ex)
        {
            if (_options.Verbose)
            {
                _console.ShowWarning($"Failed to detect skill usage: {ex.Message}");
            }
        }
    }

    private async Task<IterationResult> RunIterationWithRetryAsync(int iteration, WreckStatusBlock? lastStatus, CancellationToken cancellationToken)
    {
        var iterationStart = DateTime.Now;
        _console.ShowIterationHeader(iteration, _options.MaxIterations);

        // Read security brief
        var brief = await File.ReadAllTextAsync(_options.BriefFile, cancellationToken);
        var targets = await File.ReadAllTextAsync(_options.TargetsFile, cancellationToken);

        // Build prompt with safety instructions and continuity from last iteration
        var prompt = BuildSecurityTestingPrompt(brief, targets, iteration, lastStatus);

        var timeout = TimeSpan.FromMinutes(_options.IterationTimeoutMinutes);
        var retryDelay = _options.RetryDelaySeconds;
        ClaudeRunResult? runResult = null;
        var output = string.Empty;
        var iterationFailed = false;

        for (var attempt = 1; attempt <= _options.MaxRetries + 1; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            output = await _console.RunWithLiveStatusAsync(
                async (onOutputLine, ct) =>
                {
                    runResult = await _claudeRunner.RunWithResultAsync(prompt, timeout, onOutputLine, ct);
                    return runResult;
                },
                iteration,
                _options.IterationTimeoutMinutes,
                cancellationToken);

            if (runResult?.Success == true)
            {
                output = runResult.Output;
                break;
            }

            if (runResult?.TimedOut == true)
            {
                _console.ShowTimeout(_options.IterationTimeoutMinutes);
            }
            else
            {
                _console.ShowIterationFailed(runResult?.ErrorMessage ?? "Unknown error");
            }

            if (attempt <= _options.MaxRetries && (runResult?.IsRetryable ?? false))
            {
                _console.ShowRetry(attempt, _options.MaxRetries, runResult?.ErrorMessage ?? "Unknown error", retryDelay);
                await Task.Delay(TimeSpan.FromSeconds(retryDelay), cancellationToken);
                retryDelay *= 2;
            }
            else if (attempt > _options.MaxRetries)
            {
                _console.ShowRetriesExhausted(_options.MaxRetries);
                output = runResult?.Output ?? string.Empty;
                iterationFailed = true;
            }
        }

        // Save log
        var logPath = await _loggingService.SaveIterationLogAsync(iteration, output, cancellationToken);

        // Parse results
        var status = iterationFailed ? null : _statusParser.ParseStatus(output);
        var findings = _statusParser.ParseFindings(output, iteration);

        // Detect finding parse failures: Claude reported findings but parser couldn't extract them
        if (status != null && status.NewFindingsThisLoop > 0 && findings.Count == 0)
        {
            _console.ShowWarning(
                $"Claude reported {status.NewFindingsThisLoop} new findings but 0 were parsed. " +
                "WRECK_FINDING JSON blocks may be corrupted. Check stderr/logs for details.");
        }
        else if (status != null && status.NewFindingsThisLoop > findings.Count && findings.Count > 0)
        {
            _console.ShowWarning(
                $"Claude reported {status.NewFindingsThisLoop} findings but only {findings.Count} parsed successfully.");
        }

        var duration = DateTime.Now - iterationStart;

        var result = new IterationResult
        {
            Iteration = iteration,
            Output = output,
            Status = status,
            Duration = duration,
            NewFindings = findings,
            LogFilePath = logPath,
            Failed = iterationFailed
        };

        _console.ShowIterationResults(result);
        _console.ShowFindingsSummary(findings);

        return result;
    }

    private string BuildSecurityTestingPrompt(string brief, string targets, int iteration, WreckStatusBlock? lastStatus)
    {
        // Get completed phases from the targets file checkboxes
        var progress = _targetFileService.GetProgress(_options.TargetsFile);
        var completedPhasesStr = progress.CompletedPhases.Count > 0
            ? string.Join(", ", progress.CompletedPhases)
            : "None yet";
        var pendingPhasesStr = progress.PendingPhases.Count > 0
            ? string.Join(", ", progress.PendingPhases)
            : "All complete";
        var nextPhase = progress.PendingPhases.FirstOrDefault() ?? "COMPLETE";

        var continuitySection = "";
        if (lastStatus != null)
        {
            var phaseInstruction = lastStatus.Status == "COMPLETE"
                ? $@"
!!!! CRITICAL: Phase {lastStatus.Phase.GetDisplayName()} is COMPLETE !!!!
DO NOT do any more {lastStatus.Phase.GetDisplayName()} work.
YOUR TASK THIS ITERATION: Start working on ""{nextPhase}""
"
                : $@"
Continue with phase {lastStatus.Phase.GetDisplayName()} - it is still {lastStatus.Status}.
";

            continuitySection = $@"
╔══════════════════════════════════════════════════════════════╗
║  ITERATION {iteration} - CONTINUE FROM PREVIOUS ITERATION    ║
╠══════════════════════════════════════════════════════════════╣
║  COMPLETED PHASES: {completedPhasesStr,-40} ║
║  PENDING PHASES:   {pendingPhasesStr,-40} ║
║  NEXT PHASE:       {nextPhase,-40} ║
╚══════════════════════════════════════════════════════════════╝

Last iteration status:
- PHASE: {lastStatus.Phase.GetDisplayName()}
- STATUS: {lastStatus.Status}
- ENDPOINTS DISCOVERED: {lastStatus.EndpointsDiscovered}
- ENDPOINTS TESTED: {lastStatus.EndpointsTested}
- RECOMMENDATION: {lastStatus.Recommendation}
{phaseInstruction}
IMPORTANT: Check the @targets.md file for [x] completed phases.
If Reconnaissance has [x], DO NOT do reconnaissance again!

";
        }
        else
        {
            continuitySection = $@"
╔══════════════════════════════════════════════════════════════╗
║  ITERATION {iteration} - FIRST ITERATION                     ║
╠══════════════════════════════════════════════════════════════╣
║  COMPLETED PHASES: {completedPhasesStr,-40} ║
║  PENDING PHASES:   {pendingPhasesStr,-40} ║
║  NEXT PHASE:       {nextPhase,-40} ║
╚══════════════════════════════════════════════════════════════╝

This is the first iteration. Start with RECONNAISSANCE phase.
Map all endpoints, forms, and input vectors before moving on.

";
        }

        // Build multi-target context if applicable
        var multiTargetSection = "";
        if (_multiTargetConfig?.IsMultiTarget == true)
        {
            var targetList = string.Join("\n", _multiTargetConfig.Targets.Select(t =>
            {
                var marker = t.IsPrimary ? " [PRIMARY]" : "";
                var deps = t.DependsOn.Count > 0 ? $" (depends on: {string.Join(", ", t.DependsOn)})" : "";
                return $"  • {t.Name} ({t.Type}): {t.BaseUrl}{marker}{deps}";
            }));

            multiTargetSection = $@"
MULTI-TARGET ENGAGEMENT:
This engagement includes {_multiTargetConfig.Targets.Count} related targets:
{targetList}

CROSS-TARGET TESTING (after individual target testing):
- Test CORS configuration between API and frontend
- Verify API authentication tokens work correctly across all targets
- Check for cross-origin request forgery vulnerabilities
- Test if frontend properly validates API responses
- Check for open redirect vulnerabilities that could leak tokens

";
        }

        // Build existing test accounts section
        var existingAccountsSection = "";
        var verifiedAccounts = _tempEmailService.GetVerifiedAccounts();
        if (verifiedAccounts.Count > 0)
        {
            var accountList = string.Join("\n", verifiedAccounts.Select(a =>
                $"  • Email: {a.Email} | Username: {a.Username ?? "N/A"} | Password: {a.Password ?? "N/A"} | Target: {a.TargetUrl}"));

            existingAccountsSection = $@"
EXISTING TEST ACCOUNTS (from previous iterations):
You can use these verified accounts instead of registering new ones:
{accountList}

";
        }

        return $@"
---
WRECK-IT RALPH SECURITY TESTING INSTRUCTIONS:

{continuitySection}{multiTargetSection}{existingAccountsSection}SCOPE ENFORCEMENT:
- ONLY test URLs that match the In-Scope patterns
- NEVER navigate to Out-of-Scope URLs
- NEVER use excluded HTTP methods

SAFETY RULES:
- Do NOT execute destructive payloads (DROP TABLE, rm -rf, etc.)
- Do NOT attempt denial of service attacks
- Do NOT exfiltrate real user data
- Report findings, do NOT exploit them beyond proof of concept

ACCOUNT REGISTRATION (for testing authenticated features):
If you need to create test accounts to access authenticated features:
1. Open a new browser tab and navigate to: https://10minutemail.net/
2. Copy the temporary email address shown on the page
3. Use that email to register on the target application
4. Return to 10minutemail.net tab to check for verification emails
5. Click verification links or copy verification codes as needed
6. Use generated password like: WreckTest123!@# (or similar strong password)
7. After verification, proceed with authenticated testing

IMPORTANT for registration:
- Keep the 10minutemail tab open - emails expire after 10 minutes
- Click ""Get 10 more minutes"" if you need more time
- Record the credentials you use for the test account
- Test registration flow itself for vulnerabilities (weak password policy, etc.)

RATE LIMITING:
- Stay within {_options.RateLimitRpm} requests per minute
- Add delays between requests if needed

ITERATION SCOPE:
- This is iteration {iteration} of {_options.MaxIterations}
- Focus on ONE testing phase per iteration
- Report all findings using WRECK_FINDING blocks
- DO NOT repeat work from previous iterations

PHASE COMPLETION:
When completing a phase, edit {_options.TargetsFile} to mark the checkbox:
  Change '- [ ] PhaseName' to '- [x] PhaseName'
(The stop hook will BLOCK your output if STATUS: COMPLETE but checkbox isn't marked)

THOROUGHNESS REQUIREMENTS:
- RECONNAISSANCE: Discover all unique ROUTE PATTERNS (not every URL instance)
- /product/1 and /product/2 are the SAME view - test one representative of each pattern
- Use read_network_requests on each unique view to find API patterns
- Goal: Map all distinct functionality and input vectors

STATUS REPORTING (REQUIRED at end of each iteration):
Output a typed JSON object on its own line (NO code fences, NO delimiters):
{{""type"":""WRECK_STATUS"",""phase"":""RECONNAISSANCE"",""status"":""IN_PROGRESS"",""newFindings"":0,""highestSeverity"":""NONE"",""endpointsTested"":0,""endpointsDiscovered"":0,""exitSignal"":false,""recommendation"":""next steps""}}

Valid phase values: RECONNAISSANCE | AUTH_TESTING | INPUT_VALIDATION | ACCESS_CONTROL | BUSINESS_LOGIC | CROSS_ORIGIN | COMPLETE
Valid status values: IN_PROGRESS | BLOCKED | COMPLETE

SCREENSHOT EVIDENCE (IMPORTANT):
- When you discover a vulnerability, IMMEDIATELY take a screenshot as evidence
- Use: browser_take_screenshot with filename ""finding_<category>_<timestamp>.png""
- Take the screenshot BEFORE moving on to test other things
- Include the screenshot filename in your WRECK_FINDING block
- Screenshots are critical evidence for the security report

FINDING REPORTING (for each vulnerability):
CRITICAL: Every finding you add to @targets.md MUST ALSO be output as a WRECK_FINDING JSON block below.
Editing @targets.md alone is NOT enough — the tool only captures WRECK_FINDING JSON objects for the report.
If you skip the WRECK_FINDING block, the finding will be LOST from the security report.
Output a typed JSON object on its own line (NO code fences, NO delimiters):
{{""type"":""WRECK_FINDING"",""title"":""Short description"",""severity"":""HIGH"",""category"":""XSS"",""url"":""https://example.com/page"",""parameter"":""q"",""payload"":""<script>alert(1)</script>"",""injectionPoint"":""query parameter 'q'"",""description"":""Detailed description"",""evidence"":""Evidence of vulnerability"",""screenshot"":""finding_xss_20240101.png"",""reproduction"":""Steps to reproduce"",""recommendation"":""How to fix"",""cwe"":""CWE-79"",""owasp"":""A03:2021"",""wstg"":""WSTG-INPV-01"",""confidence"":0.9,""request"":""GET /page?q=payload HTTP/1.1\nHost: example.com"",""response"":""HTTP/1.1 200 OK\n...<script>alert(1)</script>...""}}

Valid severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
Valid category: XSS | SQLI | IDOR | AUTH_BYPASS | CSRF | SSRF | XXE | INJECTION | CONFIG | INFO
IMPORTANT: Include request and response fields with actual HTTP data - this is critical evidence for the security report.
---

=== SECURITY BRIEF ===
{brief}

=== TARGET SCOPE ===
{targets}
";
    }

    private IterationContinuityState? BuildContinuityState(WreckStatusBlock? lastStatus)
    {
        if (lastStatus == null)
            return null;

        // Re-read targets file to get CURRENT checkbox state (Claude edits checkboxes during iterations)
        var currentProgress = _targetFileService.GetProgress(_options.TargetsFile);

        var testingPhases = currentProgress.CompletedPhases
            .Concat(currentProgress.PendingPhases)
            .ToList();

        var completedPhases = currentProgress.CompletedPhases;

        // If last status showed a phase as COMPLETE, add it if not already
        var lastPhaseString = lastStatus.Phase.GetDisplayName();
        if (lastStatus.Status == "COMPLETE" && !completedPhases.Contains(lastPhaseString))
        {
            completedPhases.Add(lastPhaseString);
        }

        // Get all findings for severity info
        var allFindings = _findingService.GetAllFindings();
        var highestSeverity = allFindings
            .OrderByDescending(f => f.Severity switch
            {
                Models.Severity.Critical => 5,
                Models.Severity.High => 4,
                Models.Severity.Medium => 3,
                Models.Severity.Low => 2,
                Models.Severity.Info => 1,
                _ => 0
            })
            .FirstOrDefault()?.Severity.ToString();

        // Build concise existing findings summary so Claude doesn't re-report
        var existingFindings = allFindings.Select(f => new ExistingFindingSummary
        {
            Title = f.Title.Length > 80 ? f.Title[..77] + "..." : f.Title,
            Severity = f.Severity.ToString(),
            Category = f.Category,
            Url = f.Url.Length > 60 ? f.Url[..57] + "..." : f.Url
        }).ToList();

        return new IterationContinuityState
        {
            Phase = lastPhaseString,
            Status = lastStatus.Status,
            Recommendation = lastStatus.Recommendation,
            EndpointsDiscovered = lastStatus.EndpointsDiscovered,
            EndpointsTested = lastStatus.EndpointsTested,
            TotalFindings = allFindings.Count,
            HighestSeverity = highestSeverity,
            TestingPhases = testingPhases,
            CompletedPhases = completedPhases,
            ExistingFindings = existingFindings
        };
    }

    private void UpdateCoverageFromStatus(WreckStatusBlock status)
    {
        // Store Claude's reported counts as separate numeric fields.
        // Real endpoint URLs come from findings (AddTestedEndpoint with actual URLs).
        // We never add synthetic placeholder strings to the HashSets.
        _coverage.ReportedEndpointsDiscovered = Math.Max(
            _coverage.ReportedEndpointsDiscovered, status.EndpointsDiscovered);
        _coverage.ReportedEndpointsTested = Math.Max(
            _coverage.ReportedEndpointsTested, status.EndpointsTested);

        // Increment pages analyzed and requests
        _coverage.TotalPagesAnalyzed = Math.Max(
            _coverage.TotalPagesAnalyzed, status.EndpointsDiscovered);
        _coverage.TotalRequests += status.EndpointsTested;

        // Track test by phase
        var phase = status.Phase.GetDisplayName();
        if (!string.IsNullOrEmpty(phase))
        {
            _coverage.RecordTest(phase);
        }
    }

    private async Task VerifyFindingsAsync(CancellationToken cancellationToken)
    {
        var allFindings = _findingService.GetAllFindings();
        var toVerify = allFindings.Where(f => _verificationService.ShouldVerify(f)).ToList();

        if (toVerify.Count == 0)
        {
            _console.ShowInfo("No findings require verification");
            return;
        }

        _console.ShowInfo($"Verifying {toVerify.Count} high-priority findings...");

        try
        {
            var results = await _verificationService.VerifyFindingsAsync(toVerify, _currentTarget!, cancellationToken);

            var confirmed = results.Count(r => r.Status == VerificationStatus.Confirmed);
            var notReproduced = results.Count(r => r.Status == VerificationStatus.NotReproduced);
            var inconclusive = results.Count(r => r.Status == VerificationStatus.Inconclusive);

            _console.ShowInfo($"Verification complete: {confirmed} confirmed, {notReproduced} not reproduced, {inconclusive} inconclusive");

            // Update findings with verification results
            foreach (var result in results)
            {
                if (result.FindingId != null)
                {
                    var finding = allFindings.FirstOrDefault(f => f.Id == result.FindingId);
                    if (finding != null)
                    {
                        // Create updated finding with verification info
                        var updated = finding with
                        {
                            Verified = result.Verified,
                            VerificationNotes = result.Reason,
                            ScreenshotPath = result.ScreenshotPath ?? finding.ScreenshotPath
                        };

                        _findingService.UpdateFinding(updated);

                        // Show verification result
                        var status = result.Status switch
                        {
                            VerificationStatus.Confirmed => "[CONFIRMED]",
                            VerificationStatus.NotReproduced => "[NOT REPRODUCED]",
                            _ => "[INCONCLUSIVE]"
                        };
                        _console.ShowInfo($"  {status} {finding.Title}");

                        if (result.ScreenshotPath != null && File.Exists(result.ScreenshotPath))
                        {
                            _console.ShowInfo($"    Screenshot: {result.ScreenshotPath}");
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            _console.ShowWarning($"Verification failed: {ex.Message}");
        }
    }

    private void ShowScopeSuggestions()
    {
        var suggestions = _scopeLearningService.GetScopeSuggestions();
        if (suggestions.Count == 0)
            return;

        _console.ShowInfo("");
        _console.ShowInfo("=== SCOPE SUGGESTIONS ===");

        var highValue = suggestions.Where(s => s.Value == SuggestionValue.High).ToList();
        var mediumValue = suggestions.Where(s => s.Value == SuggestionValue.Medium).ToList();

        if (highValue.Count > 0)
        {
            _console.ShowWarning($"High-value hosts discovered ({highValue.Count}):");
            foreach (var s in highValue.Take(5))
            {
                _console.ShowInfo($"  🔴 {s.Host} ({s.Category}) - {s.BlockedCount} blocked");
                _console.ShowInfo($"     → {s.Reason}");
            }
        }

        if (mediumValue.Count > 0)
        {
            _console.ShowInfo($"Medium-value hosts ({mediumValue.Count}):");
            foreach (var s in mediumValue.Take(3))
            {
                _console.ShowInfo($"  🟡 {s.Host} ({s.Category}) - {s.BlockedCount} blocked");
            }
        }

        _console.ShowInfo("");
        _console.ShowInfo($"Full suggestions: logs/scope-learning/scope-suggestions.md");
    }

    private async Task GenerateReportsAsync(CancellationToken cancellationToken)
    {
        try
        {
            Directory.CreateDirectory(_options.ReportDirectory);

            var findings = _findingService.GetAllFindings();
            var coverage = _coverage.GetSummary();

            // Generate markdown report
            var mdPath = Path.Combine(_options.ReportDirectory, $"security_report_{DateTime.Now:yyyyMMdd_HHmmss}.md");
            await _reportGenerator.GenerateMarkdownReportAsync(
                _currentTarget!,
                findings,
                coverage,
                mdPath,
                cancellationToken);

            _console.ShowSuccess($"Markdown report: {mdPath}");

            // Generate HTML report
            var htmlPath = Path.Combine(_options.ReportDirectory, $"security_report_{DateTime.Now:yyyyMMdd_HHmmss}.html");
            await _reportGenerator.GenerateHtmlReportAsync(
                _currentTarget!,
                findings,
                coverage,
                htmlPath,
                cancellationToken);

            _console.ShowSuccess($"HTML report: {htmlPath}");
        }
        catch (Exception ex)
        {
            _console.ShowWarning($"Failed to generate reports: {ex.Message}");
        }
    }

    private void UpdateTrayStatus(TrayState state, int iteration, TestingProgress progress, string? phase = null)
    {
        if (!_trayService.IsEnabled)
            return;

        var findings = _findingService.GetAllFindings();

        _trayService.UpdateStatus(new TrayUpdateEventArgs
        {
            State = state,
            CurrentIteration = iteration,
            MaxIterations = _options.MaxIterations,
            ProgressPercentage = progress.Percentage,
            TasksCompleted = progress.Completed,
            TasksRemaining = progress.Pending,
            FindingsCount = findings.Count,
            CurrentPhase = phase ?? (progress.PendingPhases.Count > 0 ? progress.PendingPhases[0] : "Complete")
        });
    }
}
