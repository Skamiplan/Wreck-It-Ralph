import { readFileSync } from 'node:fs';

const HOOKS_DATA_DIR = '{{HOOKS_DATA_DIR}}';

try {
  const context = JSON.parse(readFileSync(`${HOOKS_DATA_DIR}/context-input.json`, 'utf8'));

  const targetName = context.TargetName || '';
  const baseUrl = context.BaseUrl || '';
  const lastPhase = context.LastPhase || '';
  const lastStatus = context.LastStatus || '';
  const lastRecommendation = context.LastRecommendation || '';
  const highestSeverity = context.HighestSeverity || '';
  const targetsFilePath = context.TargetsFilePath || '';

  const lines = [];

  lines.push(`[Wreck-It Ralph Iteration ${context.Iteration}/${context.MaxIterations}]`);
  lines.push(`Target: ${targetName} (${baseUrl})`);
  lines.push('');

  // CRITICAL: Show last iteration's status for continuity
  if (lastPhase) {
    lines.push('=== CONTINUE FROM PREVIOUS ITERATION ===');
    lines.push('IMPORTANT: You must continue from where the last iteration left off!');
    lines.push('');
    lines.push('Last iteration completed:');
    lines.push(`  PHASE: ${lastPhase}`);
    lines.push(`  STATUS: ${lastStatus}`);
    lines.push(`  ENDPOINTS DISCOVERED: ${context.EndpointsDiscovered}`);
    lines.push(`  ENDPOINTS TESTED: ${context.EndpointsTested}`);
    lines.push(`  TOTAL FINDINGS: ${context.TotalFindings}`);
    if (highestSeverity) {
      lines.push(`  HIGHEST SEVERITY: ${highestSeverity}`);
    }
    lines.push(`  RECOMMENDATION: ${lastRecommendation}`);
    lines.push('');

    if (lastStatus === 'COMPLETE') {
      lines.push(`Phase ${lastPhase} is COMPLETE. Move to the NEXT phase as recommended.`);
    } else {
      lines.push(`Continue with phase ${lastPhase} - it is still ${lastStatus}.`);
    }
    lines.push('');
    lines.push('DO NOT restart reconnaissance if it was already completed!');
    lines.push('Follow the recommendation from the last iteration.');
    lines.push('============================================');
    lines.push('');
  } else {
    lines.push('=== FIRST ITERATION ===');
    lines.push('This is the first iteration. Start with RECONNAISSANCE phase.');
    lines.push('=========================');
    lines.push('');
  }

  // Show completed phases
  if (context.CompletedPhases && context.CompletedPhases.length > 0) {
    lines.push('## Completed Phases');
    for (const phase of context.CompletedPhases) {
      lines.push(`  [x] ${phase}`);
    }
    lines.push('');
  }

  // Show blocked operations history so Claude learns
  if (context.BlockedOpsHistory && context.BlockedOpsHistory.length > 0) {
    lines.push('## Lessons from Previous Iterations');
    lines.push('The following were BLOCKED - avoid repeating these:');
    for (const blocked of context.BlockedOpsHistory) {
      lines.push(`  - ${blocked.Target || ''} (blocked ${blocked.Count}x)`);
    }
    lines.push('');
  }

  // Show existing findings so Claude doesn't re-report them
  if (context.ExistingFindings && context.ExistingFindings.length > 0) {
    lines.push('## Already Reported Findings (DO NOT re-report these)');
    for (const finding of context.ExistingFindings) {
      lines.push(`  - [${finding.Severity || ''}] ${finding.Title || ''} (${finding.Category || ''})`);
    }
    lines.push('');
    lines.push('If you find a vulnerability similar to one above, SKIP IT unless it is clearly a different issue.');
    lines.push('');
  }

  // Show attack surface summary if available (from recon phase)
  if (context.AttackSurfaceSummary) {
    lines.push('## Attack Surface (from Reconnaissance)');
    lines.push('Reference this when choosing what to test:');
    lines.push('');
    lines.push(context.AttackSurfaceSummary);
    lines.push('');
  }

  // Scope reminders
  const inScope = (context.InScopePatterns || []).join(', ');
  const outScope = (context.OutOfScopePatterns || []).join(', ');

  lines.push('## Scope Rules');
  lines.push(`- In-Scope: ${inScope}`);
  lines.push(`- Out-of-Scope: ${outScope}`);
  lines.push(`- Rate Limit: ${context.RateLimitRpm} requests/minute`);
  lines.push('');

  // Reminders
  lines.push('## Remember');
  lines.push('- Complete ONE PHASE per iteration, then stop');
  lines.push("- IMPORTANT: When a phase is COMPLETE, edit the targets file and change '- [ ]' to '- [x]' for that phase");
  lines.push('- SCREENSHOT EVIDENCE: Take a screenshot IMMEDIATELY when you discover a vulnerability (before reporting)');
  lines.push('- DO NOT repeat work from previous iterations');
  lines.push('');
  lines.push('## CRITICAL: Finding Reporting Rule');
  lines.push('Every finding you add to @targets.md MUST ALSO be output as a WRECK_FINDING JSON block.');
  lines.push('Editing @targets.md alone is NOT enough — the tool only captures WRECK_FINDING JSON objects.');
  lines.push('If you add a finding to @targets.md without a matching WRECK_FINDING block, your output will be BLOCKED.');
  lines.push('Findings that only exist in @targets.md will NOT appear in the security report.');
  lines.push('');

  // CRITICAL: Required output format template
  lines.push('## REQUIRED: End Every Iteration With This Exact Format');
  lines.push('');
  lines.push('You MUST output this JSON object on its own line at the END of your response (NO code fences, NO delimiters, NO markdown formatting):');
  lines.push('');
  lines.push('{"type":"WRECK_STATUS","phase":"<RECONNAISSANCE|AUTH_TESTING|INPUT_VALIDATION|ACCESS_CONTROL|BUSINESS_LOGIC|API_SECURITY|COMPLETE>","status":"<IN_PROGRESS|BLOCKED|COMPLETE>","newFindings":<number>,"highestSeverity":"<CRITICAL|HIGH|MEDIUM|LOW|INFO|NONE>","endpointsTested":<number>,"endpointsDiscovered":<number>,"exitSignal":<true|false>,"recommendation":"<what to do next iteration>"}');
  lines.push('');
  lines.push('**WARNING: Your output will be BLOCKED if this JSON is missing or malformed! No trailing commas, proper quoting.**');
  lines.push('');
  lines.push('## Attack Surface File');
  lines.push("- RECON phase: Create/update 'attack-surface.md' with all discoveries");
  lines.push("- Later phases: Reference 'attack-surface.md' for endpoints to test");
  lines.push('');
  lines.push('## Thoroughness');
  lines.push('- Discover unique ROUTE PATTERNS, not every URL instance');
  lines.push('- /product/1 and /product/2 are the SAME view - test one representative');
  lines.push('- Use read_network_requests to find API patterns behind each view');
  lines.push('');

  // Show learned skills for semantic dedupe
  if (context.LearnedSkills && context.LearnedSkills.length > 0) {
    lines.push('## Learned Skills (check for semantic overlap)');
    lines.push('');
    lines.push('The following skills have already been learned. **Do NOT report a skill if it\'s semantically similar!**');
    lines.push('');
    for (const skill of context.LearnedSkills) {
      lines.push(`- **${skill.Name || ''}**: ${skill.Description || ''}`);
      if (skill.ContentPreview) {
        lines.push(`  > ${skill.ContentPreview}`);
      }
      lines.push('');
    }
  } else {
    lines.push('## Learned Skills');
    lines.push("No skills learned yet - you'd be the first!");
    lines.push('');
  }

  // Skill reporting section
  lines.push('## Report Learned Skills');
  lines.push('');
  lines.push('Report what you learned this iteration that would help future iterations test more effectively.');
  lines.push('You can report **multiple** WRECK_LEARNED blocks per iteration.');
  lines.push('');
  lines.push('**Good examples of skills to report:**');
  lines.push('- WAF behavior: what payloads get blocked, what encodings bypass it');
  lines.push('- Tech stack quirks: framework version, custom error pages, debug modes');
  lines.push('- Auth patterns: token format, session handling, cookie flags');
  lines.push('- Endpoint conventions: API versioning, naming patterns, parameter styles');
  lines.push('- Rate limiting: thresholds, response codes, cooldown periods');
  lines.push('');
  lines.push('**Skip if semantically similar** to an existing skill listed above.');
  lines.push('');
  lines.push('Format (one JSON object per skill on its own line, NO code fences, NO delimiters):');
  lines.push('');
  lines.push('{"type":"WRECK_LEARNED","skillName":"<short-kebab-case-name>","skillDescription":"<one line description>","skillContent":"<what you learned, why it matters, how to apply it>"}');

  console.log(JSON.stringify({ additionalContext: lines.join('\n') }));
} catch {
  console.log(JSON.stringify({ additionalContext: 'Wreck-It Ralph session started' }));
}

process.exit(0);
