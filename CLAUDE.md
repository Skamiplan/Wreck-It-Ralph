# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build and Test Commands

```bash
# Build
dotnet build

# Run tests
dotnet test

# Run a single test
dotnet test --filter "FullyQualifiedName~WreckStatusParserTests.ParseStatus_ValidBlock"

# Publish self-contained binary
dotnet publish -c Release -r win-x64

# Run the tool
dotnet run --project src/WreckItRalph -- --targets @targets.md --brief SECURITY_BRIEF.md

# Validate config without running
dotnet run --project src/WreckItRalph -- --dry-run
```

## Architecture

Wreck-It Ralph is an autonomous security testing agent that orchestrates Claude CLI with browser automation (Playwright MCP) to test web applications.

### Core Flow

```
Program.cs (CLI) → WreckOrchestrator → ClaudeRunner → Claude CLI
                        ↓
                   SafetyHookManager (scope enforcement, rate limiting)
                        ↓
                   WreckStatusParser (parse WRECK_STATUS/WRECK_FINDING blocks)
                        ↓
                   FindingService (track/dedupe findings)
                        ↓
                   ReportGenerator (HTML/Markdown reports)
```

### Iteration Continuity Pattern

The tool maintains context across Claude iterations via hooks:

1. **`SafetyHookManager.PrepareIterationAsync()`** writes `context-input.json` with:
   - Current iteration number, last phase/status
   - Blocked operations history (so Claude learns from failures)
   - Completed phases from checkbox state in `@targets.md`

2. **`session-start.ps1`** hook injects this as `additionalContext` at iteration start

3. **`stop-validator.ps1`** hook validates Claude's output contains required `WRECK_STATUS` block

4. **Checkbox tracking**: Claude marks `- [ ]` → `- [x]` in `@targets.md` when completing phases

### Key Services

- **`ClaudeRunner`**: Spawns Claude CLI with `--dangerously-skip-permissions`, parses streaming JSON output
- **`SafetyHookManager`**: Generates PowerShell hook scripts, validates URLs against scope patterns, enforces rate limits
- **`WreckStatusParser`**: Typed JSON parser — scans for `{"type":"WRECK_STATUS",...}` objects on their own line
- **`TargetFileService`**: Parses `@targets.md` for scope, auth config, and phase checkboxes

### Hook Scripts (generated at runtime)

Located in `wreck-hooks/` directory:
- `session-start.ps1` - Injects iteration context
- `stop-validator.ps1` - Validates required output blocks
- `scope-enforcer.ps1` - Blocks out-of-scope URL navigation
- `rate-limiter.ps1` - Tracks request timestamps
- `payload-validator.ps1` - Blocks destructive payloads

### Status Protocol

Claude must output typed JSON objects on their own line at end of each iteration (no delimiters, no code fences):

Status:
```
{"type":"WRECK_STATUS","phase":"<phase>","status":"<IN_PROGRESS|BLOCKED|COMPLETE>","newFindings":<n>,"highestSeverity":"<severity>","endpointsTested":<n>,"endpointsDiscovered":<n>,"exitSignal":<bool>,"recommendation":"<next steps>"}
```

Findings (one per line):
```
{"type":"WRECK_FINDING","title":"...","severity":"CRITICAL|HIGH|MEDIUM|LOW|INFO","category":"...","url":"...","cwe":"CWE-xxx","owasp":"A0x:2021-...","wstg":"WSTG-xxxx-xx","confidence":0.9,...}
```

Learned skills:
```
{"type":"WRECK_LEARNED","skillName":"...","skillDescription":"...","skillContent":"..."}
```

The parser identifies blocks by the `type` field. No delimiters needed — just raw JSON on its own line.

## Project Structure

```
src/WreckItRalph/
├── Orchestration/WreckOrchestrator.cs  # Main testing loop
├── Services/
│   ├── ClaudeRunner.cs                 # Claude CLI execution
│   ├── WreckStatusParser.cs            # Output block parsing
│   └── FindingService.cs               # Finding tracking
├── Hooks/SafetyHookManager.cs          # Hook script generation
├── Setup/FileCreation/
│   ├── ProjectTemplates.cs             # SECURITY_BRIEF generation
│   └── OwaspReference.cs               # OWASP Top 10/WSTG reference
└── Reporting/ReportGenerator.cs        # HTML/MD report output

tests/WreckItRalph.Tests/               # xUnit tests
```

## Runtime Files

When running, the tool creates:
- `wreck-hooks/` - Generated PowerShell hook scripts
- `logs/` - Iteration logs and `context-input.json`
- `reports/` - Generated security reports
- `.claude/settings.local.json` - Hook configuration for Claude CLI

## Design Philosophy: Hooks Over Prompts

**CRITICAL: When you need Claude to do something reliably, USE HOOKS - not prompt instructions.**

Prompt instructions ("please do X", "you must do Y") are suggestions that Claude may ignore.
Hooks are **enforcement mechanisms** that BLOCK Claude until requirements are met.

### Bad: Begging in prompts
```
IMPORTANT: You MUST update the checkbox before reporting STATUS: COMPLETE!
FAILURE TO UPDATE CHECKBOXES = REPEATING THE SAME PHASE FOREVER
Please remember to edit the file...
```
This doesn't work. Claude will ignore it.

### Good: Hook enforcement
```powershell
# In stop-validator.ps1
if ($currentStatus -eq 'COMPLETE') {
    if (-not ($targetsContent -match '- \[x\].*Reconnaissance')) {
        Block-WithReason "STATUS is COMPLETE but checkbox not marked. Edit the file first."
    }
}
```
This BLOCKS Claude's output until the requirement is met. No choice.

### When to use hooks

| Requirement | Hook Type | Example |
|-------------|-----------|---------|
| Must output specific format | `stop` | WRECK_STATUS block validation |
| Must edit file before action | `stop` | Checkbox must be marked before STATUS: COMPLETE |
| Must stay in scope | `preToolUse` | Block out-of-scope URLs |
| Must not exceed rate | `preToolUse` | Rate limiting |
| Must not use dangerous payloads | `preToolUse` | Payload validation |
| Need to inject context | `sessionStart` | Iteration continuity |

### Hook locations in code

- `SafetyHookManager.GetStopValidatorScript()` - Stop hook that validates output
- `SafetyHookManager.GetSessionStartScript()` - Injects context at start
- `SafetyHookManager.GetScopeEnforcerScript()` - PreToolUse for URL validation

**Remember: If it's important, enforce it with a hook. Prompts are for guidance, hooks are for requirements.**
