import { readFileSync, writeFileSync, appendFileSync, existsSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';

const HOOKS_DATA_DIR = '{{HOOKS_DATA_DIR}}';

const blockCountFile = `${HOOKS_DATA_DIR}/stop-block-count.txt`;
const safetyValveLogFile = `${HOOKS_DATA_DIR}/safety-valve-triggered.log`;
const debugLogFile = `${HOOKS_DATA_DIR}/stop-validator-debug.log`;

let blockCount = 0;
if (existsSync(blockCountFile)) {
  blockCount = parseInt(readFileSync(blockCountFile, 'utf8').trim(), 10) || 0;
}

// Safety valve: prevent infinite loops (max 10 blocks before giving up)
if (blockCount >= 10) {
  const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
  const logEntry = `${timestamp} - Safety valve triggered after ${blockCount} blocks. Claude failed to produce valid WRECK_STATUS block.`;
  try { appendFileSync(safetyValveLogFile, logEntry + '\n'); } catch {}
  try { unlinkSync(blockCountFile); } catch {}
  process.exit(0);
}

function blockWithReason(reason) {
  blockCount++;
  writeFileSync(blockCountFile, String(blockCount));
  console.log(JSON.stringify({ decision: 'block', reason }));
  process.exit(0);
}

function debugLog(msg) {
  const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
  try { appendFileSync(debugLogFile, `${timestamp} - ${msg}\n`); } catch {}
}

// Read stdin
const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const hookInput = JSON.parse(Buffer.concat(chunks).toString());

debugLog(`Input fields: ${Object.keys(hookInput).join(', ')}`);

// Read transcript
const transcriptPath = hookInput.transcript_path;
if (!transcriptPath || !existsSync(transcriptPath)) {
  debugLog(`transcript_path missing or not found: '${transcriptPath}'`);
  process.exit(0);
}

const transcriptContent = readFileSync(transcriptPath, 'utf8');

// Read context
const contextPath = `${HOOKS_DATA_DIR}/context-input.json`;
let context = null;
if (existsSync(contextPath)) {
  context = JSON.parse(readFileSync(contextPath, 'utf8'));
}

// ===========================================
// Extract typed JSON objects from transcript
// ===========================================

function extractTypedJsonObjects(text) {
  const results = [];
  const lines = text.replace(/\r\n/g, '\n').split('\n');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.length === 0 || line[0] !== '{') continue;

    // Try to parse this line as JSON directly
    try {
      const obj = JSON.parse(line);
      if (obj && typeof obj === 'object' && 'type' in obj) {
        results.push(obj);
      }
    } catch {
      // Line alone isn't valid JSON - could be split across multiple lines.
      // Accumulate lines until braces balance.
      let accumulated = line;
      let depth = countBraceBalance(line);

      if (depth > 0) {
        for (let j = i + 1; j < lines.length && depth > 0; j++) {
          accumulated += lines[j].trim();
          depth += countBraceBalance(lines[j]);
        }

        try {
          const obj = JSON.parse(accumulated);
          if (obj && typeof obj === 'object' && 'type' in obj) {
            results.push(obj);
          }
        } catch {
          // Not valid JSON even after accumulating, skip
        }
      }
    }
  }

  return results;
}

function countBraceBalance(text) {
  let depth = 0;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < text.length; i++) {
    const c = text[i];

    if (escaped) { escaped = false; continue; }
    if (c === '\\' && inString) { escaped = true; continue; }
    if (c === '"') { inString = !inString; continue; }

    if (!inString) {
      if (c === '{') depth++;
      else if (c === '}') depth--;
    }
  }

  return depth;
}

// Extract all typed JSON objects
const allTypedObjects = extractTypedJsonObjects(transcriptContent);

// ===========================================
// 1. WRECK_STATUS BLOCK VALIDATION
// ===========================================

// Find WRECK_STATUS objects (typed JSON)
const statusObjects = allTypedObjects.filter(
  obj => String(obj.type).toUpperCase() === 'WRECK_STATUS'
);

let status = null;

if (statusObjects.length > 0) {
  // Last match is authoritative
  status = statusObjects[statusObjects.length - 1];
}

if (!status) {
  blockWithReason('Missing WRECK_STATUS block. Output a JSON object on its own line: {"type":"WRECK_STATUS","phase":"<PHASE>","status":"<STATUS>","newFindings":<n>,"highestSeverity":"<SEV>","endpointsTested":<n>,"endpointsDiscovered":<n>,"exitSignal":<bool>,"recommendation":"<text>"}');
}

// Validate required fields
const requiredStatusFields = ['phase', 'status', 'newFindings', 'highestSeverity', 'endpointsTested', 'endpointsDiscovered', 'exitSignal', 'recommendation'];
for (const field of requiredStatusFields) {
  if (!(field in status)) {
    blockWithReason(`WRECK_STATUS JSON missing required field: ${field}. Output: {"type":"WRECK_STATUS","phase":"...","status":"...",...}`);
  }
}

// Validate phase value
const validPhases = ['RECONNAISSANCE', 'RECON', 'AUTH_TESTING', 'AUTH', 'AUTHENTICATION', 'INPUT_VALIDATION', 'INPUT', 'ACCESS_CONTROL', 'ACCESS', 'IDOR', 'BUSINESS_LOGIC', 'LOGIC', 'API_SECURITY', 'API', 'COMPLETE', 'DONE'];
const currentPhase = String(status.phase).toUpperCase();
if (!validPhases.includes(currentPhase)) {
  blockWithReason(`Invalid phase: ${status.phase}. Valid values: RECONNAISSANCE, AUTH_TESTING, INPUT_VALIDATION, ACCESS_CONTROL, BUSINESS_LOGIC, API_SECURITY, COMPLETE`);
}

// Validate status value
const validStatuses = ['IN_PROGRESS', 'BLOCKED', 'COMPLETE'];
const currentStatus = String(status.status).toUpperCase();
if (!validStatuses.includes(currentStatus)) {
  blockWithReason(`Invalid status: ${status.status}. Valid values: IN_PROGRESS, BLOCKED, COMPLETE`);
}

// Validate exitSignal is boolean
if (typeof status.exitSignal !== 'boolean') {
  blockWithReason(`exitSignal must be a boolean (true or false), got: ${status.exitSignal}`);
}

// Validate highestSeverity
const validSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', 'NONE'];
const severity = String(status.highestSeverity).toUpperCase();
if (!validSeverities.includes(severity)) {
  blockWithReason(`Invalid highestSeverity: ${status.highestSeverity}. Valid values: CRITICAL, HIGH, MEDIUM, LOW, INFO, NONE`);
}

// ENFORCE: If STATUS is COMPLETE, the phase checkbox MUST be marked in @targets.md
if (currentStatus === 'COMPLETE' && currentPhase !== 'COMPLETE' && currentPhase !== 'DONE') {
  const targetsPath = context?.TargetsFilePath;
  if (targetsPath && existsSync(targetsPath)) {
    const targetsContent = readFileSync(targetsPath, 'utf8');

    const phaseCheckboxMap = {
      'RECONNAISSANCE': ['Reconnaissance', 'Recon'],
      'RECON': ['Reconnaissance', 'Recon'],
      'AUTH_TESTING': ['Authentication', 'Auth Testing', 'Auth'],
      'AUTH': ['Authentication', 'Auth Testing', 'Auth'],
      'AUTHENTICATION': ['Authentication', 'Auth Testing', 'Auth'],
      'INPUT_VALIDATION': ['Input Validation', 'XSS', 'SQLi', 'Injection'],
      'INPUT': ['Input Validation', 'XSS', 'SQLi', 'Injection'],
      'ACCESS_CONTROL': ['Access Control', 'IDOR', 'Authorization'],
      'ACCESS': ['Access Control', 'IDOR', 'Authorization'],
      'IDOR': ['Access Control', 'IDOR', 'Authorization'],
      'BUSINESS_LOGIC': ['Business Logic', 'Logic'],
      'LOGIC': ['Business Logic', 'Logic'],
      'CROSS_ORIGIN': ['Cross-Origin', 'CORS', 'Cross Origin'],
      'CORS': ['Cross-Origin', 'CORS', 'Cross Origin'],
      'API_SECURITY': ['API Security', 'API'],
      'API': ['API Security', 'API']
    };

    const phaseAliases = phaseCheckboxMap[currentPhase];
    if (phaseAliases) {
      const lines = targetsContent.split('\n');
      const isChecked = lines.some(line =>
        line.includes('- [x]') && phaseAliases.some(name => line.includes(name))
      );
      if (!isChecked) {
        const friendlyPhase = phaseAliases[0];
        blockWithReason(`status is COMPLETE but the checkbox is NOT marked! You MUST use the Edit tool to change '- [ ] ${friendlyPhase}' to '- [x] ${friendlyPhase}' in the targets file BEFORE reporting status: COMPLETE. The system tracks phase completion via checkboxes, not your status field.`);
      }
    }
  }
}

// ===========================================
// 2. WRECK_FINDING BLOCKS VALIDATION
// ===========================================

// Count claimed vs actual findings
const claimedFindings = parseInt(status.newFindings, 10) || 0;

// Find WRECK_FINDING objects (typed JSON)
const findingObjects = allTypedObjects.filter(
  obj => String(obj.type).toUpperCase() === 'WRECK_FINDING'
);

const actualFindings = findingObjects.length;
const findingsToValidate = findingObjects;

if (claimedFindings > actualFindings) {
  blockWithReason(`newFindings: ${claimedFindings} but only ${actualFindings} WRECK_FINDING block(s) found. Add missing finding blocks or correct the count.`);
}

// Validate each finding
let findingNum = 0;
for (const finding of findingsToValidate) {
  findingNum++;

  // Validate required fields
  const requiredFindingFields = ['title', 'severity', 'category', 'url'];
  for (const field of requiredFindingFields) {
    if (!(field in finding) || !String(finding[field]).trim()) {
      blockWithReason(`WRECK_FINDING #${findingNum} missing or empty required field: ${field}`);
    }
  }

  // Validate finding severity
  const fSeverity = String(finding.severity).toUpperCase();
  if (!['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(fSeverity)) {
    blockWithReason(`WRECK_FINDING #${findingNum} has invalid severity: ${finding.severity}. Valid: CRITICAL, HIGH, MEDIUM, LOW, INFO`);
  }

  // Validate finding category
  const fCategory = String(finding.category).toUpperCase();
  const validCategories = ['XSS', 'SQLI', 'IDOR', 'AUTH_BYPASS', 'CSRF', 'SSRF', 'XXE', 'INJECTION', 'CONFIG', 'INFO', 'RECON', 'HEADERS', 'CORS', 'SESSION', 'CRYPTO', 'FILE_UPLOAD', 'LOGIC'];
  if (!validCategories.includes(fCategory)) {
    blockWithReason(`WRECK_FINDING #${findingNum} has invalid category: ${finding.category}. Valid: XSS, SQLI, IDOR, AUTH_BYPASS, CSRF, SSRF, XXE, INJECTION, CONFIG, INFO`);
  }
}

// ===========================================
// 2b. TARGETS FILE FINDING RECONCILIATION
// ===========================================
// Detect when Claude adds findings to @targets.md without emitting WRECK_FINDING blocks.
// The tool only captures structured JSON — @targets.md edits alone won't make it to the report.

if (context && context.TargetsFilePath && existsSync(context.TargetsFilePath)) {
  const targetsText = readFileSync(context.TargetsFilePath, 'utf8');
  const targetsLines = targetsText.split('\n');

  // Count finding entries in the findings log section
  let inFindingsSection = false;
  let currentTargetsFindingCount = 0;

  for (const tLine of targetsLines) {
    const trimmed = tLine.trimStart();

    // Detect findings log section
    if (trimmed.startsWith('## Findings Log') || trimmed.startsWith('## Findings')) {
      inFindingsSection = true;
      continue;
    }

    // End of findings section at next ## header (but not ### severity sub-headers)
    if (inFindingsSection && trimmed.startsWith('## ') && !trimmed.startsWith('### ')) {
      inFindingsSection = false;
      continue;
    }

    // Count finding entries (lines starting with "- " under severity headers, skip ### headers)
    if (inFindingsSection && trimmed.startsWith('- ') && trimmed.length > 5 && !trimmed.startsWith('### ')) {
      currentTargetsFindingCount++;
    }
  }

  // Compare with baseline from before this iteration
  const baselineCount = context.TargetsFindingCount || 0;
  const newInTargets = currentTargetsFindingCount - baselineCount;

  if (newInTargets > 0 && newInTargets > actualFindings) {
    const missing = newInTargets - actualFindings;
    blockWithReason(
      `You added ${newInTargets} new finding(s) to @targets.md but only emitted ${actualFindings} WRECK_FINDING JSON block(s). ` +
      `${missing} finding(s) will be LOST from the report! ` +
      `EVERY finding you add to @targets.md MUST also be output as a {"type":"WRECK_FINDING",...} JSON object on its own line. ` +
      `Output the missing WRECK_FINDING block(s) now.`
    );
  }
}

// ===========================================
// 3. RECONNAISSANCE PHASE VALIDATION
// ===========================================

const isRecon = ['RECONNAISSANCE', 'RECON'].includes(currentPhase);
const isComplete = currentStatus === 'COMPLETE';

if (isRecon && isComplete) {
  const attackSurfacePath = join(context?.WorkingDirectory || '.', 'attack-surface.md');

  if (!existsSync(attackSurfacePath)) {
    blockWithReason('RECONNAISSANCE COMPLETE but attack-surface.md not found. Create attack-surface.md with: Route Patterns, API Endpoints, Forms/Inputs, Technology Stack.');
  }

  let asContent = '';
  try { asContent = readFileSync(attackSurfacePath, 'utf8'); } catch {}
  if (!asContent || asContent.length < 200) {
    blockWithReason('attack-surface.md exists but is too short (<200 chars). Document all discovered: route patterns, API endpoints, forms, tech stack.');
  }

  const requiredSections = ['Route', 'API', 'Endpoint', 'Form', 'Input', 'Tech'];
  let hasSections = false;
  for (const section of requiredSections) {
    if (asContent.includes(section)) {
      hasSections = true;
      break;
    }
  }
  if (!hasSections) {
    blockWithReason('attack-surface.md missing key sections. Include: Route Patterns, API Endpoints, Forms/Inputs, Technology Stack.');
  }

  const endpointsDiscovered = parseInt(status.endpointsDiscovered, 10) || 0;
  if (endpointsDiscovered === 0) {
    blockWithReason('RECONNAISSANCE COMPLETE but endpointsDiscovered: 0. You must discover at least some endpoints during recon.');
  }
}

// ===========================================
// 4. PHASE CHECKBOX VALIDATION
// ===========================================

if (isComplete && context) {
  const targetsPath = context.TargetsFilePath;
  if (targetsPath && existsSync(targetsPath)) {
    const targetsContent = readFileSync(targetsPath, 'utf8');

    const phaseNames = {
      'RECONNAISSANCE': 'Reconnaissance',
      'RECON': 'Reconnaissance',
      'AUTH_TESTING': 'Authentication',
      'AUTH': 'Authentication',
      'AUTHENTICATION': 'Authentication',
      'INPUT_VALIDATION': 'Input Validation',
      'INPUT': 'Input Validation',
      'ACCESS_CONTROL': 'Access Control',
      'ACCESS': 'Access Control',
      'IDOR': 'Access Control',
      'BUSINESS_LOGIC': 'Business Logic',
      'LOGIC': 'Business Logic',
      'API_SECURITY': 'API Security',
      'API': 'API Security'
    };

    const phaseName = phaseNames[currentPhase];
    if (phaseName) {
      const lines = targetsContent.split('\n');
      const isChecked = lines.some(line =>
        line.includes('- [x]') && line.includes(phaseName)
      );
      const isUnchecked = lines.some(line =>
        line.includes('- [ ]') && line.includes(phaseName)
      );

      if (isUnchecked && !isChecked) {
        blockWithReason(`Phase ${currentPhase} marked COMPLETE but checkbox not updated in targets file. Edit the targets file and change '- [ ] ${phaseName}' to '- [x] ${phaseName}'.`);
      }
    }
  }
}

// ===========================================
// 5. EXIT_SIGNAL VALIDATION
// ===========================================

if (status.exitSignal === true) {
  if (!['COMPLETE', 'DONE'].includes(currentPhase)) {
    blockWithReason(`exitSignal: true but phase is ${currentPhase}. Set exitSignal: false to continue testing, or set phase: COMPLETE if all testing is done.`);
  }

  if (context?.TargetsFilePath && existsSync(context.TargetsFilePath)) {
    const targetsContent = readFileSync(context.TargetsFilePath, 'utf8');
    const lines = targetsContent.split('\n');
    const uncheckedPhases = lines.filter(line => line.includes('- [ ]')).length;

    if (uncheckedPhases > 0) {
      blockWithReason(`exitSignal: true but ${uncheckedPhases} phase(s) still have '- [ ]' in targets file. Mark all completed phases with '- [x]' or set exitSignal: false.`);
    }
  }
}

// ===========================================
// 6. PHASE PROGRESSION VALIDATION
// ===========================================

// Soft check - phases can be skipped if justified

// ===========================================
// ALL CHECKS PASSED
// ===========================================

try { unlinkSync(blockCountFile); } catch {}
process.exit(0);
