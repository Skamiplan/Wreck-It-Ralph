import { readFileSync, existsSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { appendFileSync } from 'node:fs';

const HOOKS_DATA_DIR = '{{HOOKS_DATA_DIR}}';

try {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const input = JSON.parse(Buffer.concat(chunks).toString());
  const context = JSON.parse(readFileSync(`${HOOKS_DATA_DIR}/context-input.json`, 'utf8'));

  // Get the file path being written/edited
  const filePath = input.tool_input?.file_path;
  if (!filePath) process.exit(0);

  // Normalize path for comparison
  const fileName = basename(filePath);

  // Block writing to 'targets.md' when it should be '@targets.md'
  if (fileName === 'targets.md') {
    // Check if @targets.md exists in the same directory
    const dir = dirname(filePath);
    const correctPath = join(dir, '@targets.md');

    if (existsSync(correctPath)) {
      const blocked = JSON.stringify({
        Operation: `Write to: ${filePath}`,
        Reason: "Wrong file name: use '@targets.md' not 'targets.md'",
        Iteration: context.Iteration,
        Timestamp: new Date().toISOString()
      });
      appendFileSync(`${HOOKS_DATA_DIR}/blocked-operations.jsonl`, blocked + '\n');

      console.log(JSON.stringify({
        decision: 'block',
        reason: `BLOCKED: Wrong file name. Use '@targets.md' (with @ symbol), not 'targets.md'. The correct targets file is: ${correctPath}`
      }));
      process.exit(0);
    }
  }

  // Also block if trying to create a new targets.md when context has @targets.md
  if (fileName === 'targets.md' && context.TargetsFilePath && /@targets\.md$/.test(context.TargetsFilePath)) {
    const blocked = JSON.stringify({
      Operation: `Write to: ${filePath}`,
      Reason: "Should write to @targets.md, not targets.md",
      Iteration: context.Iteration,
      Timestamp: new Date().toISOString()
    });
    appendFileSync(`${HOOKS_DATA_DIR}/blocked-operations.jsonl`, blocked + '\n');

    console.log(JSON.stringify({
      decision: 'block',
      reason: `BLOCKED: Wrong file name. The targets file is '@targets.md' (with @ symbol). Edit that file instead of creating 'targets.md'. Correct path: ${context.TargetsFilePath}`
    }));
    process.exit(0);
  }

  process.exit(0);
} catch {
  process.exit(0); // Allow on error
}
