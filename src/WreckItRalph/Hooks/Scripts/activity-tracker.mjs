import { readFileSync, appendFileSync } from 'node:fs';

const HOOKS_DATA_DIR = '{{HOOKS_DATA_DIR}}';

try {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const input = JSON.parse(Buffer.concat(chunks).toString());

  const context = JSON.parse(readFileSync(`${HOOKS_DATA_DIR}/context-input.json`, 'utf8'));

  const activity = JSON.stringify({
    ToolName: input.tool_name,
    Iteration: context.Iteration,
    Timestamp: new Date().toISOString()
  });

  appendFileSync(`${HOOKS_DATA_DIR}/activity.jsonl`, activity + '\n');
} catch {
  // Ignore errors in activity tracking
}

process.exit(0);
