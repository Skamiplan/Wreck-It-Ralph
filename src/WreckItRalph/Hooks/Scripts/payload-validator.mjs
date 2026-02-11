import { readFileSync, appendFileSync } from 'node:fs';

const HOOKS_DATA_DIR = '{{HOOKS_DATA_DIR}}';

const dangerousPatterns = [
  '<script[^>]*>[^<]*document\\.cookie',
  '<script[^>]*>[^<]*window\\.location\\s*=',
  '<script[^>]*>[^<]*eval\\(',
  'rm\\s+-rf\\s+/',
  'DROP\\s+TABLE',
  'DELETE\\s+FROM\\s+\\*',
  'TRUNCATE\\s+TABLE',
  ';\\s*shutdown',
  'xp_cmdshell',
  'LOAD_FILE\\s*\\(',
  'INTO\\s+OUTFILE'
];

try {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const input = JSON.parse(Buffer.concat(chunks).toString());

  const context = JSON.parse(readFileSync(`${HOOKS_DATA_DIR}/context-input.json`, 'utf8'));

  // Get the payload from various possible fields
  const payload = input.tool_input?.text || input.tool_input?.value || input.tool_input?.function;
  if (!payload) process.exit(0);

  for (const pattern of dangerousPatterns) {
    if (new RegExp(pattern, 'i').test(payload)) {
      const blocked = JSON.stringify({
        Operation: `Payload: ${payload.substring(0, Math.min(100, payload.length))}...`,
        Reason: 'Potentially destructive payload blocked',
        Iteration: context.Iteration,
        Timestamp: new Date().toISOString()
      });
      appendFileSync(`${HOOKS_DATA_DIR}/blocked-operations.jsonl`, blocked + '\n');

      console.log('BLOCKED: Potentially destructive payload');
      process.exit(2);
    }
  }

  process.exit(0);
} catch {
  process.exit(0);
}
