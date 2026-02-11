import { readFileSync, appendFileSync } from 'node:fs';

const HOOKS_DATA_DIR = '{{HOOKS_DATA_DIR}}';

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function globToRegex(pattern) {
  return '^' + escapeRegex(pattern).replace(/\\\*\\\*/g, '.*').replace(/\\\*/g, '[^/]*') + '$';
}

try {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  const input = JSON.parse(Buffer.concat(chunks).toString());

  const context = JSON.parse(readFileSync(`${HOOKS_DATA_DIR}/context-input.json`, 'utf8'));

  const url = input.tool_input?.url;
  if (!url) process.exit(0);

  // Check out-of-scope patterns
  for (const pattern of (context.OutOfScopePatterns || [])) {
    const regex = new RegExp(globToRegex(pattern), 'i');
    if (regex.test(url)) {
      const blocked = JSON.stringify({
        Operation: `Navigate to: ${url}`,
        Reason: `URL matches out-of-scope pattern: ${pattern}`,
        Iteration: context.Iteration,
        Timestamp: new Date().toISOString()
      });
      appendFileSync(`${HOOKS_DATA_DIR}/blocked-operations.jsonl`, blocked + '\n');

      console.log('BLOCKED: URL is out of scope');
      process.exit(2);
    }
  }

  // Check in-scope patterns
  const inScopePatterns = context.InScopePatterns || [];
  if (inScopePatterns.length > 0) {
    let inScope = false;
    for (const pattern of inScopePatterns) {
      const regex = new RegExp(globToRegex(pattern), 'i');
      if (regex.test(url)) {
        inScope = true;
        break;
      }
    }
    if (!inScope) {
      const blocked = JSON.stringify({
        Operation: `Navigate to: ${url}`,
        Reason: 'URL does not match any in-scope pattern',
        Iteration: context.Iteration,
        Timestamp: new Date().toISOString()
      });
      appendFileSync(`${HOOKS_DATA_DIR}/blocked-operations.jsonl`, blocked + '\n');

      console.log('BLOCKED: URL is not in scope');
      process.exit(2);
    }
  } else {
    // Default: must be under base URL
    if (!url.startsWith(context.BaseUrl)) {
      const blocked = JSON.stringify({
        Operation: `Navigate to: ${url}`,
        Reason: 'URL is outside target base URL',
        Iteration: context.Iteration,
        Timestamp: new Date().toISOString()
      });
      appendFileSync(`${HOOKS_DATA_DIR}/blocked-operations.jsonl`, blocked + '\n');

      console.log('BLOCKED: URL is outside target scope');
      process.exit(2);
    }
  }

  process.exit(0);
} catch {
  process.exit(0); // Allow on error
}
