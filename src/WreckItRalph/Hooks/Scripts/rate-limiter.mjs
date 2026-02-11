import { readFileSync, writeFileSync, existsSync } from 'node:fs';

const HOOKS_DATA_DIR = '{{HOOKS_DATA_DIR}}';

try {
  const context = JSON.parse(readFileSync(`${HOOKS_DATA_DIR}/context-input.json`, 'utf8'));
  const rateLimit = context.RateLimitRpm;

  const timestampFile = `${HOOKS_DATA_DIR}/request-timestamps.txt`;

  // Read existing timestamps
  let timestamps = [];
  if (existsSync(timestampFile)) {
    const lines = readFileSync(timestampFile, 'utf8').split('\n').filter(l => l.trim());
    timestamps = lines.map(l => new Date(l));
  }

  // Remove timestamps older than 1 minute
  const oneMinuteAgo = new Date(Date.now() - 60000);
  timestamps = timestamps.filter(t => t > oneMinuteAgo);

  // Check rate limit
  if (timestamps.length >= rateLimit) {
    console.log(`BLOCKED: Rate limit exceeded (${timestamps.length}/${rateLimit} rpm)`);
    process.exit(2);
  }

  // Add current timestamp
  timestamps.push(new Date());
  writeFileSync(timestampFile, timestamps.map(t => t.toISOString()).join('\n') + '\n');

  process.exit(0);
} catch {
  process.exit(0);
}
