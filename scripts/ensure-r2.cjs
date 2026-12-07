#!/usr/bin/env node
/**
 * Make `npm run deploy` work on a fresh account.
 *
 * R2 buckets are referenced by name only, so a deploy against a missing bucket
 * fails. Create the attachments bucket on first deploy and keep the script
 * idempotent for later builds.
 *
 * `wrangler r2 bucket list` has no JSON output in wrangler 4, so read the plain
 * listing. Only a listing that succeeded without the bucket name proves it is
 * missing: a failed list is never treated as an absent bucket. Rate limits are
 * retried with backoff, and auth failures name the token's likely problem.
 * Commands run without a shell so the bucket name is never interpreted.
 */
const { execFileSync } = require('node:child_process');

const BUCKET = 'nodewarden-attachments';
const AUTH_CODES = new Set(['1000', '9106', '9109', '6111', '6003', '10000']);
const RATE_LIMIT_CODES = new Set(['10429']);
const ALREADY_EXISTS_CODES = new Set(['10004']);
const MAX_DETAIL = 600;
const PERMISSION_HINT =
  'the API token is invalid or revoked, or it lacks "Workers R2 Storage Read" and "Workers R2 Storage Write" for this account';

function execWrangler(args) {
  try {
    return execFileSync('npx', ['wrangler', ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch (error) {
    const output = String(error.stdout || '') + String(error.stderr || '');
    const wrapped = new Error(`wrangler ${args.join(' ')} failed`);
    wrapped.output = output;
    throw wrapped;
  }
}

function isListed(listing) {
  return new RegExp(`^name:\\s+${BUCKET.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*$`, 'm').test(listing);
}

function outputOf(error) {
  const parts = [];
  if (error && error.output) parts.push(String(error.output));
  if (error && error.message) parts.push(String(error.message));
  return parts.join('\n');
}

function renderDetail(raw) {
  let text = String(raw || '').replace(/\u001b\[[0-9;]*m/g, '');
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (token) text = text.split(token).join('[redacted]');
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
    .filter((line) => !/^[─━═\-_=*]+$/.test(line))
    .filter((line) => !/⛅/.test(line) && !/^wrangler\s+\d/i.test(line))
    .filter((line) => !/Logs were written to/.test(line) && !/\[WARNING\]/.test(line));
  const meaningful = lines.filter((line) => /\[code:\s*\d+\]/.test(line) || /\[ERROR\]/.test(line));
  return (meaningful.length > 0 ? meaningful : lines).join('\n').slice(0, MAX_DETAIL);
}

function inspectFailure(output) {
  const text = String(output || '');
  const codeMatch = text.match(/\[code:\s*(\d+)\]/);
  const code = codeMatch ? codeMatch[1] : null;
  let kind = 'unknown';
  if ((code && ALREADY_EXISTS_CODES.has(code)) || /already exists/i.test(text)) {
    kind = 'already-exists';
  } else if (
    (code && RATE_LIMIT_CODES.has(code)) ||
    /\b429\b/.test(text) ||
    /rate[\s-]*limit|too many requests/i.test(text)
  ) {
    kind = 'rate-limit';
  } else if (
    (code && AUTH_CODES.has(code)) ||
    /authentication failed|invalid api token|unauthorized|invalid access token/i.test(text)
  ) {
    kind = 'auth';
  }
  return { code, kind, detail: renderDetail(text) };
}

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function withRetry(args, { run = execWrangler, attempts = 4, baseDelayMs = 2000, sleep = sleepSync } = {}) {
  for (let attempt = 1; ; attempt += 1) {
    try {
      return run(args);
    } catch (error) {
      error.failure = inspectFailure(outputOf(error));
      if (error.failure.kind === 'rate-limit' && attempt < attempts) {
        const delay = baseDelayMs * 2 ** (attempt - 1);
        console.error(`[ensure-r2] rate limited; retry ${attempt}/${attempts} in ${delay}ms`);
        sleep(delay);
        continue;
      }
      throw error;
    }
  }
}

function oneLine(detail) {
  return String(detail || '').replace(/\s*\n\s*/g, ' | ').trim();
}

function main({ run = execWrangler, attempts = 4, baseDelayMs = 2000, sleep = sleepSync } = {}) {
  const options = { run, attempts, baseDelayMs, sleep };
  let listing;
  try {
    listing = withRetry(['r2', 'bucket', 'list'], options);
  } catch (error) {
    const failure = error.failure;
    const detail = oneLine(failure.detail) || error.message;
    if (failure.kind === 'auth') {
      throw new Error(
        `[ensure-r2] Cloudflare rejected the R2 bucket list as unauthenticated; ${PERMISSION_HINT}; ${detail}`,
      );
    }
    if (failure.kind === 'rate-limit') {
      throw new Error(
        `[ensure-r2] Cloudflare rate limit persisted after ${attempts} attempts while listing R2 buckets; ${detail}`,
      );
    }
    throw new Error(`[ensure-r2] could not list R2 buckets; ${detail}`);
  }
  if (isListed(listing)) {
    console.log(`[ensure-r2] bucket "${BUCKET}" already exists; nothing to do`);
    return;
  }

  try {
    withRetry(['r2', 'bucket', 'create', BUCKET], options);
    console.log(`[ensure-r2] created bucket "${BUCKET}"`);
  } catch (error) {
    const failure = error.failure;
    if (failure.kind === 'already-exists') {
      console.log(`[ensure-r2] bucket "${BUCKET}" already exists; nothing to do`);
      return;
    }
    const detail = oneLine(failure.detail) || error.message;
    if (failure.kind === 'auth') {
      throw new Error(
        `[ensure-r2] Cloudflare rejected bucket creation as unauthenticated; ${PERMISSION_HINT}; ${detail}`,
      );
    }
    if (failure.kind === 'rate-limit') {
      throw new Error(
        `[ensure-r2] Cloudflare rate limit persisted after ${attempts} attempts while creating bucket "${BUCKET}"; ${detail}`,
      );
    }
    throw new Error(`[ensure-r2] could not create bucket "${BUCKET}"; ${detail}`);
  }
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { BUCKET, isListed, inspectFailure, withRetry, main };
