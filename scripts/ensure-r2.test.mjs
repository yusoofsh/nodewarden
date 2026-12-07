import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { BUCKET, inspectFailure, isListed, main } = require('./ensure-r2.cjs');

const RATE_LIMITED = [
  ' ⛅️ wrangler 4.146.0 (update available 4.171.0)',
  '───────────────────────────────────────────────',
  'Listing buckets...',
  '',
  '✘ [ERROR] A request to the Cloudflare API (/accounts/abc/r2/buckets) failed.',
  '',
  '  Rate limited [code: 10429]',
  '',
].join('\n');

const AUTH_FAILED = [
  ' ⛅️ wrangler 4.146.0 (update available 4.171.0)',
  '───────────────────────────────────────────────',
  'Listing buckets...',
  '',
  '✘ [ERROR] A request to the Cloudflare API (/accounts/abc/r2/buckets) failed.',
  '',
  '  Authentication failed (status: 400) [code: 9106]',
  '',
].join('\n');

const ALREADY_EXISTS = [
  ' ✘ [ERROR] A request to the Cloudflare API (/accounts/abc/r2/buckets/nodewarden-attachments) failed.',
  '',
  '  The bucket you tried to create already exists. [code: 10004]',
  '',
].join('\n');

function failingRun(output) {
  const calls = [];
  const run = (args) => {
    calls.push(args.join(' '));
    const error = new Error(`wrangler ${args.join(' ')} failed`);
    error.output = output;
    throw error;
  };
  return { calls, run };
}

test('inspectFailure reports a rate limit with the real message', () => {
  const failure = inspectFailure(RATE_LIMITED);
  assert.equal(failure.kind, 'rate-limit');
  assert.equal(failure.code, '10429');
  assert.match(failure.detail, /Rate limited/);
  assert.doesNotMatch(failure.detail, /wrangler/);
});

test('inspectFailure reports authentication failures', () => {
  const failure = inspectFailure(AUTH_FAILED);
  assert.equal(failure.kind, 'auth');
  assert.equal(failure.code, '9106');
  assert.match(failure.detail, /Authentication failed/);
});

test('inspectFailure treats code 10004 as already existing', () => {
  const failure = inspectFailure(ALREADY_EXISTS);
  assert.equal(failure.kind, 'already-exists');
  assert.equal(failure.code, '10004');
});

test('inspectFailure redacts the API token value', () => {
  const previous = process.env.CLOUDFLARE_API_TOKEN;
  process.env.CLOUDFLARE_API_TOKEN = 'super-secret-test-token';
  try {
    const failure = inspectFailure('  Authentication failed for super-secret-test-token [code: 9106]');
    assert.doesNotMatch(failure.detail, /super-secret-test-token/);
    assert.match(failure.detail, /\[redacted\]/);
  } finally {
    if (previous === undefined) delete process.env.CLOUDFLARE_API_TOKEN;
    else process.env.CLOUDFLARE_API_TOKEN = previous;
  }
});

test('isListed matches the exact bucket name only', () => {
  assert.ok(isListed(`name:           ${BUCKET}`));
  assert.ok(!isListed(`name:           ${BUCKET}-old`));
});

test('main retries list rate limits four times and never creates', () => {
  const { calls, run } = failingRun(RATE_LIMITED);
  assert.throws(
    () => main({ run, attempts: 4, baseDelayMs: 1, sleep: () => {} }),
    /rate limit/i,
  );
  assert.equal(calls.length, 4);
  assert.ok(calls.every((call) => call.includes('list')));
  assert.ok(!calls.some((call) => call.includes('create')));
});

test('main fails fast on list auth errors and never creates', () => {
  const { calls, run } = failingRun(AUTH_FAILED);
  assert.throws(
    () => main({ run, attempts: 4, baseDelayMs: 1, sleep: () => {} }),
    /Workers R2 Storage Read/,
  );
  assert.equal(calls.length, 1);
  assert.ok(!calls.some((call) => call.includes('create')));
});

test('main creates the bucket when the listing succeeds without it', () => {
  const calls = [];
  const run = (args) => {
    calls.push(args.join(' '));
    if (args.includes('list')) return 'name:           some-other-bucket\n';
    return 'Created bucket\n';
  };
  main({ run, attempts: 4, baseDelayMs: 1, sleep: () => {} });
  const creates = calls.filter((call) => call.includes('create'));
  assert.equal(creates.length, 1);
  assert.equal(creates[0], `r2 bucket create ${BUCKET}`);
});

test('main does nothing when the listing already contains the bucket', () => {
  const calls = [];
  const run = (args) => {
    calls.push(args.join(' '));
    return `name:           ${BUCKET}\n`;
  };
  main({ run, attempts: 4, baseDelayMs: 1, sleep: () => {} });
  assert.equal(calls.length, 1);
});
