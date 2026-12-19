import test from 'node:test';
import assert from 'node:assert/strict';
import { anonymizeRef, assertNoLeaks, redactObject, redactText } from '../src/redact.mjs';

test('redactText strips emails, JWTs, provider keys, license keys, signed URLs, and workstation paths', () => {
  const secret = 'custom_super_secret_token_987654';
  const input = [
    'User alice.founder@saas-example.com paid with key ABCD-1234-EFGH-5678.',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123signature',
    'LEMONSQUEEZY_API_KEY=lmsq_test_9988776655443322',
    'POLAR_ACCESS_TOKEN=polar_oat_1234567890abcdef',
    'Portal: https://store.lemonsqueezy.com/billing?token=live_signed_token_xyz&expires=199999',
    'Path: /home/alice/repos/myapp/src/webhook.ts',
    `Raw: ${secret}`
  ].join('\n');

  const cleaned = redactText(input, {
    knownSecrets: [secret],
    repoRoot: '/home/alice/repos/myapp'
  });

  assert.equal(cleaned.includes('alice.founder@saas-example.com'), false);
  assert.equal(cleaned.includes('ABCD-1234-EFGH-5678'), false);
  assert.equal(cleaned.includes('eyJhbGciOiJIUzI1NiJ9'), false);
  assert.equal(cleaned.includes('lmsq_test_9988776655443322'), false);
  assert.equal(cleaned.includes('polar_oat_1234567890abcdef'), false);
  assert.equal(cleaned.includes('live_signed_token_xyz'), false);
  assert.equal(cleaned.includes('/home/alice'), false);
  assert.equal(cleaned.includes(secret), false);
  assert.ok(assertNoLeaks(cleaned, [secret]));
});

test('redactObject scrubs PII keys, handles circular references, and caps recursion depth', () => {
  const cyclic = { ok: true, user_email: 'bob@example.com', card_last_four: '4242' };
  cyclic.self = cyclic;

  const deep = { level: 0 };
  let cursor = deep;
  for (let i = 1; i <= 22; i += 1) {
    cursor.next = { level: i };
    cursor = cursor.next;
  }

  const outCyclic = redactObject(cyclic);
  assert.equal(outCyclic.user_email, '[REDACTED_PII]');
  assert.equal(outCyclic.card_last_four, '[REDACTED_PII]');
  assert.equal(outCyclic.self, '[CIRCULAR]');

  const outDeep = redactObject(deep);
  assert.ok(JSON.stringify(outDeep).includes('[TRUNCATED_DEPTH]'));
});

test('assertNoLeaks fails closed on raw emails, provider tokens, signed URLs, or known secrets', () => {
  assert.throws(() => assertNoLeaks('contact me at founder@company.io'), /raw_email_detected/);
  assert.throws(() => assertNoLeaks('token=polar_oat_secret1234567890'), /provider_token_detected/);
  assert.throws(() => assertNoLeaks('https://x.com/pay?signature=abc123def'), /signed_query_detected/);
  assert.throws(() => assertNoLeaks('leaked_xyz_1234', ['leaked_xyz_1234']), /supplied_secret_present/);
});

test('anonymizeRef produces deterministic non-reversible hashed references', () => {
  const a = anonymizeRef('store', '4211');
  const b = anonymizeRef('store', '4211');
  const c = anonymizeRef('store', '9999');
  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.match(a, /^store_[a-f0-9]{10}$/);
  assert.equal(a.includes('4211'), false);
});
