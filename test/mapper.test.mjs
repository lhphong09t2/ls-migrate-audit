import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  buildMigrationMapping,
  EVENT_MAPPING_MATRIX,
  generateAdapterSkeleton,
  normalizeTarget
} from '../src/mapper.mjs';

test('normalizeTarget accepts polar, paddle, creem, all and rejects unknown targets', () => {
  assert.equal(normalizeTarget('POLAR'), 'polar');
  assert.equal(normalizeTarget('paddle'), 'paddle');
  assert.equal(normalizeTarget('Creem'), 'creem');
  assert.equal(normalizeTarget('all'), 'all');
  assert.throws(() => normalizeTarget('stripe-legacy'), /Unsupported migration target/);
});

test('buildMigrationMapping highlights detected LS events and includes license mapping when detected', () => {
  const mapping = buildMigrationMapping({
    target: 'polar',
    detectedEvents: ['order_created', 'subscription_payment_failed', 'subscription_paused'],
    hasLicenses: true
  });

  assert.equal(mapping.target, 'polar');
  assert.deepEqual(mapping.targets, ['polar']);
  assert.equal(mapping.licenseMapping.detected, true);
  assert.ok(mapping.licenseMapping.targetEndpoints.polar.length === 3);

  const failedRow = mapping.eventRows.find((r) => r.lsEvent === 'subscription_payment_failed');
  assert.equal(failedRow.detectedInRepo, true);
  assert.equal(failedRow.targets.polar, 'subscription.past_due');

  const skeleton = mapping.skeletons.polar;
  assert.ok(skeleton.includes("case 'order.created'"));
  assert.ok(skeleton.includes("case 'subscription.past_due'"));
  assert.ok(skeleton.includes('Note for LS "subscription_paused"'));
  assert.equal(skeleton.includes("case 'Custom'"), false);
  assert.ok(skeleton.includes('validatePolarLicense'));
});

test('EVENT_MAPPING_MATRIX covers all core LS events across polar, paddle, and creem', () => {
  assert.ok(EVENT_MAPPING_MATRIX.length >= 15);
  for (const row of EVENT_MAPPING_MATRIX) {
    assert.ok(row.lsEvent);
    assert.ok(row.polar);
    assert.ok(row.paddle);
    assert.ok(row.creem);
  }
});

test('generated Paddle and Creem adapter skeletons embed timing-safe signature verification logic', async () => {
  const paddleCode = generateAdapterSkeleton('paddle', {
    detectedEvents: ['subscription_created'],
    hasLicenses: true
  });
  assert.ok(paddleCode.includes('Paddle-Signature'));
  assert.ok(paddleCode.includes('timingSafeEqual'));
  assert.ok(paddleCode.includes('transaction.completed'));

  const creemCode = generateAdapterSkeleton('creem', {
    detectedEvents: ['order_created'],
    hasLicenses: true
  });
  assert.ok(creemCode.includes('creem-signature'));
  assert.ok(creemCode.includes('validateCreemLicense'));

  // Dynamically verify our generated Creem HMAC handler contract works cleanly
  const moduleUrl = `data:text/javascript;base64,${Buffer.from(creemCode, 'utf8').toString('base64')}`;
  const mod = await import(moduleUrl);
  const rawBody = JSON.stringify({ id: 'evt_1', eventType: 'checkout.completed' });
  const secret = 'test_creem_secret';
  const sig = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');

  assert.equal(mod.verifyCreemWebhook(rawBody, sig, secret), true);
  assert.equal(mod.verifyCreemWebhook(rawBody, '00'.repeat(32), secret), false);
  assert.equal(mod.verifyCreemWebhook(rawBody, 'bad-len', secret), false);

  // Dynamically verify Polar Standard Webhooks skeleton
  const polarCode = generateAdapterSkeleton('polar', { detectedEvents: ['order_created'] });
  const polarMod = await import(`data:text/javascript;base64,${Buffer.from(polarCode, 'utf8').toString('base64')}`);
  const whId = 'msg_123';
  const whTs = String(Math.floor(Date.now() / 1000));
  const whSecretRaw = Buffer.from('super_polar_secret_key');
  const whSecret = `whsec_${whSecretRaw.toString('base64')}`;
  const whSig = crypto.createHmac('sha256', whSecretRaw).update(`${whId}.${whTs}.${rawBody}`).digest('base64');
  assert.equal(
    polarMod.verifyPolarWebhook(rawBody, { 'webhook-id': whId, 'webhook-timestamp': whTs, 'webhook-signature': `v1,${whSig}` }, whSecret),
    true
  );
  assert.equal(
    polarMod.verifyPolarWebhook(rawBody, { 'webhook-id': whId, 'webhook-timestamp': '1000', 'webhook-signature': `v1,${whSig}` }, whSecret),
    false
  );

  // Dynamically verify Paddle-Signature skeleton
  const paddleMod = await import(`data:text/javascript;base64,${Buffer.from(paddleCode, 'utf8').toString('base64')}`);
  const pSecret = 'pdl_ntfset_secret_abc';
  const pH1 = crypto.createHmac('sha256', pSecret).update(`${whTs}:${rawBody}`).digest('hex');
  assert.equal(paddleMod.verifyPaddleWebhook(rawBody, `ts=${whTs};h1=${pH1}`, pSecret), true);
  assert.equal(paddleMod.verifyPaddleWebhook(rawBody, `ts=${whTs};h1=${'ff'.repeat(32)}`, pSecret), false);
});
