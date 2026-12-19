import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { scanRepository } from '../src/scanner.mjs';

async function withTempDir(fn) {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ls-scan-test-'));
  try {
    return await fn(tmp);
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
}

test('scanRepository detects LS endpoints, X-Signature webhooks, variant_id, licenses, and checkout URLs with exact file:line', async () => {
  await withTempDir(async (root) => {
    await fs.mkdir(path.join(root, 'src', 'billing'), { recursive: true });
    await fs.mkdir(path.join(root, 'node_modules', 'fake-ls'), { recursive: true });

    await fs.writeFile(
      path.join(root, 'src', 'billing', 'checkout.ts'),
      [
        'import { lemonSqueezySetup } from "@lemonsqueezy/lemonsqueezy.js";',
        'const VARIANT = { variantId: "998877" };',
        'const BUY = "https://acme.lemonsqueezy.com/buy/1234";',
        'const headers = { Accept: "application/vnd.api+json" };',
        'const exposed = process.env.NEXT_PUBLIC_LEMONSQUEEZY_API_KEY;'
      ].join('\n'),
      'utf8'
    );

    await fs.writeFile(
      path.join(root, 'src', 'billing', 'webhook.mjs'),
      [
        'const sig = req.headers["x-signature"];',
        'switch (payload.meta.event_name) {',
        '  case "order_created":',
        '  case "subscription_created":',
        '  case "subscription_payment_failed":',
        '  case "subscription_cancelled":',
        '    break;',
        '}'
      ].join('\n'),
      'utf8'
    );

    await fs.writeFile(
      path.join(root, 'src', 'billing', 'licenses.js'),
      [
        'await fetch("https://api.lemonsqueezy.com/v1/licenses/validate", { method: "POST" });',
        'await fetch("https://api.lemonsqueezy.com/v1/licenses/activate", { method: "POST" });',
        'await fetch("https://api.lemonsqueezy.com/v1/licenses/deactivate", { method: "POST" });'
      ].join('\n'),
      'utf8'
    );

    // Must NOT read live .env or node_modules
    await fs.writeFile(
      path.join(root, '.env'),
      'LEMONSQUEEZY_API_KEY=lmsq_live_secret_value_should_never_be_read\n',
      'utf8'
    );
    await fs.writeFile(
      path.join(root, 'node_modules', 'fake-ls', 'index.js'),
      'const ignored = "https://api.lemonsqueezy.com/v1/orders";\n',
      'utf8'
    );

    const res = await scanRepository(root);

    assert.equal(res.filesScanned, 3);
    assert.equal(res.filesMatched, 3);
    assert.equal(res.flags.hasLicenses, true);
    assert.equal(res.flags.hasWebhooks, true);
    assert.equal(res.flags.hasSubscriptions, true);
    assert.equal(res.flags.hasCheckoutEmbeds, true);
    assert.equal(res.flags.hasVariantIds, true);
    assert.equal(res.recommendedTier, 'pro-699');

    assert.deepEqual(res.detectedEvents, [
      'order_created',
      'subscription_cancelled',
      'subscription_created',
      'subscription_payment_failed'
    ]);

    const licenseValidate = res.findings.find(
      (f) => f.file === 'src/billing/licenses.js' && f.line === 1 && f.category === 'license_api'
    );
    assert.ok(licenseValidate);

    const criticalFinding = res.findings.find((f) => f.severity === 'critical');
    assert.ok(criticalFinding);
    assert.equal(criticalFinding.file, 'src/billing/checkout.ts');
    assert.equal(criticalFinding.line, 5);

    const serialized = JSON.stringify(res);
    assert.equal(serialized.includes('lmsq_live_secret_value_should_never_be_read'), false);
    assert.equal(serialized.includes('node_modules/fake-ls'), false);
  });
});

test('scanRepository recommends starter-299 for small checkout+webhook integration without licenses', async () => {
  await withTempDir(async (root) => {
    await fs.writeFile(
      path.join(root, 'checkout.mjs'),
      [
        'const url = "https://demo.lemonsqueezy.com/checkout/buy/abc";',
        'const sig = headers["x-signature"];',
        'if (event === "order_created") {}'
      ].join('\n'),
      'utf8'
    );

    const res = await scanRepository(root);
    assert.equal(res.recommendedTier, 'starter-299');
    assert.equal(res.flags.hasLicenses, false);
    assert.equal(res.flags.hasWebhooks, true);
  });
});

test('scanRepository enforces maxDepth, maxFiles bounds, and skips symlinks', async () => {
  await withTempDir(async (root) => {
    await fs.mkdir(path.join(root, 'a', 'b', 'c'), { recursive: true });
    await fs.writeFile(path.join(root, 'root.js'), 'const x = "variant_id";\n', 'utf8');
    await fs.writeFile(path.join(root, 'a', 'b', 'c', 'deep.js'), 'const y = "variant_id";\n', 'utf8');
    await fs.symlink(path.join(root, 'root.js'), path.join(root, 'link.js'));

    const depthLimited = await scanRepository(root, { maxDepth: 1 });
    assert.equal(depthLimited.truncated, true);
    assert.equal(depthLimited.filesScanned, 1);
    assert.equal(depthLimited.findings.some((f) => f.file === 'link.js'), false);
  });
});
