import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertNoLeaks } from '../src/redact.mjs';

const execFileAsync = promisify(execFile);
const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_BIN = path.resolve(THIS_DIR, '../bin/ls-migrate-audit.mjs');

async function withTempDir(fn) {
  const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'ls-cli-e2e-'));
  try {
    return await fn(tmp);
  } finally {
    await fs.rm(tmp, { recursive: true, force: true });
  }
}

test('CLI runs offline static audit, writes PII-redacted markdown + JSON blueprint, and passes assertNoLeaks', async () => {
  await withTempDir(async (tmp) => {
    const repoDir = path.join(tmp, 'sample-saas');
    const outDir = path.join(tmp, 'audit-out');
    await fs.mkdir(path.join(repoDir, 'app', 'api'), { recursive: true });
    await fs.writeFile(
      path.join(repoDir, 'app', 'api', 'ls-webhook.js'),
      [
        '// founder email in comment test@example.com should be redacted',
        'const sig = req.headers["x-signature"];',
        'const evt = body.meta.event_name;',
        'if (evt === "subscription_created") {}',
        'await fetch("https://api.lemonsqueezy.com/v1/licenses/validate", { method: "POST" });'
      ].join('\n'),
      'utf8'
    );

    const { stdout, stderr } = await execFileAsync(process.execPath, [
      CLI_BIN,
      repoDir,
      '--target',
      'polar',
      '--out-dir',
      outDir
    ]);

    assert.equal(stderr, '');
    assert.ok(stdout.includes('Target: polar'));
    assert.ok(stdout.includes('Pro Migration'));

    const mdContent = await fs.readFile(path.join(outDir, 'migration-audit.md'), 'utf8');
    const jsonContent = await fs.readFile(path.join(outDir, 'migration-blueprint.json'), 'utf8');

    assertNoLeaks(mdContent);
    assertNoLeaks(jsonContent);
    assert.ok(mdContent.includes('app/api/ls-webhook.js:2'));
    assert.ok(mdContent.includes('verifyPolarWebhook'));

    const parsed = JSON.parse(jsonContent);
    assert.equal(parsed.schemaVersion, 1);
    assert.equal(parsed.piiRedacted, true);
    assert.equal(parsed.cutoffDate, '2027-03-31');
    assert.equal(parsed.storeAudit, null);
    assert.equal(parsed.recommendation.recommendedTier, 'pro-699');
  });
});

test('CLI supports --no-write --json without creating output files', async () => {
  await withTempDir(async (tmp) => {
    await fs.writeFile(
      path.join(tmp, 'checkout.mjs'),
      'export const checkout = "https://acme.lemonsqueezy.com/buy/plan";\n',
      'utf8'
    );

    const { stdout } = await execFileAsync(process.execPath, [
      CLI_BIN,
      tmp,
      '--target',
      'creem',
      '--out-dir',
      tmp,
      '--no-write',
      '--json'
    ]);

    const parsed = JSON.parse(stdout);
    assert.equal(parsed.target, 'creem');
    assert.equal(parsed.repoScan.findings.length, 1);
    await assert.rejects(() => fs.stat(path.join(tmp, 'migration-audit.md')));
    await assert.rejects(() => fs.stat(path.join(tmp, 'migration-blueprint.json')));
  });
});

test('CLI rejects --api-key argv with exit code 2 to avoid shell history secret leaks', async () => {
  await assert.rejects(
    () => execFileAsync(process.execPath, [CLI_BIN, '.', '--api-key=lmsq_secret_12345']),
    (err) => err.code === 2 && err.stderr.includes('--api-key is disallowed')
  );
});

test('CLI --audit-store fails closed when LEMONSQUEEZY_API_KEY is missing', async () => {
  await withTempDir(async (tmp) => {
    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [CLI_BIN, tmp, '--audit-store', '--no-write'], {
          env: { PATH: process.env.PATH }
        }),
      (err) => err.code === 1 && err.stderr.includes('INVALID_API_KEY')
    );
  });
});

test('CLI --env-file rejects placeholder keys without echoing secret value', async () => {
  await withTempDir(async (tmp) => {
    const envPath = path.join(tmp, '.env.local');
    await fs.writeFile(envPath, 'LEMONSQUEEZY_API_KEY=your_placeholder_key_value\n', 'utf8');
    await assert.rejects(
      () =>
        execFileAsync(process.execPath, [CLI_BIN, tmp, '--audit-store', '--env-file', envPath, '--no-write'], {
          env: { PATH: process.env.PATH }
        }),
      (err) => err.code === 1 && err.stderr.includes('INVALID_API_KEY') && !err.stderr.includes('your_placeholder_key_value')
    );
  });
});
