#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  readApiKeyFromEnvFile,
  redactText,
  runMigrationAudit
} from '../src/index.mjs';

const VERSION = '0.1.0';

function printHelp() {
  process.stdout.write(`ls-migrate-audit v${VERSION} — Local Lemon Squeezy -> Polar / Paddle / Creem Auditor (MIT)

Usage:
  ls-migrate-audit [repo-path] [options]

Options:
  --target <polar|paddle|creem|all>   Target provider mapping & adapter skeleton (default: all)
  --out-dir <dir>                     Directory for migration-audit.md & migration-blueprint.json (default: .)
  --audit-store                       Run read-only API audit against https://api.lemonsqueezy.com/v1/*
  --env-file <path>                   Optional local .env file containing LEMONSQUEEZY_API_KEY
  --max-pages <1..100>                Bounded pagination ceiling per API resource (default: 25)
  --timeout-ms <500..10000>           Bounded HTTP timeout in ms (default: 8000)
  --max-depth <1..20>                 Bounded directory traversal depth (default: 12)
  --json                              Print redacted migration-blueprint.json to stdout
  --no-write                          Run without writing report files to disk
  -h, --help                          Show this help message
  -v, --version                       Print version

Security:
  - Static codebase scan works offline with $0 API key.
  - Never pass API keys on the command line; set LEMONSQUEEZY_API_KEY in your local env or --env-file.
  - All reports strip emails, customer names, signed URLs, license keys, and workstation usernames.
`);
}

function parseIntegerFlag(raw, name, min, max) {
  if (raw === undefined) return undefined;
  const num = Number(raw);
  if (!Number.isInteger(num) || num < min || num > max) {
    const err = new Error(`Invalid --${name}: expected integer between ${min} and ${max}.`);
    err.code = 'INVALID_ARGS';
    throw err;
  }
  return num;
}

async function main() {
  const rawArgv = process.argv.slice(2);
  if (rawArgv.some((arg) => arg === '--api-key' || arg.startsWith('--api-key='))) {
    process.stderr.write(
      'Error: --api-key is disallowed to prevent secret leaks in shell history. Set LEMONSQUEEZY_API_KEY in your environment or pass --env-file.\n'
    );
    process.exitCode = 2;
    return;
  }

  let parsed;
  try {
    parsed = parseArgs({
      args: rawArgv,
      allowPositionals: true,
      strict: true,
      options: {
        target: { type: 'string', default: 'all' },
        'out-dir': { type: 'string', default: '.' },
        'audit-store': { type: 'boolean', default: false },
        'env-file': { type: 'string' },
        'max-pages': { type: 'string' },
        'timeout-ms': { type: 'string' },
        'max-depth': { type: 'string' },
        json: { type: 'boolean', default: false },
        'no-write': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
        version: { type: 'boolean', short: 'v', default: false }
      }
    });
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\nRun "ls-migrate-audit --help" for usage.\n`);
    process.exitCode = 2;
    return;
  }

  const { values, positionals } = parsed;
  if (values.help) {
    printHelp();
    return;
  }
  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }

  let apiKey;
  try {
    const maxPages = parseIntegerFlag(values['max-pages'], 'max-pages', 1, 100);
    const timeoutMs = parseIntegerFlag(values['timeout-ms'], 'timeout-ms', 500, 10000);
    const maxDepth = parseIntegerFlag(values['max-depth'], 'max-depth', 1, 20);
    const repoPath = path.resolve(positionals[0] || '.');

    if (values['audit-store']) {
      if (values['env-file']) {
        apiKey = await readApiKeyFromEnvFile(values['env-file']);
      } else {
        apiKey = process.env.LEMONSQUEEZY_API_KEY || process.env.LS_API_KEY;
      }
    }

    const result = await runMigrationAudit({
      repoPath,
      target: values.target,
      auditStore: values['audit-store'],
      apiKey,
      maxPages,
      timeoutMs,
      maxDepth
    });

    if (!values['no-write']) {
      const outDir = path.resolve(values['out-dir']);
      await fs.mkdir(outDir, { recursive: true });
      const mdPath = path.join(outDir, 'migration-audit.md');
      const jsonPath = path.join(outDir, 'migration-blueprint.json');
      await fs.writeFile(mdPath, result.markdown, 'utf8');
      await fs.writeFile(jsonPath, result.blueprintJson, 'utf8');
    }

    if (values.json) {
      process.stdout.write(result.blueprintJson);
      return;
    }

    const { blueprint } = result;
    const summaryLines = [
      `ls-migrate-audit v${VERSION} (${blueprint.cutoffDate} cutoff: ${blueprint.daysUntilCutoff}d remaining)`,
      `Target: ${blueprint.target} | Scanned files: ${blueprint.repoScan.filesScanned} | Findings: ${blueprint.repoScan.findings.length} (${blueprint.repoScan.filesMatched} files)`,
      `Recommended scope: ${blueprint.recommendation.summaryLabel}`
    ];

    if (blueprint.storeAudit) {
      const pm = blueprint.storeAudit.subscriptions.paymentSegmentation;
      summaryLines.push(
        `Store audit (PII-redacted): ${blueprint.storeAudit.catalog.productsTotal} products, ${blueprint.storeAudit.subscriptions.liveSubscriptionsTotal} live subs (Card ${pm.cardPct}% vs PayPal/Non-Card at-risk ${pm.nonCardAtRiskPct}%), ${blueprint.storeAudit.licenseKeys.totalLiveKeys} license keys`
      );
    }

    if (!values['no-write']) {
      const outDir = path.resolve(values['out-dir']);
      summaryLines.push(
        `Wrote: ${path.join(outDir, 'migration-audit.md')} and ${path.join(outDir, 'migration-blueprint.json')}`
      );
    }

    process.stdout.write(`${summaryLines.join('\n')}\n`);
  } catch (err) {
    const safeMsg = redactText(err?.message || 'Audit failed.', {
      knownSecrets: apiKey ? [apiKey] : []
    });
    process.stderr.write(`Error [${err?.code || 'AUDIT_FAILED'}]: ${safeMsg}\n`);
    process.exitCode =
      err?.code === 'INVALID_ARGS' || err?.code === 'INVALID_TARGET' || err?.code === 'INVALID_SCAN_PATH'
        ? 2
        : 1;
  }
}

await main();
