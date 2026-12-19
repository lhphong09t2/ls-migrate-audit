import { scanRepository } from './scanner.mjs';
import { buildMigrationMapping, generateAdapterSkeleton, normalizeTarget, SUPPORTED_TARGETS } from './mapper.mjs';
import { auditLemonSqueezyStore, readApiKeyFromEnvFile } from './store_audit.mjs';
import { assertNoLeaks, redactObject, redactText } from './redact.mjs';

export const HARD_CUTOFF_DATE = '2027-03-31';

export {
  scanRepository,
  buildMigrationMapping,
  generateAdapterSkeleton,
  normalizeTarget,
  SUPPORTED_TARGETS,
  auditLemonSqueezyStore,
  readApiKeyFromEnvFile,
  assertNoLeaks,
  redactObject,
  redactText
};

function daysRemainingUntilCutoff(now = new Date()) {
  const cutoffMs = Date.parse(`${HARD_CUTOFF_DATE}T23:59:59Z`);
  const diffDays = Math.ceil((cutoffMs - now.getTime()) / 86_400_000);
  return Math.max(0, diffDays);
}

/**
 * Run static repo scan + optional read-only store audit + target mapping,
 * returning strictly PII-redacted blueprint JSON and Markdown report strings.
 */
export async function runMigrationAudit(options = {}) {
  const repoPath = options.repoPath || '.';
  const target = normalizeTarget(options.target || 'all');
  const knownSecrets = [];
  if (typeof options.apiKey === 'string' && options.apiKey.trim()) {
    knownSecrets.push(options.apiKey.trim());
  }

  const repoScan = await scanRepository(repoPath, {
    maxDepth: options.maxDepth,
    maxFiles: options.maxFiles,
    maxFileBytes: options.maxFileBytes
  });

  let storeAudit = null;
  if (options.auditStore) {
    storeAudit = await auditLemonSqueezyStore(options.apiKey, {
      timeoutMs: options.timeoutMs,
      maxRetries: options.maxRetries,
      maxPages: options.maxPages,
      fetchImpl: options.fetchImpl,
      sleepImpl: options.sleepImpl
    });
  }

  const hasLicenses =
    repoScan.flags.hasLicenses ||
    Boolean(storeAudit && (storeAudit.licenseKeys.totalLiveKeys > 0 || storeAudit.catalog.licenseEnabledVariants > 0));

  const mapping = buildMigrationMapping({
    target,
    detectedEvents: repoScan.detectedEvents,
    hasLicenses
  });

  const resolvedRecommendation = deriveOverallRecommendation(repoScan, storeAudit);

  const rawBlueprint = {
    schemaVersion: 1,
    tool: 'ls-migrate-audit',
    toolVersion: '0.1.0',
    cutoffDate: HARD_CUTOFF_DATE,
    daysUntilCutoff: daysRemainingUntilCutoff(options.now),
    target,
    generatedAtUtc: new Date().toISOString(),
    piiRedacted: true,
    recommendation: resolvedRecommendation,
    repoScan,
    storeAudit,
    mapping
  };

  const blueprint = redactObject(rawBlueprint, { knownSecrets, repoRoot: repoPath });
  const blueprintJson = `${JSON.stringify(blueprint, null, 2)}\n`;
  const markdown = redactText(renderAuditMarkdown(blueprint), { knownSecrets, repoRoot: repoPath });

  assertNoLeaks(blueprintJson, knownSecrets);
  assertNoLeaks(markdown, knownSecrets);

  return {
    blueprint,
    blueprintJson,
    markdown
  };
}

function deriveOverallRecommendation(repoScan, storeAudit) {
  const reasons = [...(repoScan.tierReasons || [])];
  let tier = repoScan.recommendedTier;

  if (storeAudit) {
    if (storeAudit.licenseKeys.totalLiveKeys > 0 || storeAudit.catalog.licenseEnabledVariants > 0) {
      reasons.push(`Store has ${storeAudit.licenseKeys.totalLiveKeys} live license keys`);
      tier = 'pro-699';
    }
    if (storeAudit.subscriptions.paymentSegmentation.nonCardAtRiskCount > 0) {
      reasons.push(
        `${storeAudit.subscriptions.paymentSegmentation.nonCardAtRiskCount} active PayPal/non-card subscriptions (${storeAudit.subscriptions.paymentSegmentation.nonCardAtRiskPct}%) require pre-cutoff payment re-auth`
      );
      tier = 'pro-699';
    }
    if (storeAudit.affiliates.available && storeAudit.affiliates.total > 0) {
      reasons.push(`${storeAudit.affiliates.total} affiliate partners need export/re-onboarding`);
      tier = 'pro-699';
    }
    if (storeAudit.catalog.productsTotal > 5 && tier === 'starter-299') {
      reasons.push(`${storeAudit.catalog.productsTotal} products exceed 5-product Starter cap`);
      tier = 'pro-699';
    }
    if (tier === 'none-detected' && (storeAudit.catalog.productsTotal > 0 || storeAudit.subscriptions.liveSubscriptionsTotal > 0)) {
      tier = 'starter-299';
    }
  }

  return {
    recommendedTier: tier,
    summaryLabel:
      tier === 'pro-699'
        ? 'Pro Migration + License Keys & PayPal Rescue ($699, 3-5d async PR)'
        : tier === 'starter-299'
          ? 'Starter Migration Sprint ($299, 48-72h async PR)'
          : 'No active Lemon Squeezy integration detected in scanned repo',
    reasons: Array.from(new Set(reasons))
  };
}

function formatCell(val) {
  return String(val ?? '—').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function renderAuditMarkdown(blueprint) {
  const { repoScan, storeAudit, mapping, recommendation } = blueprint;
  const lines = [];

  lines.push('# Lemon Squeezy Migration Audit & Blueprint');
  lines.push('');
  lines.push(`- **Generated (UTC):** ${blueprint.generatedAtUtc}`);
  lines.push(`- **Hard Cutoff:** ${blueprint.cutoffDate} (${blueprint.daysUntilCutoff} days remaining)`);
  lines.push(`- **Target Provider(s):** ${blueprint.target}`);
  lines.push(`- **PII & Secret Redaction:** Enabled (local execution, zero custody)`);
  lines.push(`- **Recommended Async Scope:** ${recommendation.summaryLabel}`);
  if (recommendation.reasons.length > 0) {
    for (const reason of recommendation.reasons) {
      lines.push(`  - ${reason}`);
    }
  }
  lines.push('');

  lines.push('## 1. Static Codebase Scan Summary');
  lines.push('');
  lines.push(`- **Files Scanned:** ${repoScan.filesScanned} (${repoScan.filesMatched} matched${repoScan.truncated ? ', bounded scan limit reached' : ''})`);
  lines.push(`- **Total Findings:** ${repoScan.findings.length}`);
  lines.push(`- **Detected Webhook Events:** ${repoScan.detectedEvents.length > 0 ? repoScan.detectedEvents.map((e) => `\`${e}\``).join(', ') : 'None detected statically'}`);
  lines.push('');

  lines.push('| Category | Matches |');
  lines.push('|---|---:|');
  for (const [cat, count] of Object.entries(repoScan.countsByCategory)) {
    lines.push(`| ${formatCell(cat)} | ${count} |`);
  }
  lines.push('');

  lines.push('### Actionable Migration Checklist');
  lines.push('');
  for (const item of repoScan.checklist) {
    const locs = item.locations.length > 0 ? ` (${item.locations.map((l) => `\`${l}\``).join(', ')})` : '';
    lines.push(`- **[${item.priority}] ${item.title}**${locs} — ${item.detail}`);
  }
  lines.push('');

  if (repoScan.findings.length > 0) {
    lines.push('### Exact `file:line` Integration Inventory');
    lines.push('');
    lines.push('| Location | Category | Severity | Snippet |');
    lines.push('|---|---|---|---|');
    for (const f of repoScan.findings.slice(0, 120)) {
      lines.push(
        `| \`${formatCell(f.file)}:${f.line}\` | ${formatCell(f.category)} | ${formatCell(f.severity)} | \`${formatCell(f.snippet)}\` |`
      );
    }
    if (repoScan.findings.length > 120) {
      lines.push('');
      lines.push(`*Showing first 120 of ${repoScan.findings.length} findings; see \`migration-blueprint.json\` for the complete list.*`);
    }
    lines.push('');
  }

  lines.push('## 2. Read-Only Store Audit (PII-Redacted)');
  lines.push('');
  if (!storeAudit) {
    lines.push('Store API audit was not run (`--audit-store` not passed; `$0` API key static mode). To segment Card vs PayPal churn risk, run locally with `LEMONSQUEEZY_API_KEY` set and `--audit-store`.');
    lines.push('');
  } else {
    const { catalog, subscriptions, licenseKeys, affiliates } = storeAudit;
    lines.push(`- **Stores:** ${storeAudit.stores.total} (Currencies: ${storeAudit.stores.currencies.join(', ') || 'N/A'})`);
    lines.push(`- **Catalog:** ${catalog.productsTotal} products (${catalog.productsPublished} published), ${catalog.variantsTotal} variants (${catalog.subscriptionVariants} subscription, ${catalog.oneTimeVariants} one-time, ${catalog.licenseEnabledVariants} license-enabled, ${catalog.fileDeliveryVariants} file-delivery)`);
    lines.push(`- **Live Subscriptions:** ${subscriptions.liveSubscriptionsTotal} (${subscriptions.testModeExcluded} test-mode excluded)`);
    lines.push(`- **License Keys:** ${licenseKeys.totalLiveKeys} live (${licenseKeys.byStatus.active} active, ${licenseKeys.totalActivationsUsed} activations used)`);
    lines.push(`- **Affiliates:** ${affiliates.available ? `${affiliates.total} total (${affiliates.byStatus.active} active)` : affiliates.note}`);
    lines.push('');
    lines.push('### Active Subscription Payment Segmentation (Churn Risk)');
    lines.push('');
    lines.push('| Segment | Count | Share of Active Cohort | Migration Behavior |');
    lines.push('|---|---:|---:|---|');
    const pm = subscriptions.paymentSegmentation;
    lines.push(`| Card (Visa/MC/Amex/etc.) | ${pm.cardCount} | ${pm.cardPct}% | Standard card token/plan migration path |`);
    lines.push(`| PayPal | ${pm.paypalCount} | ${pm.paypalPct}% | Cannot silently transfer tokens across MoRs — needs pre-cutoff re-checkout |`);
    lines.push(`| Other Non-Card / Wallets | ${pm.otherNonCardCount} | ${pm.otherNonCardPct}% | Requires customer payment-method update before 2027-03-31 |`);
    lines.push(`| Unknown Payment Method | ${pm.unknownPaymentMethodCount} | ${pm.unknownPaymentMethodPct}% | Inspect billing portal records locally |`);
    lines.push('');
  }

  lines.push('## 3. Webhook & SDK Mapping Matrix');
  lines.push('');
  const headerTargets = mapping.targets.map((t) => mapping.capabilitySummary[t].name);
  lines.push(`| Lemon Squeezy Event | Detected | ${headerTargets.map(formatCell).join(' | ')} | Notes |`);
  lines.push(`|---|---:|${mapping.targets.map(() => '---').join('|')}|---|`);
  for (const row of mapping.eventRows) {
    const cells = mapping.targets.map((t) => formatCell(row.targets[t]));
    lines.push(`| \`${row.lsEvent}\` | ${row.detectedInRepo ? 'YES' : '—'} | ${cells.join(' | ')} | ${formatCell(row.migrationNotes)} |`);
  }
  lines.push('');

  lines.push('## 4. Target Adapter Skeleton(s)');
  lines.push('');
  for (const targetName of mapping.targets) {
    lines.push(`### ${mapping.capabilitySummary[targetName].name}`);
    lines.push('');
    lines.push('```js');
    lines.push(mapping.skeletons[targetName]);
    lines.push('```');
    lines.push('');
  }

  lines.push('## 5. Next Async Steps (Zero Key Custody)');
  lines.push('');
  lines.push('1. Review the `file:line` checklist above and verify no secret fields appear anywhere in `migration-audit.md` or `migration-blueprint.json`.');
  lines.push('2. Run dual webhooks in staging before removing Lemon Squeezy `X-Signature` handlers.');
  lines.push('3. If delegating the PR migration sprint asynchronously, attach only `migration-audit.md` (never `.env` or live keys).');
  lines.push('');

  return lines.join('\n');
}
