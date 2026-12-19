import fs from 'node:fs/promises';
import path from 'node:path';
import { redactText } from './redact.mjs';

const DEFAULT_MAX_DEPTH = 12;
const HARD_MAX_DEPTH = 20;
const DEFAULT_MAX_FILES = 5000;
const HARD_MAX_FILES = 20000;
const DEFAULT_MAX_FILE_BYTES = 1024 * 1024; // 1 MiB

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.vercel',
  '.cache',
  '.scratch',
  'dist',
  'build',
  'out',
  'coverage',
  'vendor',
  'target',
  '__pycache__',
  '.venv',
  'venv'
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.mts',
  '.cts',
  '.py',
  '.rb',
  '.go',
  '.php',
  '.java',
  '.kt',
  '.cs',
  '.rs',
  '.json',
  '.yml',
  '.yaml',
  '.toml',
  '.html',
  '.htm',
  '.md',
  '.mdx',
  '.astro',
  '.svelte',
  '.vue'
]);

const ENV_TEMPLATE_BASENAMES = new Set([
  '.env.example',
  '.env.sample',
  '.env.template',
  'env.example',
  'env.sample'
]);

const LS_EVENTS = [
  'order_created',
  'order_refunded',
  'subscription_created',
  'subscription_updated',
  'subscription_resumed',
  'subscription_cancelled',
  'subscription_expired',
  'subscription_paused',
  'subscription_unpaused',
  'subscription_payment_success',
  'subscription_payment_failed',
  'subscription_payment_recovered',
  'subscription_payment_refunded',
  'subscription_plan_changed',
  'license_key_created',
  'license_key_updated',
  'affiliate_activated'
];

const LS_EVENT_RE = new RegExp(`['"\`](${LS_EVENTS.join('|')})['"\`]`, 'g');

const RULES = [
  {
    id: 'ls-license-endpoint',
    category: 'license_api',
    severity: 'high',
    regex: /(?:https?:\/\/api\.lemonsqueezy\.com)?\/v1\/licenses\/(?:validate|activate|deactivate)\b|\b(?:validateLicense|activateLicense|deactivateLicense)\b/,
    action: 'Map license endpoint to Polar customer-portal license-keys API, Creem licenses API, or custom Paddle license service.'
  },
  {
    id: 'ls-rest-api',
    category: 'api_endpoint',
    severity: 'high',
    regex: /https?:\/\/api\.lemonsqueezy\.com\/v1\/[a-z0-9/_-]*|@lemonsqueezy\/lemonsqueezy\.js|\blemonSqueezySetup\b|application\/vnd\.api\+json/i,
    action: 'Replace Lemon Squeezy JSON:API client calls with target billing SDK (@polar-sh/sdk, @paddle/paddle-node-sdk, or Creem REST).'
  },
  {
    id: 'ls-webhook-signature',
    category: 'webhook_signature',
    severity: 'high',
    regex: /['"`]x-signature['"`]|\bLEMONSQUEEZY_WEBHOOK_SECRET\b|\bmeta\.event_name\b|\bevent_name\b\s*===|\bcustom_data\b/,
    action: 'Replace X-Signature raw HMAC-SHA256 verification with Standard Webhooks (Polar), Paddle-Signature ts;h1, or creem-signature.'
  },
  {
    id: 'ls-checkout-embed',
    category: 'checkout_embed',
    severity: 'medium',
    regex: /[a-z0-9-]+\.lemonsqueezy\.com\/(?:checkout|buy)\/|app\.lemonsqueezy\.com\/js\/lemon\.js|\bcreateLemonSqueezy\b|\bLemonSqueezy\.(?:Url|Setup|Affiliate)\b|\blemonsqueezy-button\b/,
    action: 'Swap Lemon.js overlay / buy links for target hosted checkout URL or embedded checkout session.'
  },
  {
    id: 'ls-variant-id',
    category: 'variant_id',
    severity: 'medium',
    regex: /\b(?:variant_id|variantId|first_order_item|first_subscription_item|update_payment_method|customer_portal)\b/,
    action: 'Re-map Lemon Squeezy variant_id / relationship attributes to target price_id / product_id and customer portal URLs.'
  },
  {
    id: 'ls-exposed-client-secret',
    category: 'env_config',
    severity: 'critical',
    regex: /\b(?:NEXT_PUBLIC|VITE|PUBLIC)_LEMONSQUEEZY_(?:API_KEY|WEBHOOK_SECRET)\b/,
    action: 'CRITICAL: Remove client-exposed public env var prefix from secret key and rotate key immediately.'
  },
  {
    id: 'ls-env-var',
    category: 'env_config',
    severity: 'low',
    regex: /\bLEMONSQUEEZY_(?:API_KEY|STORE_ID|PRODUCT_ID|VARIANT_ID)\b/,
    action: 'Replace Lemon Squeezy environment variable with target billing credentials in staging/production.'
  }
];

function isScannableFile(fileName) {
  const base = path.basename(fileName);
  if (base.startsWith('.env') && !ENV_TEMPLATE_BASENAMES.has(base)) {
    return false; // Never read live .env files during static codebase scan
  }
  if (ENV_TEMPLATE_BASENAMES.has(base)) return true;
  const ext = path.extname(base).toLowerCase();
  return SCANNABLE_EXTENSIONS.has(ext);
}

function clampInt(value, fallback, min, max) {
  if (value === undefined || value === null) return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(num)));
}

function isContainedPath(rootResolved, candidateResolved) {
  const rel = path.relative(rootResolved, candidateResolved);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function toPosixRelative(rootResolved, filePath) {
  return path.relative(rootResolved, filePath).split(path.sep).join('/');
}

/**
 * Scan a codebase directory statically ($0 API key) for Lemon Squeezy integration points.
 */
export async function scanRepository(repoPath, options = {}) {
  const rootResolved = path.resolve(repoPath || '.');
  const rootStat = await fs.lstat(rootResolved);
  if (!rootStat.isDirectory()) {
    const err = new Error(`Target scan path is not a directory: ${rootResolved}`);
    err.code = 'INVALID_SCAN_PATH';
    throw err;
  }

  const maxDepth = clampInt(options.maxDepth, DEFAULT_MAX_DEPTH, 1, HARD_MAX_DEPTH);
  const maxFiles = clampInt(options.maxFiles, DEFAULT_MAX_FILES, 1, HARD_MAX_FILES);
  const maxFileBytes = clampInt(options.maxFileBytes, DEFAULT_MAX_FILE_BYTES, 1024, 5 * 1024 * 1024);

  const findings = [];
  const detectedEventsSet = new Set();
  const matchedFiles = new Set();
  let filesScanned = 0;
  let skippedLargeFiles = 0;
  let truncated = false;

  const queue = [{ dir: rootResolved, depth: 0 }];

  while (queue.length > 0) {
    if (filesScanned >= maxFiles) {
      truncated = true;
      break;
    }

    const current = queue.shift();
    if (current.depth > maxDepth) {
      truncated = true;
      continue;
    }

    let entries;
    try {
      entries = await fs.readdir(current.dir, { withFileTypes: true });
    } catch {
      continue;
    }

    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (filesScanned >= maxFiles) {
        truncated = true;
        break;
      }
      if (entry.isSymbolicLink()) continue;

      const fullPath = path.join(current.dir, entry.name);
      if (!isContainedPath(rootResolved, fullPath)) continue;

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        if (current.depth + 1 <= maxDepth) {
          queue.push({ dir: fullPath, depth: current.depth + 1 });
        } else {
          truncated = true;
        }
        continue;
      }

      if (!entry.isFile() || !isScannableFile(entry.name)) continue;

      let stat;
      try {
        stat = await fs.lstat(fullPath);
      } catch {
        continue;
      }
      if (stat.isSymbolicLink() || !stat.isFile()) continue;
      if (stat.size > maxFileBytes) {
        skippedLargeFiles += 1;
        continue;
      }

      let content;
      try {
        content = await fs.readFile(fullPath, 'utf8');
      } catch {
        continue;
      }
      if (content.includes('\u0000')) continue; // Skip binary-like content

      filesScanned += 1;
      const relPath = toPosixRelative(rootResolved, fullPath);
      const lines = content.split(/\r?\n/);

      for (let idx = 0; idx < lines.length; idx += 1) {
        const lineText = lines[idx];
        const lineNo = idx + 1;

        for (const rule of RULES) {
          const match = rule.regex.exec(lineText);
          if (match) {
            matchedFiles.add(relPath);
            const rawSnippet = lineText.trim().slice(0, 160);
            findings.push({
              file: relPath,
              line: lineNo,
              column: match.index + 1,
              patternId: rule.id,
              category: rule.category,
              severity: rule.severity,
              snippet: redactText(rawSnippet, { repoRoot: rootResolved }),
              action: rule.action
            });
          }
        }

        LS_EVENT_RE.lastIndex = 0;
        const eventsOnLine = new Set();
        let evtMatch;
        while ((evtMatch = LS_EVENT_RE.exec(lineText)) !== null) {
          const eventName = evtMatch[1];
          detectedEventsSet.add(eventName);
          matchedFiles.add(relPath);
          if (!eventsOnLine.has(eventName)) {
            eventsOnLine.add(eventName);
            findings.push({
              file: relPath,
              line: lineNo,
              column: evtMatch.index + 1,
              patternId: 'ls-webhook-event',
              category: 'webhook_event',
              severity: 'medium',
              eventName,
              snippet: redactText(lineText.trim().slice(0, 160), { repoRoot: rootResolved }),
              action: `Map Lemon Squeezy webhook event "${eventName}" to target provider equivalent.`
            });
          }
        }
        LS_EVENT_RE.lastIndex = 0;
      }
    }
  }

  const countsByCategory = {
    api_endpoint: 0,
    license_api: 0,
    webhook_signature: 0,
    webhook_event: 0,
    checkout_embed: 0,
    variant_id: 0,
    env_config: 0
  };
  for (const item of findings) {
    countsByCategory[item.category] = (countsByCategory[item.category] || 0) + 1;
  }

  const detectedEvents = Array.from(detectedEventsSet).sort();
  const hasLicenses =
    countsByCategory.license_api > 0 ||
    detectedEvents.some((e) => e.startsWith('license_key'));
  const hasSubscriptions =
    detectedEvents.some((e) => e.startsWith('subscription_')) ||
    findings.some((f) => /subscription/i.test(f.snippet));
  const hasAffiliates =
    detectedEvents.includes('affiliate_activated') ||
    findings.some((f) => /affiliate/i.test(f.snippet));
  const hasWebhooks = countsByCategory.webhook_signature > 0 || countsByCategory.webhook_event > 0;
  const hasCheckoutEmbeds = countsByCategory.checkout_embed > 0;
  const hasVariantIds = countsByCategory.variant_id > 0;

  const tierReasons = [];
  if (hasLicenses) tierReasons.push('License key validate/activate/deactivate middleware detected');
  if (hasAffiliates) tierReasons.push('Affiliate event or tracking detected');
  if (hasSubscriptions && detectedEvents.length >= 4) {
    tierReasons.push(`Full subscription lifecycle detected (${detectedEvents.length} distinct webhook events)`);
  }
  if (matchedFiles.size >= 8) {
    tierReasons.push(`Broad integration footprint (${matchedFiles.size} files)`);
  }

  let recommendedTier = 'none-detected';
  if (findings.length > 0) {
    recommendedTier =
      hasLicenses || hasAffiliates || detectedEvents.length >= 4 || matchedFiles.size >= 8
        ? 'pro-699'
        : 'starter-299';
  }

  const checklist = buildChecklist(findings, {
    hasLicenses,
    hasSubscriptions,
    hasWebhooks,
    hasCheckoutEmbeds,
    hasVariantIds,
    hasAffiliates
  });

  return {
    scannedAtUtc: new Date().toISOString(),
    filesScanned,
    filesMatched: matchedFiles.size,
    skippedLargeFiles,
    truncated,
    countsByCategory,
    detectedEvents,
    flags: {
      hasLicenses,
      hasSubscriptions,
      hasWebhooks,
      hasCheckoutEmbeds,
      hasVariantIds,
      hasAffiliates
    },
    recommendedTier,
    tierReasons,
    checklist,
    findings
  };
}

function buildChecklist(findings, flags) {
  if (findings.length === 0) {
    return [
      {
        priority: 'info',
        title: 'No Lemon Squeezy markers detected in scanned source files',
        locations: [],
        detail: 'If billing lives in a separate backend or dashboard-only Lemon.js links, scan that repo or pass --audit-store with a local LEMONSQUEEZY_API_KEY.'
      }
    ];
  }

  const byCategory = (cat) =>
    findings
      .filter((f) => f.category === cat)
      .slice(0, 12)
      .map((f) => `${f.file}:${f.line}`);

  const items = [];

  if (flags.hasWebhooks) {
    items.push({
      priority: 'P0',
      title: 'Rewrite webhook signature verification & event handlers',
      locations: Array.from(new Set([...byCategory('webhook_signature'), ...byCategory('webhook_event')])).slice(0, 12),
      detail: 'Replace X-Signature raw HMAC verification and event_name branching with idempotent target handlers.'
    });
  }

  if (flags.hasLicenses) {
    items.push({
      priority: 'P0',
      title: 'Migrate /v1/licenses/{validate,activate,deactivate} middleware',
      locations: Array.from(new Set(byCategory('license_api'))),
      detail: 'Point license verification to Polar Benefits Engine, Creem Licenses API, or custom Paddle license middleware.'
    });
  }

  if (findings.some((f) => f.category === 'api_endpoint')) {
    items.push({
      priority: 'P1',
      title: 'Replace Lemon Squeezy JSON:API client & endpoints',
      locations: Array.from(new Set(byCategory('api_endpoint'))),
      detail: 'Swap @lemonsqueezy/lemonsqueezy.js and api.lemonsqueezy.com/v1 calls for target SDK.'
    });
  }

  if (flags.hasVariantIds || flags.hasCheckoutEmbeds) {
    items.push({
      priority: 'P1',
      title: 'Remap variant_id references & checkout embeds',
      locations: Array.from(new Set([...byCategory('variant_id'), ...byCategory('checkout_embed')])).slice(0, 12),
      detail: 'Replace LS variant_id config and lemon.js / /buy/ links with target price/product IDs and checkout sessions.'
    });
  }

  if (findings.some((f) => f.severity === 'critical')) {
    items.push({
      priority: 'P0-SECURITY',
      title: 'Remove client-side exposed Lemon Squeezy secret env var',
      locations: Array.from(new Set(findings.filter((f) => f.severity === 'critical').map((f) => `${f.file}:${f.line}`))),
      detail: 'Never expose billing API keys or webhook secrets in NEXT_PUBLIC_/VITE_ client bundles; rotate affected credentials.'
    });
  }

  if (flags.hasSubscriptions) {
    items.push({
      priority: 'P1',
      title: 'Audit Card vs PayPal / Non-Card subscriber churn window before 2027-03-31',
      locations: [],
      detail: 'Non-card subscriptions (PayPal, Cash App) cannot silently migrate tokens across MoRs. Run --audit-store locally and launch pre-cutoff re-auth emails.'
    });
  }

  if (flags.hasAffiliates) {
    items.push({
      priority: 'P2',
      title: 'Plan affiliate referral & payout cutover',
      locations: [],
      detail: 'Export active affiliate balances separately; onboard partners onto target affiliate links before 2027-03-31.'
    });
  }

  return items;
}
