export const SUPPORTED_TARGETS = ['polar', 'paddle', 'creem'];

export const EVENT_MAPPING_MATRIX = [
  {
    lsEvent: 'order_created',
    category: 'orders',
    polar: 'order.created',
    paddle: 'transaction.completed',
    creem: 'checkout.completed',
    migrationNotes: 'Trigger one-time fulfillment / invoice ledger once; enforce idempotency key on event ID.'
  },
  {
    lsEvent: 'order_refunded',
    category: 'orders',
    polar: 'order.refunded',
    paddle: 'adjustment.created (action=refund)',
    creem: 'refund.created',
    migrationNotes: 'Revoke one-time entitlements or flag chargeback/refund state.'
  },
  {
    lsEvent: 'subscription_created',
    category: 'subscriptions',
    polar: 'subscription.created',
    paddle: 'subscription.created',
    creem: 'subscription.active',
    migrationNotes: 'Map customer reference & internal userId via custom checkout metadata.'
  },
  {
    lsEvent: 'subscription_updated',
    category: 'subscriptions',
    polar: 'subscription.updated',
    paddle: 'subscription.updated',
    creem: 'subscription.update',
    migrationNotes: 'Sync status, current_period_end, and plan/price identifier updates.'
  },
  {
    lsEvent: 'subscription_resumed',
    category: 'subscriptions',
    polar: 'subscription.uncanceled',
    paddle: 'subscription.resumed',
    creem: 'subscription.active',
    migrationNotes: 'Clear pending cancel_at_period_end flags and restore active entitlement.'
  },
  {
    lsEvent: 'subscription_cancelled',
    category: 'subscriptions',
    polar: 'subscription.canceled',
    paddle: 'subscription.canceled',
    creem: 'subscription.canceled',
    migrationNotes: 'Preserve access until period end if cancel_at_period_end=true; revoke only on period expiry.'
  },
  {
    lsEvent: 'subscription_expired',
    category: 'subscriptions',
    polar: 'subscription.revoked',
    paddle: 'subscription.canceled (effective_from=immediately)',
    creem: 'subscription.expired',
    migrationNotes: 'Deactivate paid seats/entitlements and disable linked license keys.'
  },
  {
    lsEvent: 'subscription_paused',
    category: 'subscriptions',
    polar: 'Custom grace/cancel_at_period_end state (no native pause)',
    paddle: 'subscription.paused',
    creem: 'subscription.paused',
    migrationNotes: 'Polar lacks 1:1 native pause; model pause in app DB or cancel-at-period-end + resume checkout.'
  },
  {
    lsEvent: 'subscription_unpaused',
    category: 'subscriptions',
    polar: 'subscription.active / new checkout',
    paddle: 'subscription.resumed',
    creem: 'subscription.active',
    migrationNotes: 'Re-enable recurring access upon billing reactivation.'
  },
  {
    lsEvent: 'subscription_payment_success',
    category: 'billing',
    polar: 'order.paid',
    paddle: 'transaction.completed (origin=subscription_recurring)',
    creem: 'subscription.paid',
    migrationNotes: 'Extend renewal window; prefer order.paid / transaction.completed for ledger receipts.'
  },
  {
    lsEvent: 'subscription_payment_failed',
    category: 'billing',
    polar: 'subscription.past_due',
    paddle: 'transaction.payment_failed',
    creem: 'subscription.past_due',
    migrationNotes: 'Enter dunning grace period and prompt self-serve payment-method update.'
  },
  {
    lsEvent: 'subscription_payment_recovered',
    category: 'billing',
    polar: 'subscription.active',
    paddle: 'subscription.activated',
    creem: 'subscription.active',
    migrationNotes: 'Clear past_due banner and restore full active entitlement.'
  },
  {
    lsEvent: 'subscription_payment_refunded',
    category: 'billing',
    polar: 'refund.created',
    paddle: 'adjustment.created (action=refund)',
    creem: 'refund.created',
    migrationNotes: 'Reconcile MRR/refund ledger without unintentionally nuking prior periods unless full revocation.'
  },
  {
    lsEvent: 'subscription_plan_changed',
    category: 'subscriptions',
    polar: 'subscription.updated',
    paddle: 'subscription.updated',
    creem: 'subscription.update',
    migrationNotes: 'Replace Lemon Squeezy variant_id checks with target product/price IDs.'
  },
  {
    lsEvent: 'license_key_created',
    category: 'licenses',
    polar: 'benefit_grant.created (License Keys benefit)',
    paddle: 'No native license keys -> provision via transaction.completed + custom/Keygen DB',
    creem: 'Generated via product license feature on checkout.completed',
    migrationNotes: 'Polar Benefits Engine and Creem provide native keys; Paddle requires external license middleware.'
  },
  {
    lsEvent: 'license_key_updated',
    category: 'licenses',
    polar: 'benefit_grant.updated / benefit_grant.revoked',
    paddle: 'Custom sync on subscription.canceled / adjustment.created',
    creem: 'Update/revoke via Creem Licenses API or subscription.expired handler',
    migrationNotes: 'Ensure deactivated/refunded orders immediately invalidate activation checks.'
  },
  {
    lsEvent: 'affiliate_activated',
    category: 'affiliates',
    polar: 'No 1:1 LS affiliate transfer -> re-onboard via Partner / Rewardful / TolT',
    paddle: 'External affiliate platform (PartnerStack / Rewardful / FirstPromoter)',
    creem: 'Creem Affiliates (manual partner link migration)',
    migrationNotes: 'Affiliate balances & referral links do not silently migrate across MoRs.'
  }
];

export const TARGET_CAPABILITY_MATRIX = {
  polar: {
    name: 'Polar (polar.sh)',
    sdkPackage: '@polar-sh/sdk',
    apiStyle: 'REST JSON + OpenAPI typed SDK (product_id / price_id)',
    webhookSignature: 'Standard Webhooks (webhook-id, webhook-timestamp, webhook-signature; HMAC-SHA256 base64 v1)',
    licenseKeys: 'Native via Benefits Engine (/v1/customer-portal/license-keys/{validate,activate,deactivate})',
    paypalSupport: 'Card / Stripe Express rails (PayPal subscriptions require customer re-checkout rescue flow)',
    affiliates: 'External / custom coupon or referral integration required'
  },
  paddle: {
    name: 'Paddle Billing',
    sdkPackage: '@paddle/paddle-node-sdk',
    apiStyle: 'REST JSON v1 (price_id / transactions / subscriptions)',
    webhookSignature: 'Paddle-Signature (ts=<unix>;h1=<hmac-sha256-hex> over `${ts}:${rawBody}`)',
    licenseKeys: 'No native generator -> build signed JWT/DB table or integrate Keygen.sh',
    paypalSupport: 'Supports PayPal as a payment method for new checkouts; existing LS PayPal tokens still require re-auth',
    affiliates: 'External affiliate tooling (Rewardful / FirstPromoter / PartnerStack)'
  },
  creem: {
    name: 'Creem (creem.io)',
    sdkPackage: 'creem REST API (fetch) / SDK',
    apiStyle: 'REST JSON (product_id / checkouts / licenses)',
    webhookSignature: 'creem-signature (HMAC-SHA256 hex over raw body)',
    licenseKeys: 'Native License Keys API (/v1/licenses/{validate,activate,deactivate})',
    paypalSupport: 'Non-card LS subscribers require pre-cutoff payment-method switch / re-checkout',
    affiliates: 'Built-in affiliate program (manual partner migration required)'
  }
};

export function normalizeTarget(rawTarget) {
  const value = String(rawTarget || 'all').trim().toLowerCase();
  if (value === 'all') return 'all';
  if (SUPPORTED_TARGETS.includes(value)) return value;
  const err = new Error(`Unsupported migration target "${rawTarget}". Expected one of: polar, paddle, creem, all.`);
  err.code = 'INVALID_TARGET';
  throw err;
}

export function buildMigrationMapping({ target = 'all', detectedEvents = [], hasLicenses = false } = {}) {
  const normalized = normalizeTarget(target);
  const targets = normalized === 'all' ? SUPPORTED_TARGETS : [normalized];
  const detectedSet = new Set(detectedEvents);

  const eventRows = EVENT_MAPPING_MATRIX.map((row) => ({
    lsEvent: row.lsEvent,
    category: row.category,
    detectedInRepo: detectedSet.has(row.lsEvent),
    targets: Object.fromEntries(targets.map((t) => [t, row[t]])),
    migrationNotes: row.migrationNotes
  }));

  const capabilitySummary = Object.fromEntries(targets.map((t) => [t, TARGET_CAPABILITY_MATRIX[t]]));

  const licenseMapping = hasLicenses
    ? {
        detected: true,
        sourceEndpoints: [
          'POST https://api.lemonsqueezy.com/v1/licenses/validate',
          'POST https://api.lemonsqueezy.com/v1/licenses/activate',
          'POST https://api.lemonsqueezy.com/v1/licenses/deactivate'
        ],
        targetEndpoints: {
          polar: [
            'POST https://api.polar.sh/v1/customer-portal/license-keys/validate',
            'POST https://api.polar.sh/v1/customer-portal/license-keys/activate',
            'POST https://api.polar.sh/v1/customer-portal/license-keys/deactivate'
          ],
          paddle: [
            'Custom middleware required (generate key on transaction.completed, revoke on subscription.canceled/refund)'
          ],
          creem: [
            'POST https://api.creem.io/v1/licenses/validate',
            'POST https://api.creem.io/v1/licenses/activate',
            'POST https://api.creem.io/v1/licenses/deactivate'
          ]
        }
      }
    : { detected: false, targetEndpoints: {} };

  const skeletons = Object.fromEntries(
    targets.map((t) => [t, generateAdapterSkeleton(t, { detectedEvents, hasLicenses })])
  );

  return {
    target: normalized,
    targets,
    capabilitySummary,
    eventRows,
    licenseMapping,
    skeletons
  };
}

function buildSwitchCases(detectedEvents, fallbackEvents, target) {
  const events = detectedEvents.length > 0 ? detectedEvents : fallbackEvents;
  const rowsByLs = new Map(EVENT_MAPPING_MATRIX.map((r) => [r.lsEvent, r]));
  const seenTargetEvents = new Set();
  const cases = [];
  const notes = [];

  for (const lsEvt of events) {
    const row = rowsByLs.get(lsEvt);
    const mapped = row ? row[target] : lsEvt;
    const primaryToken = mapped.split(' ')[0].replace(/[^a-zA-Z0-9._-]/g, '');
    if (!primaryToken || !primaryToken.includes('.')) {
      notes.push(`  // Note for LS "${lsEvt}": ${mapped}`);
      continue;
    }
    if (seenTargetEvents.has(primaryToken)) continue;
    seenTargetEvents.add(primaryToken);
    cases.push(`    case '${primaryToken}': // from LS "${lsEvt}"\n      // TODO: apply idempotent entitlement sync\n      break;`);
  }

  cases.push(`    default:\n      break;`);
  return (notes.length > 0 ? `${notes.join('\n')}\n` : '') + cases.join('\n');
}

export function generateAdapterSkeleton(target, options = {}) {
  const normalized = normalizeTarget(target);
  if (normalized === 'all') {
    return SUPPORTED_TARGETS.map((t) => generateAdapterSkeleton(t, options)).join('\n\n');
  }
  const detectedEvents = Array.isArray(options.detectedEvents) ? options.detectedEvents : [];
  const hasLicenses = Boolean(options.hasLicenses);
  const defaultEvents = ['order_created', 'subscription_created', 'subscription_cancelled', 'subscription_payment_failed'];

  if (normalized === 'polar') {
    const cases = buildSwitchCases(detectedEvents, defaultEvents, 'polar');
    const licenseHelper = hasLicenses
      ? `
export async function validatePolarLicense({ key, organizationId, activationId }) {
  const res = await fetch('https://api.polar.sh/v1/customer-portal/license-keys/validate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ key, organization_id: organizationId, activation_id: activationId }),
    signal: AbortSignal.timeout(8000)
  });
  if (!res.ok) throw new Error(\`Polar license validation failed: HTTP \${res.status}\`);
  return res.json();
}`
      : '';

    return `// Polar Webhook Adapter Skeleton (Zero-Dep Node ESM — Standard Webhooks HMAC-SHA256)
import crypto from 'node:crypto';

export function verifyPolarWebhook(rawBody, headers, secret = process.env.POLAR_WEBHOOK_SECRET) {
  if (!secret) throw new Error('Missing POLAR_WEBHOOK_SECRET');
  const id = headers['webhook-id'];
  const ts = headers['webhook-timestamp'];
  const sigHeader = headers['webhook-signature'] || '';
  if (!id || !ts || !sigHeader) return false;

  const tsNum = Number(ts);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > 300) {
    return false; // Replay window exceeded (5 min)
  }

  const keyBytes = secret.startsWith('whsec_') ? Buffer.from(secret.slice(6), 'base64') : Buffer.from(secret, 'utf8');
  const expected = crypto.createHmac('sha256', keyBytes).update(\`\${id}.\${ts}.\${rawBody}\`).digest();

  return sigHeader.split(' ').some((part) => {
    const [ver, b64] = part.split(',');
    if (ver !== 'v1' || !b64) return false;
    const candidate = Buffer.from(b64, 'base64');
    return candidate.length === expected.length && crypto.timingSafeEqual(candidate, expected);
  });
}

export async function handlePolarWebhook(rawBody, headers, processedEventIds) {
  if (!verifyPolarWebhook(rawBody, headers)) {
    return { status: 401, body: { error: 'Invalid webhook signature' } };
  }
  const eventId = headers['webhook-id'];
  if (processedEventIds.has(eventId)) return { status: 200, body: { duplicate: true } };

  const event = JSON.parse(rawBody);
  switch (event.type) {
${cases}
  }
  processedEventIds.add(eventId);
  return { status: 200, body: { ok: true } };
}${licenseHelper}`;
  }

  if (normalized === 'paddle') {
    const cases = buildSwitchCases(detectedEvents, defaultEvents, 'paddle');
    const licenseHelper = hasLicenses
      ? `
// Note: Paddle Billing does not generate license keys natively.
// Issue signed tokens or call your custom/Keygen license store on transaction.completed.`
      : '';

    return `// Paddle Billing Webhook Adapter Skeleton (Zero-Dep Node ESM — Paddle-Signature ts;h1)
import crypto from 'node:crypto';

export function verifyPaddleWebhook(rawBody, signatureHeader, secret = process.env.PADDLE_WEBHOOK_SECRET) {
  if (!secret || !signatureHeader) return false;
  const parts = Object.fromEntries(
    String(signatureHeader).split(';').map((pair) => pair.trim().split('=')).filter((p) => p.length === 2)
  );
  const ts = Number(parts.ts);
  if (!Number.isFinite(ts) || !parts.h1) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > 300) return false;

  const expected = crypto.createHmac('sha256', secret).update(\`\${ts}:\${rawBody}\`).digest('hex');
  const a = Buffer.from(parts.h1, 'hex');
  const b = Buffer.from(expected, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function handlePaddleWebhook(rawBody, headers, processedEventIds) {
  if (!verifyPaddleWebhook(rawBody, headers['paddle-signature'])) {
    return { status: 401, body: { error: 'Invalid Paddle signature' } };
  }
  const event = JSON.parse(rawBody);
  if (processedEventIds.has(event.event_id)) return { status: 200, body: { duplicate: true } };

  switch (event.event_type) {
${cases}
  }
  processedEventIds.add(event.event_id);
  return { status: 200, body: { ok: true } };
}${licenseHelper}`;
  }

  // creem
  const cases = buildSwitchCases(detectedEvents, defaultEvents, 'creem');
  const licenseHelper = hasLicenses
    ? `
export async function validateCreemLicense({ key, instanceName }) {
  const apiKey = process.env.CREEM_API_KEY;
  if (!apiKey) throw new Error('Missing CREEM_API_KEY');
  const res = await fetch('https://api.creem.io/v1/licenses/validate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-api-key': apiKey },
    body: JSON.stringify({ key, instance_name: instanceName }),
    signal: AbortSignal.timeout(8000)
  });
  if (!res.ok) throw new Error(\`Creem license validation failed: HTTP \${res.status}\`);
  return res.json();
}`
    : '';

  return `// Creem Webhook Adapter Skeleton (Zero-Dep Node ESM — creem-signature HMAC-SHA256)
import crypto from 'node:crypto';

export function verifyCreemWebhook(rawBody, signatureHeader, secret = process.env.CREEM_WEBHOOK_SECRET) {
  if (!secret || !signatureHeader) return false;
  const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
  const a = Buffer.from(String(signatureHeader).trim(), 'hex');
  const b = Buffer.from(expected, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export async function handleCreemWebhook(rawBody, headers, processedEventIds) {
  if (!verifyCreemWebhook(rawBody, headers['creem-signature'])) {
    return { status: 401, body: { error: 'Invalid Creem signature' } };
  }
  const event = JSON.parse(rawBody);
  const eventId = event.id || event.event_id;
  if (eventId && processedEventIds.has(eventId)) return { status: 200, body: { duplicate: true } };

  switch (event.eventType || event.type) {
${cases}
  }
  if (eventId) processedEventIds.add(eventId);
  return { status: 200, body: { ok: true } };
}${licenseHelper}`;
}
