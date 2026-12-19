import fs from 'node:fs/promises';
import path from 'node:path';
import { anonymizeRef, redactText } from './redact.mjs';

const LS_API_ORIGIN = 'https://api.lemonsqueezy.com';
const LS_API_PREFIX = '/v1/';
const DEFAULT_TIMEOUT_MS = 8000;
const HARD_MAX_TIMEOUT_MS = 10000;
const DEFAULT_MAX_RETRIES = 2;
const HARD_MAX_RETRIES = 3;
const DEFAULT_MAX_PAGES = 25;
const HARD_MAX_PAGES = 100;
const PAGE_SIZE = 100;

const CARD_BRANDS = new Set([
  'visa',
  'mastercard',
  'amex',
  'american_express',
  'discover',
  'jcb',
  'diners',
  'diners_club',
  'unionpay',
  'cartebancaire',
  'maestro'
]);

const NON_CARD_METHODS = new Set([
  'apple_pay',
  'google_pay',
  'cashapp',
  'alipay',
  'ideal',
  'bancontact',
  'klarna',
  'sepa_debit',
  'link',
  'sofort',
  'giropay'
]);

function clampInt(value, fallback, min, max) {
  if (value === undefined || value === null) return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(num)));
}

/**
 * Validate that every outbound HTTP target strictly hits https://api.lemonsqueezy.com/v1/*.
 */
export function validateLemonSqueezyUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    const err = new Error('Invalid Lemon Squeezy API URL.');
    err.code = 'INVALID_API_ENDPOINT';
    throw err;
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.hostname !== 'api.lemonsqueezy.com' ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    !parsed.pathname.startsWith(LS_API_PREFIX)
  ) {
    const err = new Error(`Blocked outbound request outside https://api.lemonsqueezy.com/v1/*: ${parsed.origin}${parsed.pathname}`);
    err.code = 'BLOCKED_EGRESS_HOST';
    throw err;
  }

  return parsed.toString();
}

export function validateApiKey(apiKey) {
  const key = typeof apiKey === 'string' ? apiKey.trim() : '';
  if (
    key.length < 12 ||
    /^(?:your[_-]|replace[_-]|example|test_key|changeme|placeholder)/i.test(key)
  ) {
    const err = new Error('Missing or invalid LEMONSQUEEZY_API_KEY (must be a real local read-only key in env, never placeholder).');
    err.code = 'INVALID_API_KEY';
    throw err;
  }
  return key;
}

/**
 * Read LEMONSQUEEZY_API_KEY (or LS_API_KEY) from a local .env file without transmitting or echoing it.
 */
export async function readApiKeyFromEnvFile(envFilePath) {
  const resolved = path.resolve(envFilePath);
  const stat = await fs.lstat(resolved);
  if (stat.isSymbolicLink() || !stat.isFile() || stat.size > 65536) {
    const err = new Error('Refusing unsafe or oversized env file.');
    err.code = 'INVALID_ENV_FILE';
    throw err;
  }
  const content = await fs.readFile(resolved, 'utf8');
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^(?:export\s+)?(LEMONSQUEEZY_API_KEY|LS_API_KEY)\s*=\s*(.+)$/.exec(line);
    if (!match) continue;
    let value = match[2].trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    return value;
  }
  const err = new Error('LEMONSQUEEZY_API_KEY not found in specified env file.');
  err.code = 'MISSING_ENV_KEY';
  throw err;
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseRetryAfterMs(headerVal) {
  if (!headerVal) return 500;
  const seconds = Number(headerVal);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(2500, Math.max(100, Math.round(seconds * 1000)));
  }
  return 500;
}

async function fetchJsonPage(rawUrl, apiKey, options) {
  const url = validateLemonSqueezyUrl(rawUrl);
  const timeoutMs = clampInt(options.timeoutMs, DEFAULT_TIMEOUT_MS, 500, HARD_MAX_TIMEOUT_MS);
  const maxRetries = clampInt(options.maxRetries, DEFAULT_MAX_RETRIES, 0, HARD_MAX_RETRIES);
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const sleepImpl = options.sleepImpl || defaultSleep;

  if (typeof fetchImpl !== 'function') {
    throw new Error('No fetch implementation available.');
  }

  let lastError;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      const response = await fetchImpl(url, {
        method: 'GET',
        redirect: 'manual',
        headers: {
          Accept: 'application/vnd.api+json',
          Authorization: `Bearer ${apiKey}`,
          'User-Agent': 'ls-migrate-audit/0.1.0 (read-only)'
        },
        signal: AbortSignal.timeout(timeoutMs)
      });

      if (response.status >= 300 && response.status < 400) {
        const err = new Error(`Refused unexpected HTTP ${response.status} redirect from Lemon Squeezy API.`);
        err.code = 'REDIRECT_BLOCKED';
        err.status = response.status;
        throw err;
      }

      if (response.status === 401 || response.status === 403) {
        const err = new Error(`Lemon Squeezy API authorization rejected (HTTP ${response.status}).`);
        err.code = response.status === 401 ? 'API_UNAUTHORIZED' : 'API_FORBIDDEN';
        err.status = response.status;
        throw err;
      }

      if (response.status === 404) {
        const err = new Error('Lemon Squeezy API endpoint returned HTTP 404.');
        err.code = 'API_NOT_FOUND';
        err.status = 404;
        throw err;
      }

      if (response.status === 429 || response.status >= 500) {
        if (attempt < maxRetries) {
          const retryMs = parseRetryAfterMs(response.headers?.get?.('retry-after'));
          await sleepImpl(retryMs);
          continue;
        }
        const err = new Error(`Lemon Squeezy API transient error exhausted retries (HTTP ${response.status}).`);
        err.code = response.status === 429 ? 'API_RATE_LIMITED' : 'API_SERVER_ERROR';
        err.status = response.status;
        throw err;
      }

      if (!response.ok) {
        const err = new Error(`Lemon Squeezy API request failed with HTTP ${response.status}.`);
        err.code = 'API_HTTP_ERROR';
        err.status = response.status;
        throw err;
      }

      const payload = await response.json();
      if (!payload || typeof payload !== 'object' || !Array.isArray(payload.data)) {
        const err = new Error('Unexpected non-JSON:API response shape from Lemon Squeezy API.');
        err.code = 'INVALID_JSONAPI_PAYLOAD';
        throw err;
      }
      return payload;
    } catch (err) {
      const sanitizedMsg = redactText(err?.message || 'Unknown API error', { knownSecrets: [apiKey] });
      const wrapped = new Error(sanitizedMsg);
      wrapped.code = err?.code || 'API_REQUEST_FAILED';
      wrapped.status = err?.status;
      lastError = wrapped;

      const nonRetryable =
        wrapped.code === 'API_UNAUTHORIZED' ||
        wrapped.code === 'API_FORBIDDEN' ||
        wrapped.code === 'API_NOT_FOUND' ||
        wrapped.code === 'REDIRECT_BLOCKED' ||
        wrapped.code === 'BLOCKED_EGRESS_HOST' ||
        wrapped.code === 'INVALID_JSONAPI_PAYLOAD' ||
        wrapped.code === 'API_HTTP_ERROR';

      if (nonRetryable || attempt >= maxRetries) {
        throw wrapped;
      }
      await sleepImpl(300 * (attempt + 1));
    }
  }
  throw lastError;
}

async function fetchBoundedCollection(resourcePath, apiKey, options) {
  const maxPages = clampInt(options.maxPages, DEFAULT_MAX_PAGES, 1, HARD_MAX_PAGES);
  let nextUrl = `${LS_API_ORIGIN}${LS_API_PREFIX}${resourcePath}?page[size]=${PAGE_SIZE}&page[number]=1`;
  const seenUrls = new Set();
  const records = [];
  let pagesFetched = 0;
  let truncated = false;

  while (nextUrl) {
    if (pagesFetched >= maxPages) {
      truncated = true;
      break;
    }
    if (seenUrls.has(nextUrl)) {
      truncated = true;
      break;
    }
    seenUrls.add(nextUrl);

    const payload = await fetchJsonPage(nextUrl, apiKey, options);
    pagesFetched += 1;
    records.push(...payload.data);

    const candidateNext = payload.links?.next;
    if (typeof candidateNext === 'string' && candidateNext.trim() !== '') {
      nextUrl = validateLemonSqueezyUrl(candidateNext);
    } else {
      nextUrl = null;
    }
  }

  return { records, pagesFetched, truncated };
}

export function classifySubscriptionPaymentMethod(attrs = {}) {
  const pm = String(attrs.payment_method || '').trim().toLowerCase();
  const brand = String(attrs.card_brand || '').trim().toLowerCase();

  if (pm === 'paypal' || brand === 'paypal') {
    return 'paypal';
  }
  if (pm && NON_CARD_METHODS.has(pm)) {
    return 'wallet_or_non_card';
  }
  if (brand && NON_CARD_METHODS.has(brand)) {
    return 'wallet_or_non_card';
  }
  if (pm === 'card' || CARD_BRANDS.has(brand) || (attrs.card_last_four && brand !== 'paypal')) {
    return 'card';
  }
  if (pm) {
    return 'wallet_or_non_card';
  }
  return 'unknown';
}

function summarizeStores(records) {
  const currencies = new Set();
  const countries = new Set();
  const storeRefs = [];
  for (const rec of records) {
    const attrs = rec?.attributes || {};
    if (attrs.currency) currencies.add(String(attrs.currency).toUpperCase());
    if (attrs.country) countries.add(String(attrs.country).toUpperCase());
    storeRefs.push({
      storeRef: anonymizeRef('store', rec?.id),
      currency: attrs.currency ? String(attrs.currency).toUpperCase() : null,
      country: attrs.country ? String(attrs.country).toUpperCase() : null,
      plan: attrs.plan ? String(attrs.plan) : null
    });
  }
  return {
    total: records.length,
    currencies: Array.from(currencies).sort(),
    countries: Array.from(countries).sort(),
    stores: storeRefs
  };
}

function summarizeProductsAndVariants(products, variants) {
  let publishedProducts = 0;
  let draftProducts = 0;
  let payWhatYouWantCount = 0;
  for (const p of products) {
    const attrs = p?.attributes || {};
    if (attrs.status === 'published') publishedProducts += 1;
    else draftProducts += 1;
    if (attrs.pay_what_you_want) payWhatYouWantCount += 1;
  }

  let subscriptionVariants = 0;
  let oneTimeVariants = 0;
  let licenseEnabledVariants = 0;
  let fileDeliveryVariants = 0;
  const intervals = {};

  for (const v of variants) {
    const attrs = v?.attributes || {};
    if (attrs.is_subscription) {
      subscriptionVariants += 1;
      const interval = String(attrs.interval || 'unknown');
      intervals[interval] = (intervals[interval] || 0) + 1;
    } else {
      oneTimeVariants += 1;
    }
    if (attrs.is_license_enabled || attrs.has_license_keys) {
      licenseEnabledVariants += 1;
    }
    if (attrs.has_files || (Number(attrs.links_count) || 0) > 0) {
      fileDeliveryVariants += 1;
    }
  }

  return {
    productsTotal: products.length,
    productsPublished: publishedProducts,
    productsDraftOrOther: draftProducts,
    payWhatYouWantProducts: payWhatYouWantCount,
    variantsTotal: variants.length,
    subscriptionVariants,
    oneTimeVariants,
    licenseEnabledVariants,
    fileDeliveryVariants,
    billingIntervals: intervals
  };
}

function summarizeSubscriptions(records) {
  const byStatus = {
    active: 0,
    on_trial: 0,
    paused: 0,
    past_due: 0,
    unpaid: 0,
    cancelled: 0,
    expired: 0,
    other: 0
  };
  let testModeExcluded = 0;

  const activePaymentBreakdown = {
    card: 0,
    paypal: 0,
    wallet_or_non_card: 0,
    unknown: 0
  };

  const activeAtRiskStatuses = new Set(['active', 'on_trial', 'past_due', 'paused']);

  for (const rec of records) {
    const attrs = rec?.attributes || {};
    if (attrs.test_mode === true) {
      testModeExcluded += 1;
      continue;
    }
    const status = String(attrs.status || 'other').toLowerCase();
    if (Object.hasOwn(byStatus, status)) {
      byStatus[status] += 1;
    } else {
      byStatus.other += 1;
    }

    if (activeAtRiskStatuses.has(status)) {
      const bucket = classifySubscriptionPaymentMethod(attrs);
      activePaymentBreakdown[bucket] += 1;
    }
  }

  const liveTotal = records.length - testModeExcluded;
  const activeCohortTotal =
    activePaymentBreakdown.card +
    activePaymentBreakdown.paypal +
    activePaymentBreakdown.wallet_or_non_card +
    activePaymentBreakdown.unknown;

  const nonCardAtRiskCount =
    activePaymentBreakdown.paypal + activePaymentBreakdown.wallet_or_non_card;

  const pct = (part, whole) => (whole > 0 ? Number(((part / whole) * 100).toFixed(1)) : 0);

  return {
    totalScanned: records.length,
    liveSubscriptionsTotal: liveTotal,
    testModeExcluded,
    byStatus,
    activeCohortTotal,
    paymentSegmentation: {
      cardCount: activePaymentBreakdown.card,
      cardPct: pct(activePaymentBreakdown.card, activeCohortTotal),
      paypalCount: activePaymentBreakdown.paypal,
      paypalPct: pct(activePaymentBreakdown.paypal, activeCohortTotal),
      otherNonCardCount: activePaymentBreakdown.wallet_or_non_card,
      otherNonCardPct: pct(activePaymentBreakdown.wallet_or_non_card, activeCohortTotal),
      nonCardAtRiskCount,
      nonCardAtRiskPct: pct(nonCardAtRiskCount, activeCohortTotal),
      unknownPaymentMethodCount: activePaymentBreakdown.unknown,
      unknownPaymentMethodPct: pct(activePaymentBreakdown.unknown, activeCohortTotal)
    }
  };
}

function summarizeLicenseKeys(records) {
  const byStatus = { active: 0, inactive: 0, expired: 0, disabled: 0, other: 0 };
  let totalActivationsUsed = 0;
  let testModeExcluded = 0;

  for (const rec of records) {
    const attrs = rec?.attributes || {};
    if (attrs.test_mode === true) {
      testModeExcluded += 1;
      continue;
    }
    const status = String(attrs.status || 'other').toLowerCase();
    if (Object.hasOwn(byStatus, status)) {
      byStatus[status] += 1;
    } else {
      byStatus.other += 1;
    }
    const instances = Number(attrs.instances_count);
    if (Number.isFinite(instances) && instances > 0) {
      totalActivationsUsed += instances;
    }
  }

  return {
    totalLiveKeys: records.length - testModeExcluded,
    testModeExcluded,
    byStatus,
    totalActivationsUsed
  };
}

function summarizeAffiliates(records, available, note = null) {
  if (!available) {
    return {
      available: false,
      note: note || 'Affiliates endpoint unavailable for this API token.',
      total: 0,
      byStatus: { active: 0, pending: 0, disabled: 0, other: 0 },
      totalUnpaidEarningsCents: 0
    };
  }

  const byStatus = { active: 0, pending: 0, disabled: 0, other: 0 };
  let totalUnpaidEarningsCents = 0;

  for (const rec of records) {
    const attrs = rec?.attributes || {};
    const status = String(attrs.status || 'other').toLowerCase();
    if (Object.hasOwn(byStatus, status)) byStatus[status] += 1;
    else byStatus.other += 1;

    const unpaid = Number(attrs.unpaid_earnings);
    if (Number.isFinite(unpaid) && unpaid > 0) {
      totalUnpaidEarningsCents += Math.round(unpaid);
    }
  }

  return {
    available: true,
    note: null,
    total: records.length,
    byStatus,
    totalUnpaidEarningsCents
  };
}

/**
 * Run a strictly read-only, PII-redacted store audit against https://api.lemonsqueezy.com/v1/*.
 */
export async function auditLemonSqueezyStore(apiKey, options = {}) {
  const validatedKey = validateApiKey(apiKey);
  const fetchOptions = {
    timeoutMs: options.timeoutMs,
    maxRetries: options.maxRetries,
    maxPages: options.maxPages,
    fetchImpl: options.fetchImpl,
    sleepImpl: options.sleepImpl
  };

  const [storesRes, productsRes, variantsRes, subsRes, licensesRes] = await Promise.all([
    fetchBoundedCollection('stores', validatedKey, fetchOptions),
    fetchBoundedCollection('products', validatedKey, fetchOptions),
    fetchBoundedCollection('variants', validatedKey, fetchOptions),
    fetchBoundedCollection('subscriptions', validatedKey, fetchOptions),
    fetchBoundedCollection('license-keys', validatedKey, fetchOptions)
  ]);

  let affiliatesSummary;
  let affiliatesPages = 0;
  let affiliatesTruncated = false;
  try {
    const affRes = await fetchBoundedCollection('affiliates', validatedKey, fetchOptions);
    affiliatesPages = affRes.pagesFetched;
    affiliatesTruncated = affRes.truncated;
    affiliatesSummary = summarizeAffiliates(affRes.records, true);
  } catch (err) {
    if (err?.code === 'API_FORBIDDEN' || err?.code === 'API_NOT_FOUND') {
      affiliatesSummary = summarizeAffiliates([], false, `Affiliates endpoint skipped (${err.code}).`);
    } else {
      throw err;
    }
  }

  return {
    auditedAtUtc: new Date().toISOString(),
    readOnlyOrigin: LS_API_ORIGIN,
    piiRedacted: true,
    pagination: {
      storesPages: storesRes.pagesFetched,
      productsPages: productsRes.pagesFetched,
      variantsPages: variantsRes.pagesFetched,
      subscriptionsPages: subsRes.pagesFetched,
      licenseKeysPages: licensesRes.pagesFetched,
      affiliatesPages,
      anyTruncated:
        storesRes.truncated ||
        productsRes.truncated ||
        variantsRes.truncated ||
        subsRes.truncated ||
        licensesRes.truncated ||
        affiliatesTruncated
    },
    stores: summarizeStores(storesRes.records),
    catalog: summarizeProductsAndVariants(productsRes.records, variantsRes.records),
    subscriptions: summarizeSubscriptions(subsRes.records),
    licenseKeys: summarizeLicenseKeys(licensesRes.records),
    affiliates: affiliatesSummary
  };
}
