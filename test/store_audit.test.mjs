import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditLemonSqueezyStore,
  classifySubscriptionPaymentMethod,
  validateApiKey,
  validateLemonSqueezyUrl
} from '../src/store_audit.mjs';
import { assertNoLeaks } from '../src/redact.mjs';

function jsonResponse(body, status = 200, headers = {}) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: {
      get: (name) => headers[name.toLowerCase()] ?? null
    },
    async json() {
      return body;
    }
  };
}

test('validateLemonSqueezyUrl permits only https://api.lemonsqueezy.com/v1/*', () => {
  assert.equal(
    validateLemonSqueezyUrl('https://api.lemonsqueezy.com/v1/subscriptions?page[number]=1'),
    'https://api.lemonsqueezy.com/v1/subscriptions?page[number]=1'
  );
  assert.throws(() => validateLemonSqueezyUrl('http://api.lemonsqueezy.com/v1/stores'), /Blocked outbound/);
  assert.throws(() => validateLemonSqueezyUrl('https://evil.example.com/v1/stores'), /Blocked outbound/);
  assert.throws(() => validateLemonSqueezyUrl('https://api.lemonsqueezy.com/v2/stores'), /Blocked outbound/);
  assert.throws(() => validateLemonSqueezyUrl('https://user:pass@api.lemonsqueezy.com/v1/stores'), /Blocked outbound/);
});

test('validateApiKey rejects empty or placeholder keys', () => {
  assert.throws(() => validateApiKey(''), /INVALID|Missing/);
  assert.throws(() => validateApiKey('YOUR_API_KEY_HERE'), /Missing or invalid/);
  assert.equal(validateApiKey('lmsq_real_looking_123456'), 'lmsq_real_looking_123456');
});

test('classifySubscriptionPaymentMethod segments cards, PayPal, wallets, and unknown', () => {
  assert.equal(classifySubscriptionPaymentMethod({ card_brand: 'visa', card_last_four: '4242' }), 'card');
  assert.equal(classifySubscriptionPaymentMethod({ card_brand: 'paypal' }), 'paypal');
  assert.equal(classifySubscriptionPaymentMethod({ payment_method: 'paypal' }), 'paypal');
  assert.equal(classifySubscriptionPaymentMethod({ payment_method: 'apple_pay' }), 'wallet_or_non_card');
  assert.equal(classifySubscriptionPaymentMethod({}), 'unknown');
});

test('auditLemonSqueezyStore segments Card vs PayPal churn risk, paginates safely, and strips all PII', async () => {
  const apiKey = 'lmsq_live_secret_token_9988776655';
  const calls = [];

  const mockFetch = async (url, init) => {
    calls.push({ url, method: init.method, redirect: init.redirect });
    assert.equal(init.method, 'GET');
    assert.equal(init.redirect, 'manual');
    assert.equal(init.headers.Authorization, `Bearer ${apiKey}`);

    const parsed = new URL(url);
    const page = parsed.searchParams.get('page[number]') || '1';

    if (parsed.pathname === '/v1/stores') {
      return jsonResponse({
        data: [
          {
            id: '101',
            attributes: { name: 'Secret Founder Store', currency: 'usd', country: 'US', plan: 'fresh' }
          }
        ]
      });
    }
    if (parsed.pathname === '/v1/products') {
      return jsonResponse({
        data: [
          { id: '1', attributes: { status: 'published', pay_what_you_want: false } },
          { id: '2', attributes: { status: 'draft', pay_what_you_want: true } }
        ]
      });
    }
    if (parsed.pathname === '/v1/variants') {
      return jsonResponse({
        data: [
          { id: '10', attributes: { is_subscription: true, interval: 'month', is_license_enabled: true, has_files: true } },
          { id: '11', attributes: { is_subscription: false, is_license_enabled: false, has_files: false } }
        ]
      });
    }
    if (parsed.pathname === '/v1/subscriptions') {
      if (page === '1') {
        return jsonResponse({
          data: [
            {
              id: 's1',
              attributes: {
                status: 'active',
                test_mode: false,
                card_brand: 'visa',
                card_last_four: '4242',
                user_email: 'card.user@secret-domain.com',
                user_name: 'Alice Card',
                urls: { update_payment_method: 'https://app.lemonsqueezy.com/my-orders/abc?signature=raw_sig_123' }
              }
            },
            {
              id: 's2',
              attributes: {
                status: 'active',
                test_mode: false,
                card_brand: 'paypal',
                user_email: 'paypal.user@secret-domain.com',
                user_name: 'Bob PayPal'
              }
            },
            {
              id: 's3',
              attributes: {
                status: 'active',
                test_mode: true,
                card_brand: 'visa',
                user_email: 'sandbox@secret-domain.com'
              }
            }
          ],
          links: {
            next: 'https://api.lemonsqueezy.com/v1/subscriptions?page[size]=100&page[number]=2'
          }
        });
      }
      return jsonResponse({
        data: [
          {
            id: 's4',
            attributes: {
              status: 'past_due',
              test_mode: false,
              payment_method: 'apple_pay',
              user_email: 'wallet.user@secret-domain.com'
            }
          },
          {
            id: 's5',
            attributes: {
              status: 'cancelled',
              test_mode: false,
              card_brand: 'mastercard',
              user_email: 'churned@secret-domain.com'
            }
          }
        ],
        links: { next: null }
      });
    }
    if (parsed.pathname === '/v1/license-keys') {
      return jsonResponse({
        data: [
          { id: 'lk1', attributes: { status: 'active', instances_count: 3, key: 'SECRET-KEY-9999-8888', test_mode: false } },
          { id: 'lk2', attributes: { status: 'disabled', instances_count: 1, key: 'SECRET-KEY-1111-2222', test_mode: false } }
        ]
      });
    }
    if (parsed.pathname === '/v1/affiliates') {
      return jsonResponse({ data: [] }, 403);
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const report = await auditLemonSqueezyStore(apiKey, {
    fetchImpl: mockFetch,
    sleepImpl: async () => {},
    maxPages: 10
  });

  assert.equal(report.stores.total, 1);
  assert.deepEqual(report.stores.currencies, ['USD']);
  assert.equal(report.catalog.productsTotal, 2);
  assert.equal(report.catalog.subscriptionVariants, 1);
  assert.equal(report.catalog.licenseEnabledVariants, 1);
  assert.equal(report.subscriptions.liveSubscriptionsTotal, 4);
  assert.equal(report.subscriptions.testModeExcluded, 1);
  assert.equal(report.subscriptions.activeCohortTotal, 3); // s1 (visa), s2 (paypal), s4 (apple_pay)
  assert.equal(report.subscriptions.paymentSegmentation.cardCount, 1);
  assert.equal(report.subscriptions.paymentSegmentation.paypalCount, 1);
  assert.equal(report.subscriptions.paymentSegmentation.otherNonCardCount, 1);
  assert.equal(report.subscriptions.paymentSegmentation.nonCardAtRiskCount, 2);
  assert.equal(report.subscriptions.paymentSegmentation.nonCardAtRiskPct, 66.7);
  assert.equal(report.licenseKeys.totalLiveKeys, 2);
  assert.equal(report.licenseKeys.totalActivationsUsed, 4);
  assert.equal(report.affiliates.available, false);

  const serialized = JSON.stringify(report);
  assert.equal(serialized.includes('secret-domain.com'), false);
  assert.equal(serialized.includes('Alice Card'), false);
  assert.equal(serialized.includes('Secret Founder Store'), false);
  assert.equal(serialized.includes('SECRET-KEY-9999-8888'), false);
  assert.equal(serialized.includes('raw_sig_123'), false);
  assert.equal(serialized.includes(apiKey), false);
  assert.ok(assertNoLeaks(serialized, [apiKey]));
  assert.ok(calls.length >= 6);
});

test('auditLemonSqueezyStore enforces bounded 429 retries, blocks redirects, and masks keys in 401 errors', async () => {
  const apiKey = 'lmsq_secret_key_for_error_test_123';
  let attempts = 0;

  const rateLimitedFetch = async () => {
    attempts += 1;
    return jsonResponse({ errors: [] }, 429, { 'retry-after': '0' });
  };

  await assert.rejects(
    () =>
      auditLemonSqueezyStore(apiKey, {
        fetchImpl: rateLimitedFetch,
        sleepImpl: async () => {},
        maxRetries: 2
      }),
    (err) => err.code === 'API_RATE_LIMITED'
  );
  // 5 parallel collections * (1 initial + 2 retries) = 15 calls bounded
  assert.equal(attempts, 15);

  const redirectFetch = async () => jsonResponse({}, 302, { location: 'https://evil.com/steal' });
  await assert.rejects(
    () => auditLemonSqueezyStore(apiKey, { fetchImpl: redirectFetch, sleepImpl: async () => {}, maxRetries: 1 }),
    (err) => err.code === 'REDIRECT_BLOCKED'
  );

  const authFailFetch = async () => {
    throw new Error(`Request rejected for token ${apiKey}`);
  };
  await assert.rejects(
    () => auditLemonSqueezyStore(apiKey, { fetchImpl: authFailFetch, sleepImpl: async () => {}, maxRetries: 0 }),
    (err) => !err.message.includes(apiKey) && err.message.includes('[REDACTED_SECRET]')
  );
});

test('auditLemonSqueezyStore halts pagination cleanly on maxPages ceiling or cyclic links.next', async () => {
  const apiKey = 'lmsq_pagination_guard_123456';
  const cyclicFetch = async (url) => {
    const parsed = new URL(url);
    if (parsed.pathname === '/v1/subscriptions') {
      return jsonResponse({
        data: [{ id: '1', attributes: { status: 'active', card_brand: 'visa' } }],
        links: { next: 'https://api.lemonsqueezy.com/v1/subscriptions?page[number]=99' }
      });
    }
    return jsonResponse({ data: [] });
  };

  const res = await auditLemonSqueezyStore(apiKey, {
    fetchImpl: cyclicFetch,
    sleepImpl: async () => {},
    maxPages: 3
  });
  assert.equal(res.pagination.subscriptionsPages, 2); // page 1 -> page 99 -> repeated page 99 stops!
  assert.equal(res.pagination.anyTruncated, true);
});
