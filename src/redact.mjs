import crypto from 'node:crypto';

const MAX_OBJECT_DEPTH = 16;

const SECRET_ASSIGNMENT_RE =
  /\b(LEMONSQUEEZY_API_KEY|LEMONSQUEEZY_WEBHOOK_SECRET|LS_API_KEY|POLAR_ACCESS_TOKEN|POLAR_WEBHOOK_SECRET|PADDLE_API_KEY|PADDLE_WEBHOOK_SECRET|CREEM_API_KEY|CREEM_WEBHOOK_SECRET|WEBHOOK_SECRET|API_KEY|SECRET_KEY|AUTHORIZATION)\s*([:=])\s*(['"]?)([^\s'",;}{)\]]{6,})\3/gi;

const TOKEN_PATTERNS = [
  /\bBearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g,
  /\b(?:lmsq|polar_oat|polar_cl|pdl|creem|sk_live|sk_test|pk_live|pk_test|whsec|ghp|gho|github_pat)_[A-Za-z0-9_-]{8,}\b/gi,
  /\bAKIA[0-9A-Z]{16}\b/g
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const LICENSE_GROUP_RE = /\b[A-Z0-9]{4,8}(?:-[A-Z0-9]{4,8}){2,5}\b/g;
const SIGNED_QUERY_RE = /([?&](?:token|signature|sig|expires|auth|key|secret)=)(?!\[REDACTED_PARAM\])[^&\s"'<>]+/gi;
const HOME_PATH_RE = /(?:\/Users\/|\/home\/|[A-Za-z]:\\Users\\)[^/\s\\"'`]+/g;

const SENSITIVE_FIELD_NAMES = new Set([
  'email',
  'user_email',
  'customer_email',
  'support_email',
  'payout_email',
  'name',
  'user_name',
  'customer_name',
  'first_name',
  'last_name',
  'full_name',
  'phone',
  'ip',
  'ip_address',
  'billing_address',
  'shipping_address',
  'street',
  'postal_code',
  'zip',
  'tax_number',
  'vat_number',
  'card_last_four',
  'last4',
  'license_key',
  'key',
  'activation_token',
  'update_payment_method',
  'customer_portal',
  'customer_portal_update_subscription',
  'receipt',
  'urls',
  'api_key',
  'secret',
  'webhook_secret',
  'access_token',
  'refresh_token',
  'authorization'
]);

/**
 * Derive a non-reversible short reference token for anonymous correlation.
 * Uses SHA-256 truncation and never embeds raw PII.
 */
export function anonymizeRef(prefix, rawValue) {
  const safePrefix = String(prefix || 'ref').replace(/[^a-z0-9_-]/gi, '').slice(0, 12) || 'ref';
  if (rawValue === undefined || rawValue === null || rawValue === '') {
    return `${safePrefix}_none`;
  }
  const digest = crypto.createHash('sha256').update(String(rawValue)).digest('hex').slice(0, 10);
  return `${safePrefix}_${digest}`;
}

/**
 * Scrub secrets, PII, signed query parameters, and workstation usernames from text.
 */
export function redactText(input, options = {}) {
  if (input === undefined || input === null) return '';
  let text = String(input);

  const knownSecrets = Array.isArray(options.knownSecrets) ? options.knownSecrets : [];
  for (const secret of knownSecrets) {
    if (typeof secret === 'string' && secret.trim().length >= 4) {
      text = text.split(secret).join('[REDACTED_SECRET]');
    }
  }

  text = text.replace(SECRET_ASSIGNMENT_RE, (_m, key, sep, quote) => `${key}${sep}${quote}[REDACTED_SECRET]${quote}`);

  for (const pattern of TOKEN_PATTERNS) {
    text = text.replace(pattern, (match) =>
      match.toLowerCase().startsWith('bearer ') ? 'Bearer [REDACTED_TOKEN]' : '[REDACTED_TOKEN]'
    );
  }

  text = text.replace(SIGNED_QUERY_RE, '$1[REDACTED_PARAM]');
  text = text.replace(EMAIL_RE, '[REDACTED_EMAIL]');
  text = text.replace(LICENSE_GROUP_RE, '[REDACTED_LICENSE_KEY]');
  text = text.replace(HOME_PATH_RE, '<USER_HOME>');

  if (options.repoRoot && typeof options.repoRoot === 'string' && options.repoRoot.length > 1) {
    text = text.split(options.repoRoot).join('<REPO_ROOT>');
  }

  return text;
}

/**
 * Recursively sanitize an arbitrary JSON-compatible value up to MAX_OBJECT_DEPTH.
 */
export function redactObject(value, options = {}, depth = 0, seen = new WeakSet()) {
  if (depth > MAX_OBJECT_DEPTH) {
    return '[TRUNCATED_DEPTH]';
  }
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === 'string') {
    return redactText(value, options);
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return value;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    return value.map((item) => redactObject(item, options, depth + 1, seen));
  }
  if (typeof value === 'object') {
    if (seen.has(value)) return '[CIRCULAR]';
    seen.add(value);
    const out = {};
    for (const [rawKey, val] of Object.entries(value)) {
      const normalizedKey = rawKey.toLowerCase();
      if (SENSITIVE_FIELD_NAMES.has(normalizedKey)) {
        out[rawKey] = val === null || val === undefined ? null : '[REDACTED_PII]';
        continue;
      }
      out[rawKey] = redactObject(val, options, depth + 1, seen);
    }
    return out;
  }
  return '[UNSUPPORTED_TYPE]';
}

/**
 * Fail-closed verification ensuring serialized report text contains zero raw emails,
 * provider tokens, signed URLs, or supplied secrets before disk write.
 */
export function assertNoLeaks(serializedText, knownSecrets = []) {
  const text = String(serializedText ?? '');
  const violations = [];

  for (const secret of knownSecrets) {
    if (typeof secret === 'string' && secret.trim().length >= 4 && text.includes(secret)) {
      violations.push('supplied_secret_present');
      break;
    }
  }

  EMAIL_RE.lastIndex = 0;
  if (EMAIL_RE.test(text)) {
    EMAIL_RE.lastIndex = 0;
    violations.push('raw_email_detected');
  }

  for (const pattern of TOKEN_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(text)) {
      pattern.lastIndex = 0;
      violations.push('provider_token_detected');
      break;
    }
  }

  SIGNED_QUERY_RE.lastIndex = 0;
  if (SIGNED_QUERY_RE.test(text)) {
    SIGNED_QUERY_RE.lastIndex = 0;
    violations.push('signed_query_detected');
  }

  if (violations.length > 0) {
    const err = new Error(`Fail-closed redaction check failed: ${violations.join(', ')}`);
    err.code = 'REDACTION_LEAK_DETECTED';
    err.violations = violations;
    throw err;
  }
  return true;
}
