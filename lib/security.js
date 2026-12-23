// Shared security headers, rate limiting, and option sanitization

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy': [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join('; '),
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'X-DNS-Prefetch-Control': 'off',
});

export function applySecurityHeaders(res) {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    res.setHeader(key, value);
  }
}

export function isAllowPrivateEnabled() {
  return process.env.ALLOW_PRIVATE_IPS === 'true';
}

export function isInsecureTlsAllowed() {
  return process.env.ALLOW_INSECURE_TLS === 'true';
}

export function sanitizeTraceOptions(raw = {}, { isBatch = false } = {}) {
  const allowPrivate = isAllowPrivateEnabled() && Boolean(raw.allowPrivate);
  const verifyTls = isInsecureTlsAllowed() ? raw.verifyTls !== false : true;
  const maxHopsLimit = isBatch ? 10 : 15;
  const requestedHops = parseInt(raw.maxHops, 10);
  const maxHops = Number.isFinite(requestedHops)
    ? Math.min(Math.max(requestedHops, 1), maxHopsLimit)
    : maxHopsLimit;

  const requestedTimeout = parseInt(raw.timeoutMs, 10);
  const timeoutMs = Number.isFinite(requestedTimeout)
    ? Math.min(Math.max(requestedTimeout, 1000), 10000)
    : 8000;

  const allowedMethods = new Set(['GET', 'HEAD', 'OPTIONS']);
  const method = allowedMethods.has(String(raw.method || 'GET').toUpperCase())
    ? String(raw.method || 'GET').toUpperCase()
    : 'GET';

  const allowedUas = new Set(['browser', 'curl', 'docker', 'bot']);
  const userAgentPreset = allowedUas.has(raw.userAgentPreset) ? raw.userAgentPreset : 'browser';

  return {
    method,
    userAgentPreset,
    customUserAgent: '', // Disable arbitrary spoofed UA strings in public mode
    accept: '*/*',
    maxHops,
    timeoutMs,
    followHtmlRedirects: raw.followHtmlRedirects !== false,
    verifyTls,
    allowPrivate,
    includeDns: Boolean(raw.includeDns),
  };
}

// Lightweight in-memory sliding-window rate limiter keyed by client IP
const buckets = new Map();
const MAX_BUCKETS = 5000;

function getClientIp(req) {
  const xff = req.headers?.['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  const realIp = req.headers?.['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) {
    return realIp.trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function pruneBuckets(now, windowMs) {
  if (buckets.size < MAX_BUCKETS) return;
  for (const [key, timestamps] of buckets.entries()) {
    const active = timestamps.filter((t) => now - t < windowMs);
    if (active.length === 0) buckets.delete(key);
    else buckets.set(key, active);
  }
}

export function checkRateLimit(req, { windowMs = 60_000, max = 30, bucketPrefix = 'default' } = {}) {
  const now = Date.now();
  const key = `${bucketPrefix}:${getClientIp(req)}`;
  pruneBuckets(now, windowMs);

  const timestamps = (buckets.get(key) || []).filter((t) => now - t < windowMs);
  if (timestamps.length >= max) {
    const oldest = timestamps[0] || now;
    const retryAfterSec = Math.max(1, Math.ceil((windowMs - (now - oldest)) / 1000));
    buckets.set(key, timestamps);
    return { allowed: false, remaining: 0, retryAfterSec };
  }

  timestamps.push(now);
  buckets.set(key, timestamps);
  return {
    allowed: true,
    remaining: Math.max(0, max - timestamps.length),
    retryAfterSec: 0,
  };
}
