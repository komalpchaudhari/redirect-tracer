import { traceUrl } from '../lib/tracer.js';
import { applySecurityHeaders, checkRateLimit, sanitizeTraceOptions } from '../lib/security.js';

const MAX_BATCH_URLS = 10;

export default async function handler(req, res) {
  applySecurityHeaders(res);
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const limit = checkRateLimit(req, { windowMs: 60_000, max: 10, bucketPrefix: 'batch' });
  if (!limit.allowed) {
    res.setHeader('Retry-After', String(limit.retryAfterSec));
    return res.status(429).json({ error: `Rate limit exceeded. Try again in ${limit.retryAfterSec}s.` });
  }
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : req.body || {};
    const urls = Array.isArray(body.urls)
      ? body.urls.map((u) => String(u || '').trim()).filter(Boolean)
      : [];
    if (urls.length === 0) {
      return res.status(400).json({ error: 'Provide at least one URL in "urls".' });
    }
    if (urls.length > MAX_BATCH_URLS) {
      return res.status(400).json({ error: `Maximum ${MAX_BATCH_URLS} URLs per batch request.` });
    }
    const options = {
      ...sanitizeTraceOptions(body.options || {}, { isBatch: true }),
      allowPrivate: false,
      verifyTls: true,
    };
    const results = await Promise.all(
      urls.map(async (u) => {
        try {
          return await traceUrl(u, options);
        } catch (err) {
          return {
            inputUrl: u,
            error: err.message || 'Trace failed',
            hops: [],
            dns: [],
            providers: [],
          };
        }
      })
    );
    res.setHeader('X-RateLimit-Remaining', String(limit.remaining));
    return res.status(200).json({ count: results.length, results });
  } catch (err) {
    return res.status(400).json({ error: err.message || 'Batch trace failed.' });
  }
}
