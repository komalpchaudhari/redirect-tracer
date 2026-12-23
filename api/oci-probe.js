import { probeOciRegistry } from '../lib/tracer.js';
import { applySecurityHeaders, checkRateLimit } from '../lib/security.js';

export default async function handler(req, res) {
  applySecurityHeaders(res);
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }
  const limit = checkRateLimit(req, { windowMs: 60_000, max: 20, bucketPrefix: 'oci' });
  if (!limit.allowed) {
    res.setHeader('Retry-After', String(limit.retryAfterSec));
    return res.status(429).json({ error: `Rate limit exceeded. Try again in ${limit.retryAfterSec}s.` });
  }
  try {
    const body = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : req.body || {};
    if (!body.image || typeof body.image !== 'string') {
      return res.status(400).json({ error: 'Missing required "image" string field.' });
    }
    const result = await probeOciRegistry(body.image, {
      timeoutMs: 8000,
      allowPrivate: false,
      verifyTls: true,
    });
    res.setHeader('X-RateLimit-Remaining', String(limit.remaining));
    return res.status(200).json(result);
  } catch (err) {
    return res.status(400).json({ error: err.message || 'OCI probe failed.' });
  }
}
