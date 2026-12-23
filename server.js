import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { traceUrl, probeOciRegistry } from './lib/tracer.js';
import {
  applySecurityHeaders,
  checkRateLimit,
  isAllowPrivateEnabled,
  isInsecureTlsAllowed,
  sanitizeTraceOptions,
} from './lib/security.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');
const PORT = parseInt(process.env.PORT || '3000', 10);
const BIND_HOST = process.env.HOST || '127.0.0.1';
const MAX_BATCH_URLS = 10;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  applySecurityHeaders(res);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('Invalid JSON payload'));
      }
    });
    req.on('error', reject);
  });
}

async function serveStatic(req, res, pathname) {
  const relPath = pathname === '/' ? '/index.html' : pathname;
  const normalized = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.join(PUBLIC_DIR, normalized);

  applySecurityHeaders(res);

  if (!fullPath.startsWith(PUBLIC_DIR + path.sep) && fullPath !== PUBLIC_DIR) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Forbidden');
    return;
  }

  try {
    const data = await fs.readFile(fullPath);
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': 'no-cache',
    });
    res.end(data);
  } catch (err) {
    if (err.code === 'ENOENT') {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
    } else {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Internal server error');
    }
  }
}

const server = http.createServer(async (req, res) => {
  let pathname = '/';
  try {
    const url = new URL(req.url || '/', 'http://localhost');
    pathname = url.pathname;
  } catch {
    return sendJson(res, 400, { error: 'Malformed request URL.' });
  }

  if (pathname === '/api/health' && req.method === 'GET') {
    return sendJson(res, 200, { status: 'ok', time: new Date().toISOString() });
  }

  if (pathname === '/api/trace' && req.method === 'POST') {
    const limit = checkRateLimit(req, { windowMs: 60_000, max: 30, bucketPrefix: 'trace' });
    if (!limit.allowed) {
      return sendJson(
        res,
        429,
        { error: `Rate limit exceeded. Try again in ${limit.retryAfterSec}s.` },
        { 'Retry-After': String(limit.retryAfterSec) }
      );
    }
    try {
      const body = await readJsonBody(req);
      if (!body.url || typeof body.url !== 'string') {
        return sendJson(res, 400, { error: 'Missing required "url" string field.' });
      }
      const options = sanitizeTraceOptions(body.options || {});
      const result = await traceUrl(body.url, options);
      return sendJson(res, 200, result, { 'X-RateLimit-Remaining': String(limit.remaining) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Failed to trace URL.' });
    }
  }

  if (pathname === '/api/batch' && req.method === 'POST') {
    const limit = checkRateLimit(req, { windowMs: 60_000, max: 10, bucketPrefix: 'batch' });
    if (!limit.allowed) {
      return sendJson(
        res,
        429,
        { error: `Rate limit exceeded. Try again in ${limit.retryAfterSec}s.` },
        { 'Retry-After': String(limit.retryAfterSec) }
      );
    }
    try {
      const body = await readJsonBody(req);
      const urls = Array.isArray(body.urls)
        ? body.urls.map((u) => String(u || '').trim()).filter(Boolean)
        : [];
      if (urls.length === 0) {
        return sendJson(res, 400, { error: 'Provide at least one URL in "urls".' });
      }
      if (urls.length > MAX_BATCH_URLS) {
        return sendJson(res, 400, { error: `Maximum ${MAX_BATCH_URLS} URLs per batch request.` });
      }
      const options = sanitizeTraceOptions(body.options || {}, { isBatch: true });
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
      return sendJson(
        res,
        200,
        { count: results.length, results },
        { 'X-RateLimit-Remaining': String(limit.remaining) }
      );
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'Batch trace failed.' });
    }
  }

  if (pathname === '/api/oci-probe' && req.method === 'POST') {
    const limit = checkRateLimit(req, { windowMs: 60_000, max: 20, bucketPrefix: 'oci' });
    if (!limit.allowed) {
      return sendJson(
        res,
        429,
        { error: `Rate limit exceeded. Try again in ${limit.retryAfterSec}s.` },
        { 'Retry-After': String(limit.retryAfterSec) }
      );
    }
    try {
      const body = await readJsonBody(req);
      if (!body.image || typeof body.image !== 'string') {
        return sendJson(res, 400, { error: 'Missing required "image" string field.' });
      }
      const result = await probeOciRegistry(body.image, {
        timeoutMs: 8000,
        allowPrivate: isAllowPrivateEnabled() && Boolean(body.options?.allowPrivate),
        verifyTls: isInsecureTlsAllowed() ? body.options?.verifyTls !== false : true,
      });
      return sendJson(res, 200, result, { 'X-RateLimit-Remaining': String(limit.remaining) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message || 'OCI probe failed.' });
    }
  }

  if (req.method === 'GET' || req.method === 'HEAD') {
    return serveStatic(req, res, pathname);
  }

  sendJson(res, 405, { error: 'Method not allowed' });
});

server.disableKeepAliveTimeout = false;
server.headersTimeout = 10000;
server.requestTimeout = 30000;

server.listen(PORT, BIND_HOST, () => {
  console.log(`RedirectLens running at http://localhost:${PORT}`);
});
