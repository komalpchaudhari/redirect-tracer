import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import dnsPromises from 'node:dns/promises';
import net from 'node:net';
import { performance } from 'node:perf_hooks';

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_URL_LENGTH = 2048;
const MAX_HTML_BYTES = 64 * 1024;
const MAX_JSON_BYTES = 512 * 1024;

const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const USER_AGENT_PRESETS = {
  browser:
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  curl: 'curl/8.7.1',
  docker: 'docker/27.3.1 go/go1.22.7 os/linux arch/amd64 UpstreamClient(Docker-Client/27.3.1)',
  bot: 'RedirectLens/1.0 (+https://localhost)',
};

const KEY_HEADERS = [
  'location',
  'server',
  'via',
  'content-type',
  'content-length',
  'x-cache',
  'x-cache-hits',
  'x-served-by',
  'cf-ray',
  'cf-cache-status',
  'x-amz-cf-id',
  'x-amz-cf-pop',
  'x-amz-request-id',
  'x-guploader-uploadid',
  'x-github-request-id',
  'x-ms-request-id',
  'x-vercel-id',
  'x-nf-request-id',
  'www-authenticate',
  'docker-distribution-api-version',
  'docker-content-digest',
  'strict-transport-security',
  'cache-control',
  'x-redirect-by',
];

export function isHttpUrl(raw) {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function assertHttpUrl(raw) {
  if (!raw || typeof raw !== 'string') {
    throw new Error('URL must be a non-empty string.');
  }
  if (raw.length > MAX_URL_LENGTH) {
    throw new Error(`URL exceeds maximum allowed length (${MAX_URL_LENGTH} chars).`);
  }
  const parsed = new URL(raw);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Blocked unsupported URL protocol "${parsed.protocol}". Only http:// and https:// are allowed.`);
  }
  // Never forward embedded credentials (user:pass@host)
  if (parsed.username || parsed.password) {
    parsed.username = '';
    parsed.password = '';
  }
  return parsed;
}

export function normalizeUrlInput(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) {
    throw new Error('Please enter a URL or domain.');
  }
  if (trimmed.length > MAX_URL_LENGTH) {
    throw new Error(`URL exceeds maximum allowed length (${MAX_URL_LENGTH} chars).`);
  }
  if (/^https?:\/\//i.test(trimmed)) {
    return assertHttpUrl(trimmed).toString();
  }
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    throw new Error('Only http:// and https:// URLs are supported.');
  }
  return assertHttpUrl(`https://${trimmed}`).toString();
}

export function isPrivateOrMetadataIp(ip) {
  if (!ip) return true; // Fail closed on missing IP
  const cleaned = String(ip).replace(/^\[|\]$/g, '').split('%')[0].toLowerCase();

  if (net.isIPv4(cleaned)) {
    const parts = cleaned.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b, c] = parts;
    if (a === 0) return true; // 0.0.0.0/8 ("this" network)
    if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT / Alibaba metadata)
    if (a === 127) return true; // 127.0.0.0/8 (loopback)
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / AWS/GCP/Azure metadata)
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
    if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24 (IETF protocol assignments)
    if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // Multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
    return false;
  }

  if (net.isIPv6(cleaned)) {
    if (cleaned === '::' || cleaned === '::1') return true; // Unspecified & loopback
    if (cleaned.startsWith('fc') || cleaned.startsWith('fd')) return true; // ULA fc00::/7
    if (/^fe[89ab]/.test(cleaned)) return true; // Link-local fe80::/10
    if (cleaned.startsWith('ff')) return true; // Multicast ff00::/8
    if (cleaned.startsWith('::ffff:')) {
      const mapped = cleaned.slice(7);
      if (net.isIPv4(mapped)) {
        return isPrivateOrMetadataIp(mapped);
      }
      // Handle hex-encoded IPv4-mapped IPv6 like ::ffff:7f00:1
      const hexParts = mapped.split(':');
      if (hexParts.length === 2) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        if (Number.isFinite(hi) && Number.isFinite(lo)) {
          const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
          return isPrivateOrMetadataIp(ipv4);
        }
      }
      return true;
    }
    return false;
  }

  return true;
}

function isBlockedMetadataHost(hostname) {
  const h = String(hostname || '').replace(/\.$/, '').toLowerCase();
  return (
    h === 'localhost' ||
    h.endsWith('.localhost') ||
    h === 'metadata.google.internal' ||
    h === 'metadata.goog' ||
    h === 'instance-data' ||
    h === '169.254.169.254'
  );
}

/**
 * Custom DNS lookup that validates ALL returned IPs and pins the connection
 * directly to the validated address — eliminating DNS rebinding TOCTOU flaws.
 */
function createSafeLookup(allowPrivate) {
  return (hostname, options, callback) => {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'object' && options !== null ? options : {};

    if (!allowPrivate && isBlockedMetadataHost(hostname)) {
      return cb(new Error(`Blocked internal/metadata hostname: ${hostname}`));
    }

    dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err) return cb(err);
      if (!addresses || addresses.length === 0) {
        return cb(new Error(`DNS lookup returned no addresses for ${hostname}`));
      }

      if (!allowPrivate) {
        for (const entry of addresses) {
          if (isPrivateOrMetadataIp(entry.address)) {
            return cb(
              new Error(
                `Blocked private/internal IP (${entry.address}) for ${hostname}.`
              )
            );
          }
        }
      }

      if (opts.all) {
        return cb(null, addresses);
      }
      return cb(null, addresses[0].address, addresses[0].family);
    });
  };
}

export function detectProvider(hostname, headers = {}) {
  const h = String(hostname || '').toLowerCase();
  const server = String(headers.server || '').toLowerCase();
  const via = String(headers.via || '').toLowerCase();
  const tags = new Set();

  if (h.includes('github.com') || h.includes('githubusercontent.com') || h.includes('github.io') || h.includes('ghcr.io') || headers['x-github-request-id']) {
    tags.add('GitHub');
  }
  if (h.includes('gitlab.com') || h.includes('gitlab.io')) {
    tags.add('GitLab');
  }
  if (h.includes('s3.') || h.includes('.s3.') || h.endsWith('.amazonaws.com') || server.includes('amazons3') || headers['x-amz-request-id']) {
    tags.add(h.includes('s3') || server.includes('amazons3') ? 'AWS S3' : 'AWS');
  }
  if (h.includes('cloudfront.net') || headers['x-amz-cf-id'] || headers['x-amz-cf-pop'] || via.includes('cloudfront')) {
    tags.add('AWS CloudFront');
  }
  if (h.includes('storage.googleapis.com') || headers['x-guploader-uploadid']) {
    tags.add('Google Cloud Storage');
  }
  if (h.includes('pkg.dev') || h.includes('gcr.io')) {
    tags.add('Google Artifact Registry');
  }
  if (h.includes('googleapis.com') || h.includes('googleusercontent.com') || h.includes('google.com') || server === 'gws' || server === 'esf' || server === 'gfe') {
    if (!tags.has('Google Cloud Storage') && !tags.has('Google Artifact Registry')) {
      tags.add('Google Cloud');
    }
  }
  if (h.includes('cloudflare') || server.includes('cloudflare') || headers['cf-ray']) {
    tags.add('Cloudflare');
  }
  if (h.includes('fastly') || server.includes('fastly') || String(headers['x-served-by'] || '').includes('cache-')) {
    tags.add('Fastly');
  }
  if (h.includes('akamai') || server.includes('akamai')) {
    tags.add('Akamai');
  }
  if (h.includes('azure') || h.includes('blob.core.windows.net') || h.includes('windows.net') || headers['x-ms-request-id']) {
    tags.add('Microsoft Azure');
  }
  if (h.includes('vercel') || headers['x-vercel-id'] || server.includes('vercel')) {
    tags.add('Vercel');
  }
  if (h.includes('netlify') || headers['x-nf-request-id'] || server.includes('netlify')) {
    tags.add('Netlify');
  }
  if (h.includes('docker.io') || h.includes('docker.com') || h.includes('production.cloudflare.docker.com')) {
    tags.add('Docker Hub');
  }
  if (h.includes('quay.io')) {
    tags.add('Quay.io');
  }
  if (h.includes('kubernetes.io') || h.includes('k8s.io')) {
    tags.add('Kubernetes');
  }
  if (h.includes('envoy') || server.includes('envoy')) {
    tags.add('Envoy Proxy');
  }
  if (server.includes('nginx')) {
    tags.add('Nginx');
  }
  if (server.includes('apache')) {
    tags.add('Apache');
  }

  return Array.from(tags);
}

export function detectHtmlRedirect(body, baseUrl) {
  if (!body) return null;

  const metaRegex = /<meta\s+[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*>/gi;
  let match;
  while ((match = metaRegex.exec(body)) !== null) {
    const tag = match[0];
    const contentMatch = tag.match(/content\s*=\s*["']([^"']+)["']/i);
    if (!contentMatch) continue;
    const content = contentMatch[1];
    const urlMatch = content.match(/url\s*=\s*['"]?([^'";\s]+)['"]?/i);
    if (urlMatch && urlMatch[1]) {
      try {
        const resolved = assertHttpUrl(new URL(urlMatch[1].trim(), baseUrl).toString());
        return {
          type: 'meta-refresh',
          raw: urlMatch[1].trim(),
          targetUrl: resolved.toString(),
          delay: parseFloat(content) || 0,
        };
      } catch {
        // Ignore invalid or non-http(s) URLs
      }
    }
  }

  const jsPatterns = [
    /(?:window\.|document\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']/i,
    /(?:window\.)?location\.replace\(\s*["']([^"']+)["']\s*\)/i,
    /(?:window\.)?location\.assign\(\s*["']([^"']+)["']\s*\)/i,
  ];
  for (const regex of jsPatterns) {
    const jsMatch = body.match(regex);
    if (jsMatch && jsMatch[1]) {
      const candidate = jsMatch[1].trim();
      if (candidate.startsWith('http://') || candidate.startsWith('https://') || candidate.startsWith('/')) {
        try {
          const resolved = assertHttpUrl(new URL(candidate, baseUrl).toString());
          if (resolved.toString() !== baseUrl) {
            return {
              type: 'js-redirect',
              raw: candidate,
              targetUrl: resolved.toString(),
              delay: 0,
            };
          }
        } catch {
          // Ignore invalid or non-http(s) URLs
        }
      }
    }
  }

  return null;
}

export async function resolveDnsChain(hostname) {
  const result = {
    hostname,
    cnames: [],
    ipv4: [],
    ipv6: [],
    finalAlias: hostname,
    providers: [],
    error: null,
  };

  const bareHost = String(hostname || '').replace(/^\[|\]$/g, '');
  if (net.isIP(bareHost)) {
    if (net.isIPv4(bareHost)) result.ipv4 = [bareHost];
    else result.ipv6 = [bareHost];
    return result;
  }

  try {
    let current = bareHost;
    const seen = new Set([current.toLowerCase()]);
    for (let i = 0; i < 10; i++) {
      try {
        const cnames = await dnsPromises.resolveCname(current);
        if (!cnames || cnames.length === 0) break;
        const next = cnames[0].replace(/\.$/, '');
        if (seen.has(next.toLowerCase())) break;
        seen.add(next.toLowerCase());
        result.cnames.push({ from: current, to: next });
        current = next;
      } catch {
        break;
      }
    }
    result.finalAlias = current;

    const [aRes, aaaaRes] = await Promise.allSettled([
      dnsPromises.resolve4(current),
      dnsPromises.resolve6(current),
    ]);

    if (aRes.status === 'fulfilled') result.ipv4 = aRes.value;
    if (aaaaRes.status === 'fulfilled') result.ipv6 = aaaaRes.value;

    if (result.ipv4.length === 0 && result.ipv6.length === 0) {
      const lookups = await dnsPromises.lookup(bareHost, { all: true });
      for (const entry of lookups) {
        if (entry.family === 4 && !result.ipv4.includes(entry.address)) result.ipv4.push(entry.address);
        if (entry.family === 6 && !result.ipv6.includes(entry.address)) result.ipv6.push(entry.address);
      }
    }

    const providerSet = new Set();
    for (const cname of result.cnames) {
      for (const p of detectProvider(cname.to, {})) providerSet.add(p);
    }
    for (const p of detectProvider(current, {})) providerSet.add(p);
    result.providers = Array.from(providerSet);
  } catch (err) {
    result.error = err.code || err.message;
  }

  return result;
}

function pickKeyHeaders(headers) {
  const out = {};
  for (const key of KEY_HEADERS) {
    if (Object.prototype.hasOwnProperty.call(headers, key)) {
      out[key] = headers[key];
    }
  }
  return out;
}

function normalizeHeaders(rawHeaders) {
  const normalized = Object.create(null);
  for (const [k, v] of Object.entries(rawHeaders || {})) {
    const key = String(k).toLowerCase();
    if (UNSAFE_KEYS.has(key)) continue;
    normalized[key] = Array.isArray(v) ? v.join(', ') : String(v);
  }
  return normalized;
}

function extractTlsInfo(socket) {
  if (!socket || typeof socket.getProtocol !== 'function') return null;
  try {
    const protocol = socket.getProtocol() || null;
    const cert = typeof socket.getPeerCertificate === 'function' ? socket.getPeerCertificate(false) : null;
    if (!protocol && (!cert || !cert.subject)) return null;
    return {
      protocol,
      authorized: socket.authorized ?? null,
      subjectCN: cert?.subject?.CN || null,
      issuerO: cert?.issuer?.O || cert?.issuer?.CN || null,
      validTo: cert?.valid_to || null,
    };
  } catch {
    return null;
  }
}

function performSingleRequest({
  url,
  method = 'GET',
  headers = {},
  timeoutMs = 8000,
  verifyTls = true,
  allowPrivate = false,
  readHtmlBody = true,
  maxBodyBytes = MAX_HTML_BYTES,
  forceReadBody = false,
}) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = assertHttpUrl(url);
    } catch (err) {
      return reject(err);
    }

    const bareHost = parsed.hostname.replace(/^\[|\]$/g, '');
    if (!allowPrivate) {
      if (isBlockedMetadataHost(bareHost)) {
        return reject(new Error(`Blocked internal/metadata hostname: ${bareHost}`));
      }
      if (net.isIP(bareHost) && isPrivateOrMetadataIp(bareHost)) {
        return reject(new Error(`Blocked private/internal IP (${bareHost}).`));
      }
    }

    const startTime = performance.now();
    const isHttps = parsed.protocol === 'https:';
    const lib = isHttps ? https : http;

    const reqOptions = {
      protocol: parsed.protocol,
      hostname: bareHost,
      port: parsed.port || (isHttps ? 443 : 80),
      path: `${parsed.pathname}${parsed.search}`,
      method,
      lookup: createSafeLookup(allowPrivate),
      headers: {
        Host: parsed.host,
        Connection: 'close',
        ...headers,
      },
      timeout: timeoutMs,
      ...(isHttps ? { rejectUnauthorized: verifyTls } : {}),
    };

    let ttfbMs = null;
    let remoteAddress = net.isIP(bareHost) ? bareHost : null;
    let tlsInfo = null;
    let settled = false;

    const done = (fn, val) => {
      if (settled) return;
      settled = true;
      fn(val);
    };

    const req = lib.request(reqOptions, (res) => {
      ttfbMs = Math.round((performance.now() - startTime) * 10) / 10;
      const respHeaders = normalizeHeaders(res.headers);
      if (res.socket) {
        remoteAddress = res.socket.remoteAddress || remoteAddress;
        if (isHttps) {
          tlsInfo = extractTlsInfo(res.socket);
        }
      }

      const statusCode = res.statusCode || 0;
      const statusMessage = res.statusMessage || http.STATUS_CODES[statusCode] || '';
      const contentType = String(respHeaders['content-type'] || '');
      const shouldReadBody =
        forceReadBody ||
        (readHtmlBody &&
          method !== 'HEAD' &&
          statusCode >= 200 &&
          statusCode < 300 &&
          (contentType.includes('text/html') || contentType.includes('application/xhtml')));

      if (!shouldReadBody) {
        res.destroy();
        const totalMs = Math.round((performance.now() - startTime) * 10) / 10;
        return done(resolve, {
          statusCode,
          statusMessage,
          headers: { ...respHeaders },
          keyHeaders: pickKeyHeaders(respHeaders),
          location: respHeaders.location || null,
          remoteAddress,
          tls: tlsInfo,
          ttfbMs,
          durationMs: totalMs,
          bodySnippet: '',
          bodyTruncated: false,
        });
      }

      const chunks = [];
      let received = 0;
      let truncated = false;

      res.on('data', (chunk) => {
        if (received >= maxBodyBytes) {
          truncated = true;
          res.destroy();
          return;
        }
        const remaining = maxBodyBytes - received;
        if (chunk.length > remaining) {
          chunks.push(chunk.subarray(0, remaining));
          received += remaining;
          truncated = true;
          res.destroy();
        } else {
          chunks.push(chunk);
          received += chunk.length;
        }
      });

      const finish = () => {
        const totalMs = Math.round((performance.now() - startTime) * 10) / 10;
        const bodySnippet = Buffer.concat(chunks).toString('utf8');
        done(resolve, {
          statusCode,
          statusMessage,
          headers: { ...respHeaders },
          keyHeaders: pickKeyHeaders(respHeaders),
          location: respHeaders.location || null,
          remoteAddress,
          tls: tlsInfo,
          ttfbMs,
          durationMs: totalMs,
          bodySnippet,
          bodyTruncated: truncated,
        });
      };

      res.on('end', finish);
      res.on('close', finish);
      res.on('error', () => finish());
    });

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });

    req.on('error', (err) => {
      done(reject, err);
    });

    req.end();
  });
}

/**
 * SSRF-safe JSON GET helper (replaces raw fetch() calls in probeOciRegistry).
 */
async function performSafeJsonGet(url, { headers = {}, timeoutMs = 8000, verifyTls = true, allowPrivate = false } = {}) {
  const res = await performSingleRequest({
    url,
    method: 'GET',
    headers,
    timeoutMs,
    verifyTls,
    allowPrivate,
    readHtmlBody: false,
    forceReadBody: true,
    maxBodyBytes: MAX_JSON_BYTES,
  });
  if (res.statusCode < 200 || res.statusCode >= 300 || res.bodyTruncated) {
    return null;
  }
  try {
    return JSON.parse(res.bodySnippet);
  } catch {
    return null;
  }
}

export async function traceUrl(rawUrl, options = {}) {
  const {
    method = 'GET',
    userAgentPreset = 'browser',
    accept = '*/*',
    maxHops = 15,
    timeoutMs = 8000,
    followHtmlRedirects = true,
    verifyTls = true,
    allowPrivate = false,
    includeDns = true,
  } = options;

  const safeMaxHops = Math.min(Math.max(parseInt(maxHops, 10) || 15, 1), 20);
  const safeTimeout = Math.min(Math.max(parseInt(timeoutMs, 10) || 8000, 1000), 15000);
  const startMethod = ['GET', 'HEAD', 'OPTIONS'].includes(String(method).toUpperCase())
    ? String(method).toUpperCase()
    : 'GET';

  const userAgent = USER_AGENT_PRESETS[userAgentPreset] || USER_AGENT_PRESETS.browser;

  const initialUrl = normalizeUrlInput(rawUrl);
  const visited = new Set();
  const hops = [];
  const overallStart = performance.now();

  let currentUrl = initialUrl;
  let currentMethod = startMethod;
  let loopDetected = false;
  let maxHopsExceeded = false;
  let fatalError = null;
  let usedHttpFallback = false;

  for (let hopIndex = 1; hopIndex <= safeMaxHops; hopIndex++) {
    const parsedCurrent = assertHttpUrl(currentUrl);
    visited.add(currentUrl);

    const reqHeaders = {
      'User-Agent': userAgent,
      Accept: accept || '*/*',
    };

    let response;
    try {
      response = await performSingleRequest({
        url: currentUrl,
        method: currentMethod,
        headers: reqHeaders,
        timeoutMs: safeTimeout,
        verifyTls,
        allowPrivate,
        readHtmlBody: followHtmlRedirects,
      });
    } catch (err) {
      const isSecurityBlock =
        err.message && (err.message.includes('Blocked ') || err.message.includes('protocol'));
      if (
        !isSecurityBlock &&
        hopIndex === 1 &&
        !/^https?:\/\//i.test(String(rawUrl).trim()) &&
        currentUrl.startsWith('https://')
      ) {
        const httpFallbackUrl = currentUrl.replace(/^https:\/\//i, 'http://');
        try {
          response = await performSingleRequest({
            url: httpFallbackUrl,
            method: currentMethod,
            headers: reqHeaders,
            timeoutMs: safeTimeout,
            verifyTls,
            allowPrivate,
            readHtmlBody: followHtmlRedirects,
          });
          currentUrl = httpFallbackUrl;
          usedHttpFallback = true;
        } catch {
          fatalError = err.message || String(err);
          hops.push({
            index: hopIndex,
            url: currentUrl,
            host: parsedCurrent.host,
            hostname: parsedCurrent.hostname,
            protocol: parsedCurrent.protocol.replace(':', ''),
            method: currentMethod,
            statusCode: null,
            statusMessage: 'Connection Error',
            error: fatalError,
            redirectType: null,
            nextUrl: null,
            headers: {},
            keyHeaders: {},
            remoteAddress: null,
            tls: null,
            durationMs: Math.round((performance.now() - overallStart) * 10) / 10,
            providers: detectProvider(parsedCurrent.hostname, {}),
          });
          break;
        }
      } else {
        fatalError = err.message || String(err);
        hops.push({
          index: hopIndex,
          url: currentUrl,
          host: parsedCurrent.host,
          hostname: parsedCurrent.hostname,
          protocol: parsedCurrent.protocol.replace(':', ''),
          method: currentMethod,
          statusCode: null,
          statusMessage: isSecurityBlock ? 'Blocked' : 'Connection Error',
          error: fatalError,
          redirectType: null,
          nextUrl: null,
          headers: {},
          keyHeaders: {},
          remoteAddress: null,
          tls: null,
          durationMs: 0,
          providers: detectProvider(parsedCurrent.hostname, {}),
        });
        break;
      }
    }

    const parsedAfter = new URL(currentUrl);
    const providers = detectProvider(parsedAfter.hostname, response.headers);
    let redirectType = null;
    let nextUrl = null;
    let nextMethod = currentMethod;

    if (REDIRECT_STATUSES.has(response.statusCode) && response.location) {
      redirectType = 'http';
      try {
        const candidate = assertHttpUrl(new URL(response.location, currentUrl).toString());
        nextUrl = candidate.toString();
      } catch (locErr) {
        fatalError = `Stopped on unsafe or invalid redirect Location: ${locErr.message}`;
        nextUrl = null;
      }
      if (nextUrl && (response.statusCode === 303 || response.statusCode === 301 || response.statusCode === 302) && currentMethod !== 'HEAD') {
        nextMethod = 'GET';
      }
    } else if (followHtmlRedirects && response.bodySnippet) {
      const htmlRedir = detectHtmlRedirect(response.bodySnippet, currentUrl);
      if (htmlRedir) {
        redirectType = htmlRedir.type;
        nextUrl = htmlRedir.targetUrl;
        nextMethod = 'GET';
      }
    }

    const hop = {
      index: hopIndex,
      url: currentUrl,
      host: parsedAfter.host,
      hostname: parsedAfter.hostname,
      protocol: parsedAfter.protocol.replace(':', ''),
      method: currentMethod,
      statusCode: response.statusCode,
      statusMessage: response.statusMessage,
      redirectType,
      rawLocation: response.location,
      nextUrl,
      headers: response.headers,
      keyHeaders: response.keyHeaders,
      remoteAddress: response.remoteAddress,
      tls: response.tls,
      ttfbMs: response.ttfbMs,
      durationMs: response.durationMs,
      providers,
      crossOrigin: nextUrl ? new URL(nextUrl).origin !== parsedAfter.origin : false,
    };

    hops.push(hop);

    if (!nextUrl) break;
    if (visited.has(nextUrl)) {
      loopDetected = true;
      break;
    }
    if (hopIndex === safeMaxHops) {
      maxHopsExceeded = true;
      break;
    }

    currentUrl = nextUrl;
    currentMethod = nextMethod;
  }

  const totalDurationMs = Math.round((performance.now() - overallStart) * 10) / 10;
  const lastHop = hops[hops.length - 1] || null;
  const firstHop = hops[0] || null;

  const uniqueHostnames = Array.from(new Set(hops.map((h) => h.hostname).filter(Boolean)));
  const dnsResults = includeDns
    ? await Promise.all(uniqueHostnames.map((host) => resolveDnsChain(host)))
    : [];

  const allProviders = Array.from(
    new Set([
      ...hops.flatMap((h) => h.providers || []),
      ...dnsResults.flatMap((d) => d.providers || []),
    ])
  );

  const uniqueHosts = Array.from(new Set(hops.map((h) => h.host).filter(Boolean)));
  const finalUrl = lastHop ? lastHop.nextUrl || lastHop.url : initialUrl;

  let finalHost = null;
  let changedDomain = false;
  try {
    const parsedFinal = new URL(finalUrl);
    finalHost = parsedFinal.host;
    changedDomain = firstHop ? firstHop.hostname !== parsedFinal.hostname : false;
  } catch {
    // ignore
  }

  return {
    inputUrl: rawUrl,
    normalizedUrl: initialUrl,
    usedHttpFallback,
    finalUrl,
    finalHost,
    finalStatus: lastHop ? lastHop.statusCode : null,
    finalStatusMessage: lastHop ? lastHop.statusMessage : null,
    redirectCount: hops.filter((h) => Boolean(h.nextUrl)).length,
    totalHops: hops.length,
    totalDurationMs,
    loopDetected,
    maxHopsExceeded,
    error: fatalError,
    changedDomain,
    uniqueHosts,
    providers: allProviders,
    hops,
    dns: dnsResults,
    options: {
      method: startMethod,
      userAgentPreset,
      maxHops: safeMaxHops,
      followHtmlRedirects,
      verifyTls,
    },
    tracedAt: new Date().toISOString(),
  };
}

/**
 * Inspect an OCI / Docker container registry reference to discover backend storage redirects
 * (e.g. registry.k8s.io/pause:3.9 -> S3 / Google Artifact Registry).
 * Uses exclusively SSRF-safe, DNS-pinned HTTP requests (no raw fetch()).
 */
export async function probeOciRegistry(rawInput, options = {}) {
  const { timeoutMs = 8000, allowPrivate = false, verifyTls = true } = options;
  const cleaned = String(rawInput || '').trim().replace(/^https?:\/\//i, '');
  if (!cleaned) {
    throw new Error('Please enter a registry or image reference (e.g. registry.k8s.io/pause:3.9).');
  }
  if (cleaned.length > 512) {
    throw new Error('Image reference is too long.');
  }

  const parts = cleaned.split('/');
  const registryHost = parts[0];
  if (!/^[a-zA-Z0-9.:[\]-]+$/.test(registryHost)) {
    throw new Error('Invalid registry hostname.');
  }

  let repository = null;
  let reference = 'latest';

  if (parts.length > 1) {
    const rest = parts.slice(1).join('/');
    if (rest.includes('@')) {
      const [repo, digest] = rest.split('@');
      repository = repo;
      reference = digest;
    } else if (rest.includes(':')) {
      const idx = rest.lastIndexOf(':');
      repository = rest.slice(0, idx);
      reference = rest.slice(idx + 1);
    } else {
      repository = rest;
      reference = 'latest';
    }
  }

  const results = {
    input: rawInput,
    registryHost,
    repository,
    reference,
    v2Check: null,
    manifestTrace: null,
    blobTrace: null,
    error: null,
    providers: [],
  };

  try {
    const v2Url = assertHttpUrl(`https://${registryHost}/v2/`).toString();
    results.v2Check = await traceUrl(v2Url, {
      method: 'GET',
      userAgentPreset: 'docker',
      timeoutMs,
      allowPrivate,
      verifyTls,
      followHtmlRedirects: false,
      includeDns: true,
      maxHops: 5,
    });

    const providerSet = new Set(results.v2Check.providers || []);

    if (repository) {
      let authToken = null;
      const lastV2 = results.v2Check.hops[results.v2Check.hops.length - 1];
      const wwwAuth = lastV2?.headers?.['www-authenticate'];
      if (lastV2?.statusCode === 401 && wwwAuth && wwwAuth.toLowerCase().startsWith('bearer ')) {
        const realmMatch = wwwAuth.match(/realm="([^"]+)"/i);
        const serviceMatch = wwwAuth.match(/service="([^"]+)"/i);
        if (realmMatch) {
          try {
            const tokenUrl = assertHttpUrl(realmMatch[1]);
            if (serviceMatch) tokenUrl.searchParams.set('service', serviceMatch[1]);
            tokenUrl.searchParams.set('scope', `repository:${repository}:pull`);
            const data = await performSafeJsonGet(tokenUrl.toString(), {
              headers: { 'User-Agent': USER_AGENT_PRESETS.docker, Accept: 'application/json' },
              timeoutMs,
              verifyTls,
              allowPrivate,
            });
            authToken = data?.token || data?.access_token || null;
          } catch {
            // Ignore unsafe/unreachable auth realms
          }
        }
      }

      const manifestUrl = assertHttpUrl(`https://${registryHost}/v2/${repository}/manifests/${reference}`).toString();
      const manifestHeaders = {
        'User-Agent': USER_AGENT_PRESETS.docker,
        Accept:
          'application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json',
      };
      if (authToken) {
        manifestHeaders.Authorization = `Bearer ${authToken}`;
      }

      const manifestSteps = [];
      let currentUrl = manifestUrl;
      let manifestJson = null;

      for (let i = 0; i < 6; i++) {
        const res = await performSingleRequest({
          url: currentUrl,
          method: 'GET',
          headers: manifestHeaders,
          timeoutMs,
          verifyTls,
          allowPrivate,
          readHtmlBody: false,
          forceReadBody: true,
          maxBodyBytes: MAX_JSON_BYTES,
        });
        const host = new URL(currentUrl).hostname;
        const providers = detectProvider(host, res.headers);
        providers.forEach((p) => providerSet.add(p));

        let nextUrl = null;
        if (REDIRECT_STATUSES.has(res.statusCode) && res.location) {
          try {
            nextUrl = assertHttpUrl(new URL(res.location, currentUrl).toString()).toString();
          } catch {
            nextUrl = null;
          }
        }

        manifestSteps.push({
          index: i + 1,
          url: currentUrl,
          host: new URL(currentUrl).host,
          statusCode: res.statusCode,
          statusMessage: res.statusMessage,
          nextUrl,
          durationMs: res.durationMs,
          remoteAddress: res.remoteAddress,
          providers,
          keyHeaders: res.keyHeaders,
        });

        if (!nextUrl) {
          if (res.statusCode === 200 && res.bodySnippet && !res.bodyTruncated) {
            try {
              manifestJson = JSON.parse(res.bodySnippet);
            } catch {
              manifestJson = null;
            }
          }
          break;
        }
        // Drop registry Authorization header when leaving the registry origin
        if (new URL(nextUrl).origin !== new URL(currentUrl).origin) {
          delete manifestHeaders.Authorization;
        }
        currentUrl = nextUrl;
      }

      results.manifestTrace = {
        url: manifestUrl,
        hops: manifestSteps,
        finalUrl: manifestSteps[manifestSteps.length - 1]?.url || manifestUrl,
      };

      let targetDigest = null;
      if (manifestJson) {
        if (manifestJson.config?.digest) {
          targetDigest = manifestJson.config.digest;
        } else if (Array.isArray(manifestJson.manifests) && manifestJson.manifests[0]?.digest) {
          const childDigest = manifestJson.manifests[0].digest;
          const childUrl = assertHttpUrl(`https://${registryHost}/v2/${repository}/manifests/${childDigest}`).toString();
          const childHeaders = { ...manifestHeaders };
          if (authToken) childHeaders.Authorization = `Bearer ${authToken}`;
          const childJson = await performSafeJsonGet(childUrl, {
            headers: childHeaders,
            timeoutMs,
            verifyTls,
            allowPrivate,
          });
          targetDigest = childJson?.config?.digest || childJson?.layers?.[0]?.digest || null;
        }
      }

      if (targetDigest && /^sha256:[a-f0-9]{64}$/i.test(targetDigest)) {
        const blobUrl = assertHttpUrl(`https://${registryHost}/v2/${repository}/blobs/${targetDigest}`).toString();
        const blobHeaders = {
          'User-Agent': USER_AGENT_PRESETS.docker,
          Accept: '*/*',
        };
        if (authToken) {
          blobHeaders.Authorization = `Bearer ${authToken}`;
        }

        const blobSteps = [];
        let curBlob = blobUrl;
        for (let i = 0; i < 6; i++) {
          const res = await performSingleRequest({
            url: curBlob,
            method: 'HEAD',
            headers: blobHeaders,
            timeoutMs,
            verifyTls,
            allowPrivate,
            readHtmlBody: false,
          });
          const host = new URL(curBlob).hostname;
          const providers = detectProvider(host, res.headers);
          providers.forEach((p) => providerSet.add(p));

          let nextUrl = null;
          if (REDIRECT_STATUSES.has(res.statusCode) && res.location) {
            try {
              nextUrl = assertHttpUrl(new URL(res.location, curBlob).toString()).toString();
            } catch {
              nextUrl = null;
            }
          }

          blobSteps.push({
            index: i + 1,
            url: curBlob,
            host: new URL(curBlob).host,
            statusCode: res.statusCode,
            statusMessage: res.statusMessage,
            nextUrl,
            durationMs: res.durationMs,
            remoteAddress: res.remoteAddress,
            providers,
            keyHeaders: res.keyHeaders,
          });
          if (!nextUrl) break;
          curBlob = nextUrl;
          delete blobHeaders.Authorization;
        }

        results.blobTrace = {
          digest: targetDigest,
          url: blobUrl,
          hops: blobSteps,
          finalUrl: blobSteps[blobSteps.length - 1]?.url || blobUrl,
        };
      }
    }

    results.providers = Array.from(providerSet);
  } catch (err) {
    results.error = err.message || String(err);
  }

  return results;
}
