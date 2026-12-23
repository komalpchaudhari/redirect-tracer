const STORAGE_HISTORY_KEY = 'redirectlens.history.v1';
const STORAGE_THEME_KEY = 'redirectlens.theme';

let lastSingleResult = null;
let lastBatchResult = null;
let lastOciResult = null;

// --- DOM helpers ---
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function safeHref(url) {
  try {
    const parsed = new URL(String(url || ''));
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return escapeHtml(parsed.toString());
    }
  } catch {
    // ignore invalid url
  }
  return '#';
}

function showToast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => {
    el.hidden = true;
  }, 2200);
}

async function copyText(text, label = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label);
  } catch {
    showToast('Copy failed');
  }
}

function downloadJson(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function statusBadgeClass(code) {
  if (!code) return 'badge-err';
  if (code >= 200 && code < 300) return 'badge-ok';
  if (code >= 300 && code < 400) return 'badge-redir';
  if (code >= 400 && code < 500) return 'badge-warn';
  return 'badge-err';
}

function setLoading(btn, loading) {
  btn.disabled = loading;
  const spinner = btn.querySelector('.spinner');
  if (spinner) spinner.hidden = !loading;
}

function showError(msg) {
  const el = $('#errorBanner');
  if (!msg) {
    el.hidden = true;
    el.textContent = '';
    return;
  }
  el.textContent = msg;
  el.hidden = false;
}

// --- Theme ---
function applyTheme(theme) {
  if (theme === 'dark' || theme === 'light') {
    document.documentElement.setAttribute('data-theme', theme);
  } else {
    document.documentElement.removeAttribute('data-theme');
  }
}

const savedTheme = localStorage.getItem(STORAGE_THEME_KEY);
if (savedTheme) applyTheme(savedTheme);

$('#themeToggle').addEventListener('click', () => {
  const current = document.documentElement.getAttribute('data-theme');
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const isDark = current ? current === 'dark' : prefersDark;
  const next = isDark ? 'light' : 'dark';
  applyTheme(next);
  localStorage.setItem(STORAGE_THEME_KEY, next);
});

// --- Tabs ---
function updateEmptyState() {
  const anyVisible =
    !$('#singleResults').hidden ||
    !$('#batchResults').hidden ||
    !$('#ociResults').hidden;
  const feat = $('#featuresGrid');
  if (feat) feat.hidden = anyVisible;
}

function switchMode(mode) {
  showError('');
  $$('.tab-btn').forEach((btn) => {
    const active = btn.dataset.mode === mode;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  $('#panel-single').hidden = mode !== 'single';
  $('#panel-batch').hidden = mode !== 'batch';
  $('#panel-oci').hidden = mode !== 'oci';

  $('#singleResults').hidden = mode !== 'single' || !lastSingleResult;
  $('#batchResults').hidden = mode !== 'batch' || !lastBatchResult;
  $('#ociResults').hidden = mode !== 'oci' || !lastOciResult;
  updateEmptyState();
}

$$('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchMode(btn.dataset.mode));
});

// --- Presets ---
$$('[data-preset]').forEach((chip) => {
  chip.addEventListener('click', () => {
    $('#urlInput').value = chip.dataset.preset;
    $('#singleForm').requestSubmit();
  });
});

$$('[data-oci-preset]').forEach((chip) => {
  chip.addEventListener('click', () => {
    $('#ociInput').value = chip.dataset.ociPreset;
    $('#ociForm').requestSubmit();
  });
});

// --- History ---
function loadHistory() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_HISTORY_KEY) || '[]');
  } catch {
    return [];
  }
}

function saveHistoryItem(result) {
  const items = loadHistory().filter((x) => x.inputUrl !== result.inputUrl);
  items.unshift({
    inputUrl: result.inputUrl,
    finalUrl: result.finalUrl,
    finalStatus: result.finalStatus,
    redirectCount: result.redirectCount,
    totalDurationMs: result.totalDurationMs,
    tracedAt: result.tracedAt,
  });
  localStorage.setItem(STORAGE_HISTORY_KEY, JSON.stringify(items.slice(0, 12)));
  renderHistory();
}

function renderHistory() {
  const items = loadHistory();
  const sec = $('#historySection');
  const list = $('#historyList');
  if (items.length === 0) {
    sec.hidden = true;
    list.innerHTML = '';
    return;
  }
  sec.hidden = false;
  list.innerHTML = items
    .map(
      (item) => `
      <button type="button" class="history-item" data-rerun="${escapeHtml(item.inputUrl)}">
        <span class="history-urls">${escapeHtml(item.inputUrl)} → ${escapeHtml(item.finalUrl || '—')}</span>
        <span class="history-meta">
          <span class="badge ${statusBadgeClass(item.finalStatus)}">${escapeHtml(item.finalStatus ?? 'ERR')}</span>
          <span>${item.redirectCount ?? 0} redir</span>
          <span>${item.totalDurationMs ?? 0} ms</span>
        </span>
      </button>
    `
    )
    .join('');

  list.querySelectorAll('[data-rerun]').forEach((el) => {
    el.addEventListener('click', () => {
      switchMode('single');
      $('#urlInput').value = el.dataset.rerun;
      $('#singleForm').requestSubmit();
    });
  });
}

$('#clearHistoryBtn').addEventListener('click', () => {
  localStorage.removeItem(STORAGE_HISTORY_KEY);
  renderHistory();
});

renderHistory();

// --- Single Trace ---
function getSingleOptions() {
  return {
    method: $('#methodSelect').value,
    userAgentPreset: $('#uaSelect').value,
    maxHops: Number($('#maxHopsInput').value) || 15,
    timeoutMs: Number($('#timeoutInput').value) || 10000,
    followHtmlRedirects: $('#followHtmlCheck').checked,
    includeDns: $('#includeDnsCheck').checked,
    verifyTls: $('#verifyTlsCheck').checked,
    allowPrivate: $('#allowPrivateCheck').checked,
  };
}

function buildCurlCommand(result) {
  const method = result.options?.method || 'GET';
  return `curl -iL -X ${method} '${result.normalizedUrl || result.inputUrl}'`;
}

function buildFlowStrip(hops) {
  if (!hops || hops.length === 0) return '';
  const parts = [];
  hops.forEach((h, idx) => {
    const isFinal = idx === hops.length - 1 && !h.nextUrl;
    parts.push(`<span class="flow-node ${isFinal ? 'flow-node-final' : ''}">${escapeHtml(h.host || h.hostname)}</span>`);
    if (h.nextUrl) {
      const label = h.redirectType === 'meta-refresh' ? 'meta' : h.redirectType === 'js-redirect' ? 'js' : String(h.statusCode || '');
      parts.push(`<span class="flow-arrow">→ <span>${escapeHtml(label)}</span> →</span>`);
    }
  });
  return `<div class="flow-strip" aria-label="Redirect host flow">${parts.join('')}</div>`;
}

function renderSingleResult(res) {
  lastSingleResult = res;
  const container = $('#singleResults');
  container.hidden = false;
  updateEmptyState();

  const warnings = [];
  if (res.usedHttpFallback) {
    warnings.push('HTTPS failed on the initial hop; automatically fell back to HTTP.');
  }
  if (res.loopDetected) {
    warnings.push('Redirect loop detected — tracing stopped to prevent infinite recursion.');
  }
  if (res.maxHopsExceeded) {
    warnings.push(`Reached maximum hop limit (${res.options?.maxHops}). Increase Max Hops to continue.`);
  }
  if (res.error) {
    warnings.push(`Error encountered: ${res.error}`);
  }

  const providerBadges = (res.providers || [])
    .map((p) => `<span class="badge badge-provider">${escapeHtml(p)}</span>`)
    .join('');

  const hopsHtml = (res.hops || [])
    .map((hop, idx) => {
      const isFinal = idx === res.hops.length - 1 && !hop.nextUrl && !hop.error;
      const isErr = Boolean(hop.error);
      const cls = isErr ? 'hop-card is-error' : isFinal ? 'hop-card is-final' : 'hop-card';

      const hopProviders = (hop.providers || [])
        .map((p) => `<span class="badge badge-provider">${escapeHtml(p)}</span>`)
        .join('');

      const allHeaderRows = Object.entries(hop.headers || {})
        .map(([k, v]) => `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(v)}</td></tr>`)
        .join('');

      const metaParts = [];
      if (hop.remoteAddress) metaParts.push(`<span>IP: <code>${escapeHtml(hop.remoteAddress)}</code></span>`);
      if (hop.headers?.server) metaParts.push(`<span>Server: <code>${escapeHtml(hop.headers.server)}</code></span>`);
      if (hop.headers?.['content-type']) metaParts.push(`<span>Type: <code>${escapeHtml(hop.headers['content-type'].split(';')[0])}</code></span>`);
      if (hop.tls?.protocol) {
        const tlsLabel = hop.tls.issuerO ? `${hop.tls.protocol} (${hop.tls.issuerO})` : hop.tls.protocol;
        metaParts.push(`<span>TLS: <code>${escapeHtml(tlsLabel)}</code></span>`);
      }

      const connector = hop.nextUrl
        ? `<div class="hop-connector">
            <span class="badge badge-info">${escapeHtml(hop.redirectType === 'meta-refresh' ? 'META REFRESH' : hop.redirectType === 'js-redirect' ? 'JS REDIRECT' : `HTTP ${hop.statusCode}`)}</span>
            ${hop.crossOrigin ? '<span class="badge badge-warn">Cross-Origin</span>' : '<span class="badge badge-neutral">Same Origin</span>'}
            <span>Redirects to next hop</span>
          </div>`
        : '';

      return `
        <div class="hop-wrapper">
          <div class="${cls}">
            <div class="hop-head">
              <div class="hop-head-left">
                <span class="hop-index">${hop.index}</span>
                <span class="hop-method">${escapeHtml(hop.method)}</span>
                <span class="badge ${statusBadgeClass(hop.statusCode)}">${escapeHtml(hop.statusCode ? `${hop.statusCode} ${hop.statusMessage || ''}` : 'ERROR')}</span>
                ${isFinal ? '<span class="badge badge-ok">Final Destination</span>' : ''}
                ${hopProviders}
              </div>
              <span class="hop-timing">${hop.durationMs ?? 0} ms</span>
            </div>
            <div class="hop-url">
              <a href="${safeHref(hop.url)}" target="_blank" rel="noopener noreferrer nofollow">${escapeHtml(hop.url)}</a>
              <button type="button" class="btn btn-ghost btn-sm copy-inline" data-copy="${escapeHtml(hop.url)}">Copy</button>
            </div>
            ${metaParts.length ? `<div class="hop-meta">${metaParts.join('')}</div>` : ''}
            ${hop.error ? `<div class="banner banner-error" style="margin:8px 0 0">${escapeHtml(hop.error)}</div>` : ''}
            ${hop.rawLocation ? `<div class="hop-location"><strong>Location:</strong> ${escapeHtml(hop.rawLocation)}</div>` : ''}
            ${
              allHeaderRows
                ? `<details class="hop-headers-details">
                    <summary>Response Headers (${Object.keys(hop.headers).length})</summary>
                    <table class="headers-table"><tbody>${allHeaderRows}</tbody></table>
                  </details>`
                : ''
            }
          </div>
          ${connector}
        </div>
      `;
    })
    .join('');

  const dnsHtml =
    res.dns && res.dns.length
      ? `
      <div class="card">
        <div class="section-head">
          <h2>DNS &amp; CNAME Resolution</h2>
        </div>
        <div class="dns-grid">
          ${res.dns
            .map((d) => {
              const cnames = (d.cnames || [])
                .map((c) => `<div>${escapeHtml(c.from)} → <strong>${escapeHtml(c.to)}</strong></div>`)
                .join('');
              const ips = [...(d.ipv4 || []), ...(d.ipv6 || [])].join(', ');
              const prov = (d.providers || [])
                .map((p) => `<span class="badge badge-provider">${escapeHtml(p)}</span>`)
                .join(' ');
              return `
                <div class="dns-card">
                  <div class="dns-host">${escapeHtml(d.hostname)} ${prov}</div>
                  ${cnames ? `<div class="cname-chain">${cnames}</div>` : '<div class="cname-chain">No CNAME alias (direct record)</div>'}
                  <div class="ip-list">${ips ? `IPs: ${escapeHtml(ips)}` : d.error ? `Lookup error: ${escapeHtml(d.error)}` : 'No A/AAAA records found'}</div>
                </div>
              `;
            })
            .join('')}
        </div>
      </div>`
      : '';

  container.innerHTML = `
    ${warnings.map((w) => `<div class="banner banner-warn">${escapeHtml(w)}</div>`).join('')}

    <div class="summary-hero">
      <div class="summary-top">
        <div>
          <div class="summary-dest-label">Final Backend Destination</div>
          <a class="summary-dest-url" href="${safeHref(res.finalUrl)}" target="_blank" rel="noopener noreferrer nofollow">${escapeHtml(res.finalUrl)}</a>
        </div>
        <div class="summary-actions">
          <button type="button" class="btn btn-secondary" id="copyFinalBtn">Copy Final URL</button>
          <button type="button" class="btn btn-secondary" id="copyCurlBtn">Copy cURL</button>
          <button type="button" class="btn btn-secondary" id="exportJsonBtn">Export JSON</button>
        </div>
      </div>

      ${buildFlowStrip(res.hops)}

      <div class="metrics-grid">
        <div class="metric">
          <span class="metric-label">Final Status</span>
          <span class="metric-value"><span class="badge ${statusBadgeClass(res.finalStatus)}">${escapeHtml(res.finalStatus ? `${res.finalStatus} ${res.finalStatusMessage || ''}` : 'ERROR')}</span></span>
        </div>
        <div class="metric">
          <span class="metric-label">Redirects</span>
          <span class="metric-value">${res.redirectCount} (${res.totalHops} ${res.totalHops === 1 ? 'hop' : 'hops'})</span>
        </div>
        <div class="metric">
          <span class="metric-label">Total Time</span>
          <span class="metric-value">${res.totalDurationMs} ms</span>
        </div>
        <div class="metric">
          <span class="metric-label">Domain Changed</span>
          <span class="metric-value">${res.changedDomain ? 'Yes' : 'No'}</span>
        </div>
      </div>

      ${providerBadges ? `<div class="provider-list">${providerBadges}</div>` : ''}
    </div>

    <div class="card">
      <div class="section-head">
        <h2>Redirect Chain (${res.totalHops} ${res.totalHops === 1 ? 'hop' : 'hops'})</h2>
      </div>
      <div class="timeline">${hopsHtml}</div>
    </div>

    ${dnsHtml}
  `;

  $('#copyFinalBtn')?.addEventListener('click', () => copyText(res.finalUrl, 'Final URL copied'));
  $('#copyCurlBtn')?.addEventListener('click', () => copyText(buildCurlCommand(res), 'cURL command copied'));
  $('#exportJsonBtn')?.addEventListener('click', () => downloadJson('redirect-trace.json', res));
  container.querySelectorAll('.copy-inline').forEach((btn) => {
    btn.addEventListener('click', () => copyText(btn.dataset.copy, 'URL copied'));
  });
}

$('#singleForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const url = $('#urlInput').value.trim();
  if (!url) {
    showError('Please enter a URL or domain to trace.');
    return;
  }
  showError('');
  const btn = $('#traceBtn');
  setLoading(btn, true);
  try {
    const resp = await fetch('/api/trace', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url, options: getSingleOptions() }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      throw new Error(data.error || 'Failed to trace URL');
    }
    renderSingleResult(data);
    saveHistoryItem(data);
  } catch (err) {
    showError(err.message || 'Network error while tracing URL');
  } finally {
    setLoading(btn, false);
  }
});

// --- Batch Trace ---
function renderBatchResult(data) {
  lastBatchResult = data;
  const container = $('#batchResults');
  container.hidden = false;
  updateEmptyState();

  const rows = (data.results || [])
    .map((r) => {
      const prov = (r.providers || []).join(', ') || '—';
      return `
        <tr>
          <td class="mono-cell">${escapeHtml(r.inputUrl)}</td>
          <td class="mono-cell">${r.finalUrl ? `<a href="${safeHref(r.finalUrl)}" target="_blank" rel="noopener noreferrer nofollow">${escapeHtml(r.finalUrl)}</a>` : '—'}</td>
          <td><span class="badge ${statusBadgeClass(r.finalStatus)}">${escapeHtml(r.finalStatus ?? 'ERR')}</span></td>
          <td>${r.redirectCount ?? 0}</td>
          <td>${r.totalDurationMs ?? 0} ms</td>
          <td>${escapeHtml(prov)}</td>
          <td><button type="button" class="btn btn-secondary btn-sm inspect-btn" data-inspect="${escapeHtml(r.inputUrl)}">Inspect</button></td>
        </tr>
      `;
    })
    .join('');

  container.innerHTML = `
    <div class="card">
      <div class="section-head">
        <h2>Batch Results (${data.count})</h2>
        <button type="button" class="btn btn-secondary btn-sm" id="exportBatchBtn">Export JSON</button>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Input URL</th>
              <th>Final Destination</th>
              <th>Status</th>
              <th>Redirects</th>
              <th>Time</th>
              <th>Providers</th>
              <th></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;

  $('#exportBatchBtn')?.addEventListener('click', () => downloadJson('batch-redirect-trace.json', data));
  container.querySelectorAll('.inspect-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      switchMode('single');
      $('#urlInput').value = btn.dataset.inspect;
      $('#singleForm').requestSubmit();
    });
  });
}

$('#batchForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const urls = $('#batchInput')
    .value.split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  if (urls.length === 0) {
    showError('Enter at least one URL (one per line).');
    return;
  }
  showError('');
  const btn = $('#batchBtn');
  setLoading(btn, true);
  try {
    const resp = await fetch('/api/batch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        urls,
        options: { includeDns: $('#batchDnsCheck').checked },
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'Batch trace failed');
    renderBatchResult(data);
  } catch (err) {
    showError(err.message || 'Network error');
  } finally {
    setLoading(btn, false);
  }
});

// --- OCI Registry Probe ---
function renderHopsMini(hops) {
  if (!hops || hops.length === 0) return '<p class="hop-meta">No hops recorded.</p>';
  return hops
    .map(
      (h, idx) => `
      <div class="hop-wrapper">
        <div class="hop-card ${idx === hops.length - 1 && !h.nextUrl ? 'is-final' : ''}">
          <div class="hop-head">
            <div class="hop-head-left">
              <span class="hop-index">${h.index}</span>
              <span class="badge ${statusBadgeClass(h.statusCode)}">${escapeHtml(h.statusCode ? `${h.statusCode} ${h.statusMessage || ''}` : 'ERR')}</span>
              ${(h.providers || []).map((p) => `<span class="badge badge-provider">${escapeHtml(p)}</span>`).join('')}
            </div>
            <span class="hop-timing">${h.durationMs ?? 0} ms</span>
          </div>
          <div class="hop-url">${escapeHtml(h.url)}</div>
          ${h.remoteAddress ? `<div class="hop-meta"><span>IP: <code>${escapeHtml(h.remoteAddress)}</code></span></div>` : ''}
        </div>
        ${h.nextUrl ? `<div class="hop-connector"><span class="badge badge-info">HTTP ${escapeHtml(h.statusCode)}</span><span>Redirects to storage/backend</span></div>` : ''}
      </div>
    `
    )
    .join('');
}

function renderOciResult(res) {
  lastOciResult = res;
  const container = $('#ociResults');
  container.hidden = false;
  updateEmptyState();

  const provs = (res.providers || [])
    .map((p) => `<span class="badge badge-provider">${escapeHtml(p)}</span>`)
    .join('');

  container.innerHTML = `
    ${res.error ? `<div class="banner banner-error">${escapeHtml(res.error)}</div>` : ''}
    <div class="summary-hero">
      <div class="summary-top">
        <div>
          <div class="summary-dest-label">Container Registry Probe</div>
          <div class="summary-dest-url">${escapeHtml(res.registryHost)}${res.repository ? `/${escapeHtml(res.repository)}:${escapeHtml(res.reference)}` : ''}</div>
        </div>
        <button type="button" class="btn btn-secondary" id="exportOciBtn">Export JSON</button>
      </div>
      ${provs ? `<div class="provider-list">${provs}</div>` : ''}
    </div>

    ${
      res.v2Check
        ? `<div class="card oci-stage">
            <div class="section-head"><h2>1. Registry API Check (/v2/)</h2></div>
            <div class="timeline">${renderHopsMini(res.v2Check.hops)}</div>
          </div>`
        : ''
    }

    ${
      res.manifestTrace
        ? `<div class="card oci-stage">
            <div class="section-head"><h2>2. Manifest Request Trace</h2></div>
            <div class="timeline">${renderHopsMini(res.manifestTrace.hops)}</div>
          </div>`
        : ''
    }

    ${
      res.blobTrace
        ? `<div class="card oci-stage">
            <div class="section-head"><h2>3. Blob Storage Redirect (${escapeHtml(res.blobTrace.digest.slice(0, 19))}…)</h2></div>
            <div class="timeline">${renderHopsMini(res.blobTrace.hops)}</div>
          </div>`
        : ''
    }
  `;

  $('#exportOciBtn')?.addEventListener('click', () => downloadJson('oci-redirect-probe.json', res));
}

$('#ociForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const image = $('#ociInput').value.trim();
  if (!image) {
    showError('Please enter a container registry or image reference.');
    return;
  }
  showError('');
  const btn = $('#ociBtn');
  setLoading(btn, true);
  try {
    const resp = await fetch('/api/oci-probe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ image }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || 'OCI probe failed');
    renderOciResult(data);
  } catch (err) {
    showError(err.message || 'Network error');
  } finally {
    setLoading(btn, false);
  }
});
