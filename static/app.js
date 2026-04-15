const form = document.getElementById('scan-form');
const input = document.getElementById('domain-input');
const button = document.getElementById('scan-btn');
const statusEl = document.getElementById('status');
const summaryEl = document.getElementById('summary');
const tldSection = document.getElementById('tld-section');
const glyphSection = document.getElementById('glyph-section');
const tldCount = document.getElementById('tld-count');
const glyphCount = document.getElementById('glyph-count');
const tldBody = document.getElementById('tld-body');
const glyphBody = document.getElementById('glyph-body');
const exportBtn = document.getElementById('export-btn');
const exportFormat = document.getElementById('export-format');
const themeToggle = document.getElementById('theme-toggle');

(function initTheme() {
  const saved = localStorage.getItem('punycheck-theme');
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const theme = saved || (prefersDark ? 'dark' : 'light');
  document.documentElement.setAttribute('data-theme', theme);
  themeToggle.textContent = theme === 'dark' ? '☀️ Light' : '🌙 Dark';
})();

themeToggle.addEventListener('click', () => {
  const current = document.documentElement.getAttribute('data-theme');
  const next = current === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  localStorage.setItem('punycheck-theme', next);
  themeToggle.textContent = next === 'dark' ? '☀️ Light' : '🌙 Dark';
});

let currentAbortController = null;
let isScanning = false;
let latestResult = null;

function setStatus(message) {
  statusEl.textContent = message;
}

function asYesNo(value) {
  if (value === null || value === undefined) {
    return 'Skipped';
  }
  return value ? 'Yes' : 'No';
}

function sanitizeFilenamePart(value) {
  return (value || 'results').replace(/[^a-z0-9.-]+/gi, '_').replace(/^_+|_+$/g, '');
}

function downloadTextFile(filename, mimeType, content) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

function toCsvValue(value) {
  const text = String(value ?? '');
  return `"${text.replace(/"/g, '""')}"`;
}

function buildResultsCsv(result) {
  const rows = [];
  rows.push([
    'category',
    'domain',
    'decoded',
    'registered',
    'online',
    'risk',
    'ips',
    'httpStatus'
  ]);

  const tldRows = result.tldResults || [];
  for (const item of tldRows) {
    rows.push([
      'tld',
      item.domain,
      item.decoded || item.domain,
      asYesNo(item.registered),
      asYesNo(item.online),
      item.risk,
      item.resolveChecked === false ? 'Skipped' : (item.resolvedIps || []).join(';'),
      item.httpChecked === false ? 'Skipped' : (item.httpStatus ?? '')
    ]);
  }

  const glyphRows = result.homoglyphResults || [];
  for (const item of glyphRows) {
    rows.push([
      'homoglyph',
      item.domain,
      item.decoded || item.domain,
      asYesNo(item.registered),
      asYesNo(item.online),
      item.risk,
      item.resolveChecked === false ? 'Skipped' : (item.resolvedIps || []).join(';'),
      item.httpChecked === false ? 'Skipped' : (item.httpStatus ?? '')
    ]);
  }

  return rows.map((line) => line.map(toCsvValue).join(',')).join('\n');
}

function exportLatestResults() {
  if (!latestResult) {
    setStatus('No scan results available yet. Run a scan first.');
    return;
  }

  const stamp = new Date().toISOString().replace(/[:]/g, '-');
  const domainPart = sanitizeFilenamePart(latestResult.ascii || latestResult.input || 'domain');
  const selectedFormat = exportFormat.value;

  if (selectedFormat === 'csv') {
    const csv = buildResultsCsv(latestResult);
    downloadTextFile(`punycheck_${domainPart}_${stamp}.csv`, 'text/csv;charset=utf-8', csv);
    setStatus('Results exported as CSV.');
    return;
  }

  const json = JSON.stringify(latestResult, null, 2);
  downloadTextFile(`punycheck_${domainPart}_${stamp}.json`, 'application/json;charset=utf-8', json);
  setStatus('Results exported as JSON.');
}

exportBtn.addEventListener('click', exportLatestResults);

function renderTableRows(rows, target) {
  if (!rows.length) {
    target.innerHTML = '<tr><td colspan="7">No results found.</td></tr>';
    return;
  }

  target.innerHTML = rows.map((item) => {
    const ips = item.resolveChecked === false ? 'Skipped' : (item.resolvedIps?.length ? item.resolvedIps.join(', ') : '-');
    const code = item.httpChecked === false ? 'Skipped' : (item.httpStatus || '-');
    const decoded = item.decoded || item.domain;
    return `
      <tr>
        <td>${item.domain}</td>
        <td>${decoded}</td>
        <td>${asYesNo(item.registered)}</td>
        <td><span class="risk risk-${item.risk}">${item.risk}</span></td>
        <td>${ips}</td>
        <td>${asYesNo(item.online)}</td>
        <td>${code}</td>
      </tr>
    `;
  }).join('');
}

function renderHomoglyphRows(rows, target) {
  if (!rows.length) {
    target.innerHTML = '<tr><td colspan="7">No results found.</td></tr>';
    return;
  }

  target.innerHTML = rows.map((item) => {
    const ips = item.resolveChecked === false ? 'Skipped' : (item.resolvedIps?.length ? item.resolvedIps.join(', ') : '-');
    const code = item.httpChecked === false ? 'Skipped' : (item.httpStatus || '-');
    const decoded = item.decoded || item.domain;
    return `
      <tr>
        <td>${item.domain}</td>
        <td>${decoded}</td>
        <td>${asYesNo(item.registered)}</td>
        <td><span class="risk risk-${item.risk}">${item.risk}</span></td>
        <td>${ips}</td>
        <td>${asYesNo(item.online)}</td>
        <td>${code}</td>
      </tr>
    `;
  }).join('');
}

function renderSummary(result) {
  const s = result.summary;
  summaryEl.innerHTML = `
    <div class="summary-grid">
      <div class="card"><h3>Input (IDNA)</h3><p>${result.ascii}</p></div>
      <div class="card"><h3>Total TLDs Known</h3><p>${result.tldUniverseCount}</p></div>
      <div class="card"><h3>TLDs Checked</h3><p>${result.checkedTldCount}</p></div>
      <div class="card"><h3>Homoglyphs Checked</h3><p>${result.checkedHomoglyphCount}</p></div>
      <div class="card"><h3>High Risk</h3><p>${s.highRisk}</p></div>
      <div class="card"><h3>Medium Risk</h3><p>${s.mediumRisk}</p></div>
    </div>
  `;
  summaryEl.classList.remove('hidden');
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();

  if (isScanning) {
    if (currentAbortController) {
      currentAbortController.abort();
      isScanning = false;
      button.textContent = 'Analyze';
      button.disabled = false;
      setStatus('Scan stopped by user. Partial results shown above.');
    }
    return;
  }

  const domain = input.value.trim();
  if (!domain) {
    setStatus('Please enter a domain first.');
    return;
  }

  const scanTlds = document.getElementById('scan-tlds').checked;
  const scanGlyphs = document.getElementById('scan-glyphs').checked;
  const checkResolve = document.getElementById('check-resolve').checked;
  const checkPing = document.getElementById('check-ping').checked;
  const checkHttp = document.getElementById('check-http').checked;

  if (!scanTlds && !scanGlyphs) {
    setStatus('Please select at least one scan type (TLDs or Homoglyphs).');
    return;
  }

  button.disabled = true;
  isScanning = true;
  button.textContent = 'Stop';
  const scans = [];
  if (scanTlds) scans.push('TLD permutations');
  if (scanGlyphs) scans.push('homoglyph variants');
  setStatus(`Scanning ${scans.join(' and ')}...`);

  currentAbortController = new AbortController();
  try {
    const response = await fetch('/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      signal: currentAbortController.signal,
      body: JSON.stringify({
        domain,
        scan_tlds: scanTlds,
        scan_glyphs: scanGlyphs,
        check_resolve: checkResolve,
        check_ping: checkPing,
        check_http: checkHttp
      })
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || 'Scan failed.');
    }

    latestResult = data;
    exportBtn.disabled = false;

    renderSummary(data);

    if (data.tldResults) {
      renderTableRows(data.tldResults, tldBody);
      tldCount.textContent = `${data.tldResults.length} checked, ${data.summary.riskyTlds} risky`;
      tldSection.classList.remove('hidden');
    } else {
      tldSection.classList.add('hidden');
    }

    if (data.homoglyphResults) {
      renderHomoglyphRows(data.homoglyphResults, glyphBody);
      glyphCount.textContent = `${data.homoglyphResults.length} checked, ${data.summary.riskyHomoglyphs} risky`;
      glyphSection.classList.remove('hidden');
    } else {
      glyphSection.classList.add('hidden');
    }
    setStatus('Scan complete. Review high and medium-risk domains first.');
  } catch (err) {
    if (err.name === 'AbortError') {
      return;
    }
    setStatus(err.message || 'Unexpected error.');
    summaryEl.classList.add('hidden');
    tldSection.classList.add('hidden');
    glyphSection.classList.add('hidden');
  } finally {
    button.disabled = false;
    isScanning = false;
    button.textContent = 'Analyze';
    currentAbortController = null;
  }
});
