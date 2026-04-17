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

function formatRegistration(item) {
  if (item.resolveChecked === false) {
    return 'Skipped';
  }
  if (item.registrationLookupChecked === false) {
    return item.registered ? 'Yes (lookup off)' : 'No';
  }
  if (!item.registered) {
    return 'No';
  }
  if (item.registrationDate) {
    const parsed = new Date(item.registrationDate);
    if (!Number.isNaN(parsed.getTime())) {
      return parsed.toISOString().slice(0, 10);
    }
    return item.registrationDate;
  }
  return 'Yes (date unavailable)';
}

function getParsedRegistrationDate(item) {
  if (!item || !item.registered || !item.registrationDate) {
    return null;
  }
  const parsed = new Date(item.registrationDate);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  return parsed;
}

function isBabyDomain(item) {
  const registeredOn = getParsedRegistrationDate(item);
  if (!registeredOn) {
    return false;
  }
  const ageMs = Date.now() - registeredOn.getTime();
  if (ageMs < 0) {
    return false;
  }
  const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
  return ageMs < thirtyDaysMs;
}

function renderIpsCell(item) {
  if (item.resolveChecked === false) {
    return 'Skipped';
  }
  const ips = item.resolvedIps || [];
  if (!ips.length) {
    return '-';
  }
  const malicious = new Set(item.maliciousIps || []);
  return ips.map((ip) => {
    const cls = malicious.has(ip) ? 'ip-malicious' : 'ip-normal';
    return `<span class="${cls}">${ip}</span>`;
  }).join(', ');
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
      formatRegistration(item),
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
      formatRegistration(item),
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
    const ips = renderIpsCell(item);
    const code = item.httpChecked === false ? 'Skipped' : (item.httpStatus || '-');
    const decoded = item.decoded || item.domain;
    const registeredClass = isBabyDomain(item) ? 'registered-baby' : '';
    return `
      <tr>
        <td>${item.domain}</td>
        <td>${decoded}</td>
        <td><span class="${registeredClass}">${formatRegistration(item)}</span></td>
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
    const ips = renderIpsCell(item);
    const code = item.httpChecked === false ? 'Skipped' : (item.httpStatus || '-');
    const decoded = item.decoded || item.domain;
    const registeredClass = isBabyDomain(item) ? 'registered-baby' : '';
    return `
      <tr>
        <td>${item.domain}</td>
        <td>${decoded}</td>
        <td><span class="${registeredClass}">${formatRegistration(item)}</span></td>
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
  const tldScope = result.tldScope || { main: false, all: false };
  const activeScope = [];
  if (tldScope.main) activeScope.push('Main');
  if (tldScope.all) activeScope.push('All');
  const scopeText = activeScope.length ? activeScope.join(' + ') : 'Disabled';
  summaryEl.innerHTML = `
    <div class="summary-grid">
      <div class="card"><h3>Input (IDNA)</h3><p>${result.ascii}</p></div>
      <div class="card"><h3>Main TLDs</h3><p>${result.mainTldUniverseCount ?? '-'}</p></div>
      <div class="card"><h3>All TLDs</h3><p>${result.allTldUniverseCount ?? '-'}</p></div>
      <div class="card"><h3>TLD Scope</h3><p>${scopeText}</p></div>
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
  const includeMainTlds = document.getElementById('include-main-tlds').checked;
  const includeAllTlds = document.getElementById('include-all-tlds').checked;
  const scanGlyphs = document.getElementById('scan-glyphs').checked;
  const checkResolve = document.getElementById('check-resolve').checked;
  const checkPing = document.getElementById('check-ping').checked;
  const checkHttp = document.getElementById('check-http').checked;
  const checkRegisteredOn = document.getElementById('check-registered-on').checked;
  const checkIpReputation = document.getElementById('check-ip-reputation').checked;

  if (!scanTlds && !scanGlyphs) {
    setStatus('Please select at least one scan type (TLDs or Homoglyphs).');
    return;
  }

  if (scanTlds && !includeMainTlds && !includeAllTlds) {
    setStatus('Please select at least one TLD scope: Main TLDs or All TLDs.');
    return;
  }

  button.disabled = true;
  isScanning = true;
  button.textContent = 'Stop';
  const scans = [];
  if (scanTlds) {
    const scopes = [];
    if (includeMainTlds) scopes.push('main');
    if (includeAllTlds) scopes.push('all');
    scans.push(`TLD permutations (${scopes.join(' + ')})`);
  }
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
        include_main_tlds: includeMainTlds,
        include_all_tlds: includeAllTlds,
        scan_glyphs: scanGlyphs,
        check_resolve: checkResolve,
        check_ping: checkPing,
        check_http: checkHttp,
        check_registered_on: checkRegisteredOn,
        check_ip_reputation: checkIpReputation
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
