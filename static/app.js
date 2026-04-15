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

let currentAbortController = null;
let isScanning = false;

function setStatus(message) {
  statusEl.textContent = message;
}

function asYesNo(value) {
  return value ? 'Yes' : 'No';
}

function renderTableRows(rows, target) {
  if (!rows.length) {
    target.innerHTML = '<tr><td colspan="6">No results found.</td></tr>';
    return;
  }

  target.innerHTML = rows.map((item) => {
    const ips = item.resolvedIps?.length ? item.resolvedIps.join(', ') : '-';
    const code = item.httpStatus || '-';
    return `
      <tr>
        <td>${item.domain}</td>
        <td>${asYesNo(item.registered)}</td>
        <td>${asYesNo(item.online)}</td>
        <td><span class="risk risk-${item.risk}">${item.risk}</span></td>
        <td>${ips}</td>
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
    const ips = item.resolvedIps?.length ? item.resolvedIps.join(', ') : '-';
    const code = item.httpStatus || '-';
    const decoded = item.decoded || item.domain;
    return `
      <tr>
        <td>${item.domain}</td>
        <td>${asYesNo(item.registered)}</td>
        <td>${asYesNo(item.online)}</td>
        <td><span class="risk risk-${item.risk}">${item.risk}</span></td>
        <td>${ips}</td>
        <td>${code}</td>
        <td>${decoded}</td>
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
      body: JSON.stringify({ domain, scan_tlds: scanTlds, scan_glyphs: scanGlyphs })
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.error || 'Scan failed.');
    }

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
