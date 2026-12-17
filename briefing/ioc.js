'use strict';
// Accept exact keys only. No DNS, external navigation, telemetry or URL state.
function identify(raw) {
  const value = raw.trim().replaceAll('[.]', '.').replace(/^hxxp(s?)/i, 'http$1').replace('[:]', ':');
  if (/^[a-f0-9]{64}$/i.test(value)) return {kind:'SHA-256', key:value.toLowerCase()};
  if (/^https?:\/\//i.test(value)) {
    try {
      const parsed = new URL(value);
      if (parsed.username || parsed.password || /[\s\\]/.test(value)) return null;
      const host = identify(parsed.hostname);
      if (!host) return null;
      // Preserve path/query case and escaping rather than merging distinct URLs.
      return {kind:'URL', key:value.replace(/^[^/]+\/\/[^/?#]+/, part => part.toLowerCase()), host};
    } catch { return null; }
  }
  const key = value.toLowerCase().replace(/\.$/, '');
  if (/^[\d.]+$/.test(key)) {
    return key.split('.').length === 4 && key.split('.').every(n => /^(0|[1-9]\d{0,2})$/.test(n) && +n <= 255)
      ? {kind:'IPv4', key} : null;
  }
  if (key.length > 253 || !key.includes('.') ||
      !key.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))) return null;
  return {kind:'Domain', key};
}

function parseReport(text, hashes) {
  const lines = text.trim().split(/\r?\n/);
  if (!hashes && lines.shift() !== 'type,indicator,classification,detected_date') throw Error();
  const rows = [];
  for (const line of lines) {
    const [type, raw, label, date] = hashes ? ['sha256',line,'Malware sample',''] : line.split(',');
    const kind = {domain:'Domain', ip:'IPv4', ipv4:'IPv4', url:'URL', sha256:'SHA-256'}[type];
    const id = identify(raw);
    if (!id || id.kind !== kind || !label || (!hashes && !/^\d{4}-\d\d-\d\d$/.test(date))) throw Error();
    rows.push({...id, label, date});
  }
  if (!rows.length) throw Error();
  return rows;
}

if (typeof document === 'undefined') module.exports = {identify, parseReport};
else {
  const byId = name => document.getElementById(name);
  const input = byId('indicator'), result = byId('result'), loadButton = byId('fetch');
  const records = new Map(), counts = new Map(), failed = [];
  const reports = window.reportFiles;
  const item = (parent, tag, value) => {
    const node = document.createElement(tag);
    node.textContent = value;
    parent.append(node);
    return node;
  };
  function render() {
    result.replaceChildren();
    if (!input.value.trim()) return;
    const id = identify(input.value);
    if (!id) {
      item(result,'p','Enter one IPv4 address, domain, HTTP or HTTPS URL, or 64-character SHA-256 hash.');
      return;
    }
    const direct = records.get(id.key) || [];
    const related = id.host ? records.get(id.host.key) || [] : [];
    item(result,'small',id.kind + ' · ' + (failed.length ? 'Partial coverage' : 'Selected reports'));
    item(result,'h2',direct.length ? 'Exact match' : related.length ? 'Host match only' : 'No match in the loaded reports');
    if (related.length) item(result,'p','A host listing alone does not identify this particular URL.');
    for (const hit of [...direct, ...related]) {
      const card = item(result,'article','');
      item(card,'small',(hit.kind === id.kind ? 'Exact' : 'Host only') + ' · ' + hit.publisher);
      item(card,'h3',hit.title);
      item(card,'p',hit.label + (hit.date ? ' · Detected ' + hit.date : ' · Detection date unavailable'));
      const link = item(card,'a','Source report ↗');
      link.href = hit.link;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
    }
    item(result,'p','A historical listing cannot confirm an infection. A missing match does not mean the item is safe.');
  }
  async function fetchReport([title,path,digest]) {
    const response = await fetch('https://raw.githubusercontent.com/' + path, {
      credentials:'omit', redirect:'error', cache:'no-store', referrerPolicy:'no-referrer',
      signal:AbortSignal.timeout(20000)
    });
    if (!response.ok) throw Error();
    const data = await response.arrayBuffer();
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256',data));
    if (Array.from(hash, x => x.toString(16).padStart(2,'0')).join('') !== digest) throw Error();
    const hashes = path.startsWith('eset/');
    const publisher = hashes ? 'ESET' : 'Infoblox';
    const link = 'https://github.com/' + path.replace(/^([^/]+\/[^/]+)\//,'$1/blob/');
    for (const row of parseReport(new TextDecoder().decode(data), hashes)) {
      if (!records.has(row.key)) {
        records.set(row.key,[]);
        counts.set(row.kind,(counts.get(row.kind) || 0)+1);
      }
      records.get(row.key).push({...row,title,publisher,link});
    }
  }
  loadButton.hidden = false;
  loadButton.onclick = async () => {
    loadButton.disabled = true;
    const status = byId('progress');
    const queue = reports.slice();
    let done = 0;
    status.textContent = 'Loading the selected reports…';
    async function worker() {
      while (queue.length) {
        const report = queue.shift();
        try { await fetchReport(report); } catch { failed.push(report[0]); }
        status.textContent = 'Checked ' + (++done) + ' of ' + reports.length + ' files';
      }
    }
    await Promise.all([worker(),worker()]);
    loadButton.hidden = true;
    status.textContent = (reports.length - failed.length) + ' of ' + reports.length + ' files loaded' +
      (failed.length ? ' · Unavailable or invalid: ' + failed.join(', ') : '');
    if (!records.size) return;
    byId('search').hidden = false;
    for (const [kind,count] of [...counts].sort((a,b)=>b[1]-a[1])) {
      const box = item(byId('coverage'),'div','');
      item(box,'small',kind);
      item(box,'b',count.toLocaleString());
      const meter = item(box,'span','');
      meter.style.width = (100*count/records.size)+'%';
    }
    input.addEventListener('input',render);
    byId('clear').onclick = () => { input.value = ''; render(); input.focus(); };
    input.focus({preventScroll:true});
  };
}
