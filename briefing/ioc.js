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
      const key = value.replace(/^[^/]+\/\/[^/?#]+/, part => part.toLowerCase());
      return {kind:'URL', key:key === parsed.origin ? key + '/' : key, host};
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

function parseRolling(source, text, now = Date.now()) {
  const rows = new Map();
  let latest = 0;
  const cutoff = now - 48 * 3600000;
  if (source === 'scanner') {
    latest = Date.parse(text.match(/^# Updated: (\S+)/m)?.[1]);
    const lines = text.split(/\r?\n/).filter(line => line.trim() && !line.startsWith('#'));
    if (lines.length !== Number(text.match(/^# Entries: (\d+)/m)?.[1])) throw Error('Incomplete IP list');
    for (const line of lines) {
      if (line.includes(':')) continue;
      const id = identify(line);
      if (id?.kind !== 'IPv4') throw Error('Invalid IP list');
      rows.set(id.key,{...id,label:'Observed by a honeypot. This address may be shared or reassigned.'});
    }
  } else if (source === 'phishunt') {
    const data = JSON.parse(text);
    if (!Array.isArray(data)) throw Error();
    for (const row of data) {
      const time = Date.parse(row.date);
      if (!['low','medium','high','critical'].includes(row.verdict) ||
          !Number.isFinite(time) || time > now + 300000 || time < cutoff ||
          typeof row.url !== 'string' || row.url.length > 4096) continue;
      const id = identify(row.url);
      if (id?.kind !== 'URL') continue;
      latest = Math.max(latest,time);
      rows.set(id.key,{...id,label:'Suspected phishing URL. This is an automated signal, not a confirmed verdict.'});
    }
  }
  if (!Number.isFinite(latest) || latest < cutoff || latest > now + 300000 || !rows.size) throw Error();
  return {rows:[...rows.values()],stamp:new Date(latest).toISOString().slice(0,16).replace('T',' ') + ' UTC'};
}

if (typeof document === 'undefined') module.exports = {identify, parseReport, parseRolling};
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
      item(card,'p',hit.label + (hit.stamp ? ' · Feed snapshot ' + hit.stamp : hit.date ? ' · Detected ' + hit.date : ' · Detection date unavailable'));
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
    addRows(parseReport(new TextDecoder().decode(data), hashes), {title,publisher,link});
  }
  async function fetchRolling(source) {
    const ip = source === 'scanner';
    const output = byId(source);
    try {
      const response = await fetch('https://raw.githubusercontent.com/' + window.rolling[source], {
        credentials:'omit', redirect:'error', referrerPolicy:'no-referrer', cache:'no-store',
        signal:AbortSignal.timeout(20000)
      });
      if (!response.ok) throw Error();
      const text = await response.text();
      if (text.length > 6000000) throw Error();
      const {rows, stamp} = parseRolling(source,text);
      addRows(rows, {stamp, title:ip ? 'Scanner List' : 'Phishing watch',
        publisher:ip ? 'Zen Morro' : 'Phishunt',
        link:ip ? 'https://github.com/zenmorro/Scanner-List' : 'https://phishunt.io/tos/'});
      output.textContent = rows.length.toLocaleString() + (ip ? ' IPv4 addresses · Updated ' : ' URLs · Latest report ') + stamp;
    } catch {
      output.dataset.error = 'true';
      output.textContent = 'Unavailable, invalid or older than 48 hours. Excluded from results.';
      throw Error();
    }
  }
  function addRows(rows, source) {
    for (const row of rows) {
      if (!records.has(row.key)) {
        records.set(row.key,[]);
        counts.set(row.kind,(counts.get(row.kind) || 0)+1);
      }
      records.get(row.key).push({...row,...source});
    }
  }
  const consent = byId('consent');
  consent.checked = false;
  loadButton.hidden = false;
  loadButton.onclick = async () => {
    loadButton.disabled = true;
    const status = byId('progress');
    const queue = ['scanner', ...reports];
    if (consent.checked) queue.splice(1,0,'phishunt');
    else byId('phishunt').textContent = 'Not included. Reload to change your selection.';
    consent.disabled = true;
    const total = queue.length;
    let done = 0;
    status.textContent = 'Loading the selected reports…';
    async function worker() {
      while (queue.length) {
        const report = queue.shift();
        try {
          if (typeof report === 'string') await fetchRolling(report);
          else await fetchReport(report);
        } catch { failed.push(typeof report === 'string' ? report : report[0]); }
        status.textContent = 'Checked ' + (++done) + ' of ' + total + ' files';
      }
    }
    await Promise.all([worker(),worker()]);
    loadButton.hidden = true;
    status.textContent = (total - failed.length) + ' of ' + total + ' files loaded' +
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
