(() => {
  'use strict';
  const root = document.querySelector('#observable-browser');
  if (!root) return;
  const find = (selector) => root.querySelector(selector);
  const kind = find('[data-observable-kind]');
  const label = find('[data-observable-label]');
  const list = find('[data-observable-list]');
  const status = find('[data-observable-status]');
  const pages = find('.observable-pages');
  const previous = find('[data-observable-prev]');
  const next = find('[data-observable-next]');
  const retry = find('[data-observable-retry]');
  const kinds = new Map(Object.entries({
    ipv4: 'IP addresses', ipv6: 'IP addresses', ipv4_cidr: 'Network ranges', ipv6_cidr: 'Network ranges',
    domain: 'Domains', url: 'URLs', md5: 'File hashes', sha1: 'File hashes', sha256: 'File hashes',
  }));
  const pageSize = 10;
  let rows, loading = false, page = 0;

  function malwareLabel(row) {
    const context = (row.context || '').trim();
    const sources = row.source.split(',');
    let value = '';
    if (sources.includes('malwarebazaar_recent') && context.startsWith('MalwareBazaar:')) {
      value = context.slice('MalwareBazaar:'.length).trim();
    } else if (sources.length === 1 && sources[0] === 'threatfox_export_json' &&
        row.tags.split(',').some((tag) => tag.trim().toLowerCase() === context.toLowerCase())) {
      value = context;
    }
    return /^(unknown\b|n\/a$|none$|malware$|threatfox\b)/i.test(value) ? '' : value;
  }

  function render() {
    if (!rows) return;
    const matches = rows.filter((row) => (!kind.value || kinds.get(row.type) === kind.value) &&
      (!label.value || row.label.toLowerCase() === label.value));
    const start = page * pageSize;
    list.replaceChildren();
    for (const row of matches.slice(start, start + pageSize)) {
      const item = document.createElement('li');
      const link = document.createElement('a');
      link.textContent = row.indicator;
      link.href = '#ioc=' + encodeURIComponent(row.indicator);
      const detail = document.createElement('span');
      detail.textContent = [row.type, row.label, row.source.split(',').join(', ')].filter(Boolean).join(' · ');
      item.append(link, detail);
      list.appendChild(item);
    }
    status.textContent = matches.length
      ? 'Showing ' + (start + 1) + '–' + Math.min(start + pageSize, matches.length) + ' of ' + matches.length.toLocaleString() + ' retained indicators'
      : 'No retained indicators match this type and label.';
    previous.disabled = page === 0;
    next.disabled = start + pageSize >= matches.length;
    pages.hidden = matches.length <= pageSize;
  }

  async function load() {
    if (loading || rows) return;
    loading = true;
    retry.hidden = true;
    status.textContent = 'Loading the published observable collection…';
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
      const response = await fetch('collections/observables.jsonl', { signal: controller.signal });
      if (!response.ok) throw new Error('Unavailable collection');
      const parsed = (await response.text()).split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line))
        .filter((row) => kinds.has(row.type)).map((row) => ({ ...row, label: malwareLabel(row) }));
      const labels = new Map();
      for (const row of parsed) {
        if (row.label) labels.set(row.label.toLowerCase(), row.label);
      }
      for (const [key, name] of [...labels].sort((a, b) => a[0].localeCompare(b[0]))) {
        label.add(new Option(name, key));
      }
      rows = parsed;
      render();
    } catch {
      status.textContent = 'The published collection could not be loaded.';
      retry.hidden = false;
    } finally { clearTimeout(timer); loading = false; }
  }

  for (const control of [label, kind]) control.addEventListener('change', () => { page = 0; render(); });
  previous.addEventListener('click', () => { page--; render(); });
  next.addEventListener('click', () => { page++; render(); });
  root.addEventListener('toggle', () => { if (root.open) load(); });
  retry.addEventListener('click', load);
  if (location.hash === '#observable-browser') root.open = true;
})();
