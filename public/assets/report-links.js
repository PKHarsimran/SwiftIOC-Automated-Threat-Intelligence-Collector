/* Published relationships only. Matching keeps indicator types and URL path case. */
(() => {
  const root = document.querySelector('[data-campaign-root]');
  if (!root) return;
  const get = name => root.querySelector('[data-link-' + name + ']');
  const reader = get('reader'), query = get('query'), path = get('path');
  const modes = [...root.querySelectorAll('[data-link-mode]')];
  const key = (type, value) => type + ':' + window.SwiftIOCCore.canonicalIndicator(value, type);
  const text = (host, tag, value) => {
    const node = document.createElement(tag);
    node.textContent = value;
    host.appendChild(node);
    return node;
  };
  let mode = 'reports', exactLabel = '', rows, matches = [], index = 0, exact = '', loading = false, warning = '';
  function build(model, evidence, files) {
    const items = new Map();
    const item = (type, value) => {
      const id = key(type, value);
      if (!items.has(id)) items.set(id, { id, type, value, groups: new Set(), hashes: new Set(), aliases: new Set() });
      return items.get(id);
    };
    for (const record of model?.records || []) {
      if (record.kind !== 'iocs') continue;
      const row = item(record.type, record.value);
      record.groups.forEach(group => row.groups.add(group));
    }
    for (const [identity, label] of Object.entries(evidence?.labels || {})) {
      const split = identity.indexOf(':');
      if (split < 1 || !Array.isArray(label) || !label[0]) continue;
      item(identity.slice(0, split), identity.slice(split + 1)).label = label;
    }
    for (const link of files?.hash_audit?.links || []) {
      if (!link.sha256 || !link.indicator || !link.type) continue;
      const file = item('sha256', link.sha256);
      const original = item(link.type, link.indicator);
      const label = link.malware_label;
      if (!file.label && label?.name && label.source === 'MalwareBazaar') {
        file.label = [label.name, label.source, label.checked_at];
      }
      if (file !== original && link.basis === 'MalwareBazaar same-file hashes') {
        file.aliases.add(original);
        original.aliases.add(file);
      }
      for (const name of link.groups || []) original.groups.add(name);
    }
    for (const link of files?.delivery || []) {
      if (!link.url || !link.sha256) continue;
      const file = items.get(key('sha256', link.sha256));
      if (file) item('url', link.url).hashes.add(file);
    }
    const result = [];
    for (const row of items.values()) {
      const groups = new Set(row.groups);
      const labels = new Set(row.label ? [row.label[0]] : []);
      for (const other of [...row.aliases, ...row.hashes]) {
        other.groups.forEach(name => groups.add(name));
        if (other.label) labels.add(other.label[0]);
        if (row.hashes.has(other)) for (const alias of other.aliases) alias.groups.forEach(name => groups.add(name));
      }
      if (!groups.size && !labels.size) continue;
      result.push({ row, groups, labels, search: [row.id, row.value, ...groups, ...labels].join(' ').toLowerCase() });
    }
    return result.sort((a,b) => Number(!!b.groups.size && !!b.labels.size) - Number(!!a.groups.size && !!a.labels.size)
      || b.groups.size - a.groups.size || b.row.aliases.size - a.row.aliases.size || a.row.id.localeCompare(b.row.id));
  }
  function step(label) {
    const box = text(path, 'div', '');
    text(box, 'small', label);
    return box;
  }
  function show() {
    path.replaceChildren();
    get('nav').hidden = !matches.length;
    if (!matches.length) return;
    get('count').textContent = (index + 1).toLocaleString() + ' of ' + matches.length.toLocaleString();
    get('prev').disabled = index === 0;
    get('next').disabled = index === matches.length - 1;
    const { row } = matches[index];
    const related = (record, field, label) => {
      const peers = rows.filter(entry => entry.row.id !== record.id && entry.row.id !== row.id &&
        (field === 'groups' ? entry.row.groups.has(label) : entry.row.label?.[0] === label));
      if (!peers.length) return;
      const branch = text(path.lastElementChild, 'div', '');
      branch.className = 'report-branch';
      text(branch, 'small', peers.length.toLocaleString() + ' other items with this ' +
        (field === 'groups' ? 'group' : 'label'));
      for (const peer of peers.slice(0, 3)) {
        const button = text(branch, 'button', peer.row.value);
        button.type = 'button';
        button.onclick = () => {
          open(mode, peer.row);
          query.focus({ preventScroll: true });
        };
      }
    };
    const evidence = (record, label) => {
      const box = step(label + ' · ' + record.type.toUpperCase());
      const lookup = text(box, 'a', record.value);
      lookup.href = '#ioc=' + encodeURIComponent(record.value);
      if (record.label) {
        const checked = record.label[2] ? ' · ' + record.label[2].slice(0, 10) : '';
        text(box, 'p', 'Malware label from ' + record.label[1] + checked);
        const filter = text(box, 'button', record.label[0] + ' · Find related items');
        filter.type = 'button';
        filter.onclick = () => open('malware', null, record.label[0], true);
        related(record, 'labels', record.label[0]);
      }
      if (record.groups.size) {
        text(box, 'p', 'Reported by ransomware.live for');
        for (const group of record.groups) {
          const link = text(box, 'a', group + ' ↗');
          link.href = 'groups.html#' + new URLSearchParams({view:'graph', mapKind:'iocs', group,
            evidence:'iocs:' + record.type + ':' + record.value});
          if (record.groups.size <= 2) related(record, 'groups', group);
        }
      }
    };
    evidence(row, row.type === 'url' ? 'Web address' : 'Selected item');
    for (const alias of row.aliases) evidence(alias, 'Same file · MalwareBazaar');
    for (const file of row.hashes) {
      evidence(file, 'File observed at this URL · URLhaus');
      for (const alias of file.aliases) evidence(alias, 'Same file · MalwareBazaar');
    }
    text(path, 'p', 'These reports do not establish infection, current use or who controls an address.');
  }
  function filter() {
    index = 0;
    if (!rows) return;
    const term = query.value.trim().toLowerCase();
    const url = /^(https?|hxxps?):\/\//i.test(term) ? key('url', query.value.trim()) : '';
    matches = rows.filter(entry => exactLabel ? entry.labels.has(exactLabel) : exact ? entry.row.id === exact :
      (mode === 'groups' ? entry.groups.size : entry.labels.size) && (url ? entry.row.id === url : entry.search.includes(term)));
    get('status').textContent = warning + (matches.length
      ? 'Published evidence across the collection. Select an item for its report.'
      : 'No matching link in the available reports. This does not establish safety.');
    show();
  }
  async function open(next, row, term = '', labelOnly = false) {
    exactLabel = labelOnly ? term : '';
    mode = next;
    reader.hidden = mode === 'reports';
    root.querySelector('[data-report-view]').hidden = !reader.hidden;
    modes.forEach(button => button.setAttribute('aria-pressed', String(button.dataset.linkMode === mode)));
    if (reader.hidden) return;
    exact = row ? key(row.type, row.indicator) : '';
    query.value = row?.indicator || term;
    get('title').textContent = row ? 'Group and malware links' : mode === 'groups' ? 'Ransomware connections' : 'Malware connections';
    query.placeholder = mode === 'groups' ? 'Group, address or file hash' : 'Malware name, address or file hash';
    if (row || term) root.scrollIntoView({ block: 'start' });
    if (loading) return;
    if (!rows) {
      loading = true;
      get('retry').hidden = true;
      get('status').textContent = 'Checking published reports…';
      path.replaceChildren();
      get('nav').hidden = true;
      try {
        const data = window.SwiftIOCReportData;
        const results = await Promise.allSettled([window.SwiftIOCGroupIntel.ready, data.labels(), data.files()]);
        const missing = ['group reports', 'malware labels', 'file links'].filter((_,i) => results[i].status === 'rejected');
        warning = missing.length ? 'Unavailable: ' + missing.join(', ') + '. ' : '';
        rows = build(...results.map(result => result.value));
        get('retry').hidden = !missing.length;
      } catch {
        get('status').textContent = 'Could not read the published connections.';
        get('retry').hidden = false;
        return;
      } finally { loading = false; }
    }
    filter();
  }
  modes.forEach(button => button.onclick = () => open(button.dataset.linkMode));
  root.addEventListener('trace-item', event => open('groups', event.detail));
  query.oninput = () => {
    exact = ''; exactLabel = '';
    get('title').textContent = mode === 'groups' ? 'Ransomware connections' : 'Malware connections';
    filter();
  };
  get('prev').onclick = () => { if (index > 0) { index--; show(); } };
  get('next').onclick = () => { if (index + 1 < matches.length) { index++; show(); } };
  get('retry').onclick = () => location.reload();
})();
