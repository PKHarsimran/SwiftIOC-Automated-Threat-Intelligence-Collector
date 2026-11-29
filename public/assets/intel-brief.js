/* Read-only summaries of the published snapshots. No personal setup or provider calls. */
(() => {
  'use strict';
  const host = document.querySelector('[data-intel-brief-cards]');
  if (!host) return;
  const add = (parent, tag, text, className = '') => {
    const node = document.createElement(tag);
    node.textContent = text;
    node.className = className;
    parent.appendChild(node);
    return node;
  };
  const link = (parent, text, href) => { const node = add(parent, 'a', text); node.href = href; return node; };
  const timestamp = (value) => Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString() : 'date unavailable';
  const cards = new Map();
  for (const [key, title] of [['cves', 'Known exploited vulnerabilities'], ['groups', 'Reported group evidence'], ['activity', 'Ransomware reporting sample']]) {
    const card = add(host, 'article', '', 'intel-brief-card');
    add(card, 'h3', title);
    const body = add(card, 'div', 'Loading published evidence…');
    body.setAttribute('role', 'status');
    cards.set(key, body);
  }
  host.querySelector(':scope > p')?.remove();
  window.addEventListener('swiftioc:vulnerability-load-state', (event) => {
    if (event.detail !== 'failed') return;
    const body = cards.get('cves'); body.replaceChildren();
    add(body, 'p', 'Vulnerability summary is temporarily unavailable. Other intelligence remains available.');
    link(body, 'Check CVE collection status', '#vulnerabilities');
  });
  window.addEventListener('swiftioc:vulnerability-snapshot', (event) => {
    const body = cards.get('cves'); body.replaceChildren();
    const snapshot = event.detail;
    if (!snapshot) { add(body, 'p', 'Loading known exploitation evidence…'); return; }
    const now = Date.now();
    const rows = snapshot.items.filter((item) => item.exploitation_status === 'known_exploited' && item.reports?.cisa_kev)
      .sort((a, b) => (Date.parse(b.reports.cisa_kev.date_added) || 0) - (Date.parse(a.reports.cisa_kev.date_added) || 0)
        || a.cve_id.localeCompare(b.cve_id));
    const recent = rows.filter((item) => { const time = Date.parse(item.reports.cisa_kev.date_added); return Number.isFinite(time) && time <= now && now - time <= 30 * 86400000; });
    add(body, 'p', `${rows.length.toLocaleString()} retained KEV records · ${recent.length} added in the last 30 days`, 'intel-brief-count');
    const list = add(body, 'ul', '');
    rows.filter((item) => window.SwiftIOCCore.evidenceFreshness(item.reports.cisa_kev.date_added, Infinity, now) !== 'unavailable').slice(0, 3).forEach((item) => {
      const li = add(list, 'li', '');
      link(li, item.cve_id, `#cve=${encodeURIComponent(item.cve_id)}`);
      add(li, 'span', ` · ${item.reports.cisa_kev.product || item.title || 'Product not supplied'}`);
    });
    if (!rows.length) add(body, 'p', 'No known exploited records in this collection.');
    add(body, 'p', `Collection: ${timestamp(snapshot.generated_at)}. Catalog addition dates are not attack dates.`, 'vulnerability-meta');
    link(body, 'Browse vulnerabilities', '#vulnerabilities');
  });
  window.SwiftIOCGroupIntel?.ready.then((model) => {
    const body = cards.get('groups'); body.replaceChildren();
    const count = (kind) => model.records.filter((record) => record.kind === kind).length.toLocaleString();
    add(body, 'p', `${model.groups.size.toLocaleString()} groups · ${count('cves')} CVEs · ${count('iocs')} IOCs`, 'intel-brief-count');
    add(body, 'p', 'Explore reported links between groups, indicators, vulnerabilities and ATT&CK techniques.');
    add(body, 'p', `Provider snapshot: ${timestamp(model.generatedAt)}. Associations do not establish current use or attribution.`, 'vulnerability-meta');
    link(body, 'Explore group evidence', 'groups.html');
  }).catch(() => { cards.get('groups').textContent = 'Group evidence is temporarily unavailable. Other intelligence views remain available.'; });
  const base = new URL(document.body.dataset.iocRoot || './', location.href);
  fetch(new URL('ransomware_context.json', base), { cache: 'no-cache' }).then((response) => {
    if (!response.ok) throw new Error('Context unavailable');
    return response.json();
  }).then((data) => {
    if (data.schema_version !== 1 || !Array.isArray(data.activity?.sectors) || !Number.isSafeInteger(data.sample?.recent_victims)) throw new Error('Invalid context');
    const body = cards.get('activity'); body.replaceChildren();
    add(body, 'p', `${data.sample.recent_victims.toLocaleString()} recent victim reports sampled`, 'intel-brief-count');
    const list = add(body, 'ul', '');
    list.className = 'intel-sector-list';
    data.activity.sectors.filter((sector) => typeof sector?.name === 'string' && Number.isSafeInteger(sector.count)
      && sector.count >= 0 && sector.count <= data.sample.recent_victims).slice(0, 3).forEach((sector) => {
      const row = add(list, 'li', ''); add(row, 'span', `${sector.name} · ${sector.count} reports`);
      const meter = add(row, 'meter', `${sector.count} of ${data.sample.recent_victims} sampled reports`);
      meter.min = 0; meter.max = Math.max(1, data.sample.recent_victims); meter.value = sector.count;
      meter.setAttribute('aria-label', `${sector.name}: ${sector.count} of ${data.sample.recent_victims} sampled reports`);
    });
    const days = (Array.isArray(data.activity.by_day) ? data.activity.by_day : []).map((row) => row.date)
      .filter((date) => typeof date === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(date)).sort();
    if (days.length) add(body, 'p', `Report dates in sample: ${days[0]} to ${days.at(-1)}.`, 'vulnerability-meta');
    if (!data.activity.sectors.length) add(body, 'p', 'Sector breakdown unavailable in this sample.');
    add(body, 'p', `Context snapshot: ${timestamp(data.generated_at)}. Reporting sample only; counts do not measure prevalence or forecast attacks.`, 'vulnerability-meta');
    link(body, 'View aggregate context', 'ransomware_context.json');
  }).catch(() => { cards.get('activity').textContent = 'The reporting sample is temporarily unavailable. Group associations remain available in Groups.'; });
})();
