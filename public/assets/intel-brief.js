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
  const metric = (parent, value, label, detail = '') => {
    const node = add(parent, 'p', '', 'intel-brief-metric');
    add(node, 'strong', value.toLocaleString()); add(node, 'span', label);
    if (detail) add(parent, 'p', detail, 'intel-brief-count');
  };
  const metadata = (parent, text) => {
    const details = add(parent, 'details', '', 'intel-brief-evidence');
    add(details, 'summary', 'Evidence & dates'); add(details, 'p', text, 'vulnerability-meta');
  };
  const cards = new Map();
  for (const [key, title] of [['cves', 'Security flaws attackers have used'], ['groups', 'Ransomware group reports'], ['activity', 'Recent ransomware reports']]) {
    const card = add(host, 'article', '', 'intel-brief-card intel-brief-card-' + key);
    add(card, 'h3', title);
    const body = add(card, 'div', 'Loading published evidence…', 'intel-brief-body');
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
    const list = add(body, 'ul', '', 'latest-report-list');
    rows.filter((item) => window.SwiftIOCCore.evidenceFreshness(item.reports.cisa_kev.date_added, Infinity, now) !== 'unavailable').slice(0, 3).forEach((item) => {
      const li = add(list, 'li', '', 'latest-report-row');
      const entry = link(li, '', '#cve=' + encodeURIComponent(item.cve_id));
      const report = item.reports.cisa_kev;
      add(entry, 'strong', report.title || item.title || item.cve_id);
      add(entry, 'span', [item.cve_id, report.product].filter(Boolean).join(' · '));
      if (report.description) add(entry, 'span', report.description, 'latest-report-description');
      const date = add(li, 'time', new Date(item.reports.cisa_kev.date_added + 'T12:00:00Z').toLocaleDateString(undefined, {year:'numeric', month:'short', day:'numeric', timeZone:'UTC'}));
      date.dateTime = item.reports.cisa_kev.date_added;
      add(li, 'small', 'Added to US CISA list');
    });
    add(body, 'p', rows.length.toLocaleString() + ' security flaws in this collection · ' + recent.length + ' added to the US CISA list in the last 30 days', 'intel-brief-count');
    if (!rows.length) add(body, 'p', 'No known exploited records in this collection.');
    metadata(body, `Collection: ${timestamp(snapshot.generated_at)}. The date added to the list may differ from the date of an attack.`);
    link(body, 'Browse vulnerabilities', '#vulnerabilities').className = 'intel-brief-action';
  });
  let groupModel;
  let refreshActivityLinks = () => {};
  window.SwiftIOCGroupIntel?.ready.then((model) => {
    groupModel = model; refreshActivityLinks();
    const body = cards.get('groups'); body.replaceChildren();
    const count = (kind) => model.records.filter((record) => record.kind === kind).length.toLocaleString();
    metric(body, model.groups.size, 'groups in the published data', `${count('cves')} CVEs · ${count('iocs')} IOCs`);
    add(body, 'p', 'Explore reported links between groups, addresses, files, security flaws, and attack methods.');
    add(body, 'p', 'Reported links do not establish current use or attribution.', 'vulnerability-meta');
    metadata(body, `Provider snapshot: ${timestamp(model.generatedAt)}. Techniques describe group-level behavior and are not automatically linked to each IOC.`);
    link(body, 'Explore ransomware groups', 'groups.html').className = 'intel-brief-action';
  }).catch(() => { cards.get('groups').textContent = 'Group evidence is temporarily unavailable. Other intelligence views remain available.'; });
  const base = new URL(document.body.dataset.iocRoot || './', location.href);
  const controller = new AbortController();
  const contextTimeout = setTimeout(() => controller.abort(), 12000);
  fetch(new URL('ransomware_context.json', base), { cache: 'no-cache', signal: controller.signal }).then((response) => {
    if (!response.ok) throw new Error('Context unavailable');
    return response.json();
  }).then((data) => {
    const sample = window.SwiftIOCActivity.build(data);
    const body = cards.get('activity'); body.replaceChildren();
    metric(body, sample.total, 'reported victims in the sample');
    const list = add(body, 'ul', '');
    list.className = 'intel-sector-list';
    sample.breakdowns.sectors.slice(0, 3).forEach((sector) => {
      const row = add(list, 'li', ''); add(row, 'span', `${sector.name} · ${sector.count} reports`);
      const meter = add(row, 'meter', `${sector.count} of ${sample.total} sampled reports`);
      meter.min = 0; meter.max = Math.max(1, sample.total); meter.value = sector.count;
      meter.setAttribute('aria-label', `${sector.name}: ${sector.count} of ${sample.total} sampled reports`);
    });
    if (sample.firstDay) add(body, 'p', `Report dates in sample: ${sample.firstDay} to ${sample.lastDay}.`, 'vulnerability-meta');
    if (!sample.breakdowns.sectors.length) add(body, 'p', 'Sector breakdown unavailable in this sample.');
    add(body, 'p', 'This is a sample of reports, so it cannot show the total number of attacks.', 'vulnerability-meta');
    metadata(body, `Context snapshot: ${timestamp(data.generated_at)}. Counts describe the bounded sample of published reports.`);
    const details = document.createElement('details'); details.className = 'intel-activity'; details.id = 'reporting-sample';
    const summary = add(details, 'summary', 'Explore the reporting sample');
    const intro = add(details, 'p', `${sample.total} sampled victim reports from ransomware.live${sample.firstDay ? ` · ${sample.firstDay} to ${sample.lastDay}` : ''}. Independent breakdowns of this sample; changing a view does not filter the other charts.`, 'intel-activity-note');
    intro.id = 'activity-sample-note';
    const grid = add(details, 'div', '', 'intel-activity-grid');
    const categoryPanel = add(grid, 'section', '', 'intel-activity-panel');
    const categoryHeading = add(categoryPanel, 'h3', 'Where reports are classified');
    categoryHeading.id = 'activity-category-heading'; categoryPanel.setAttribute('aria-labelledby', categoryHeading.id);
    const controls = add(categoryPanel, 'div', '', 'intel-activity-controls');
    const label = add(controls, 'label', 'Breakdown'); label.htmlFor = 'activity-breakdown';
    const select = add(controls, 'select', ''); select.id = 'activity-breakdown'; select.setAttribute('aria-describedby', intro.id);
    for (const [value, text] of [['sectors', 'Sectors'], ['countries', 'Countries'], ['groups', 'groups in the published data']]) {
      const option = add(select, 'option', text); option.value = value;
    }
    const status = add(categoryPanel, 'p', '', 'intel-activity-note'); status.setAttribute('role', 'status');
    const chart = add(categoryPanel, 'ol', '', 'intel-activity-bars');
    const more = add(categoryPanel, 'button', ''); more.type = 'button'; more.className = 'button ghost';
    let expanded = false;
    let regionNames;
    try { regionNames = new Intl.DisplayNames(undefined, { type: 'region' }); } catch { /* ISO codes remain readable. */ }
    const renderCategories = () => {
      const rows = sample.breakdowns[select.value]; const visible = expanded ? rows : rows.slice(0, 8);
      chart.replaceChildren();
      const shown = visible.reduce((sum, row) => sum + row.count, 0);
      status.textContent = rows.length ? `${visible.length} of ${rows.length} published categories · ${shown} of ${sample.total} sampled reports shown. Remaining reports may be unclassified or outside the displayed categories.` : 'No usable breakdown is published for this sample.';
      for (const row of visible) {
        const li = add(chart, 'li', ''); const heading = add(li, 'div', '', 'intel-activity-bar-label');
        let name = row.name;
        if (select.value === 'countries' && /^[A-Z]{2}$/.test(name)) {
          try { name = regionNames?.of(name) || name; } catch { /* Retain the provider code. */ }
        }
        const group = select.value === 'groups' && groupModel && [...groupModel.groups.keys()].find((value) => value.toLowerCase() === row.name.toLowerCase());
        if (group) link(heading, name, `groups.html#group=${encodeURIComponent(group)}&view=overview`);
        else add(heading, 'span', name);
        add(heading, 'span', `${row.count} · ${sample.total ? Math.round(row.count / sample.total * 100) : 0}%`, 'intel-activity-value');
        const track = add(li, 'div', '', 'intel-activity-track'); track.setAttribute('aria-hidden', 'true');
        const bar = add(track, 'span', ''); bar.style.width = `${sample.total ? row.count / sample.total * 100 : 0}%`;
      }
      more.hidden = rows.length <= 8; more.textContent = expanded ? 'Show fewer categories' : `Show all ${rows.length} published categories`;
      more.setAttribute('aria-expanded', String(expanded));
    };
    select.addEventListener('change', () => { expanded = false; renderCategories(); });
    more.addEventListener('click', () => { expanded = !expanded; renderCategories(); });
    refreshActivityLinks = renderCategories; renderCategories();
    const dailyPanel = add(grid, 'section', '', 'intel-activity-panel');
    const dailyHeading = add(dailyPanel, 'h3', 'Reports by date'); dailyHeading.id = 'activity-daily-heading'; dailyPanel.setAttribute('aria-labelledby', dailyHeading.id);
    add(dailyPanel, 'p', 'Dates are from the sampled reports. The latest day may be incomplete; this bounded sample cannot establish whether attacks are rising or falling.', 'intel-activity-note');
    const days = sample.days.slice(-31);
    if (days.length) {
      const dailyList = add(dailyPanel, 'ol', '', 'intel-activity-bars intel-activity-days');
      const peak = Math.max(1, ...days.map((row) => row.count));
      for (const day of days) {
        const row = add(dailyList, 'li', ''); const heading = add(row, 'div', '', 'intel-activity-bar-label');
        const date = add(heading, 'time', new Date(`${day.date}T12:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' })); date.dateTime = day.date;
        add(heading, 'span', `${day.count} reports`, 'intel-activity-value');
        const track = add(row, 'div', '', 'intel-activity-track'); track.setAttribute('aria-hidden', 'true');
        add(track, 'span', '').style.width = `${day.count / peak * 100}%`;
      }
      add(dailyPanel, 'p', `Showing ${days.length} published dates${sample.days.length > 31 ? ' (latest 31)' : ''}. Missing dates are not assumed to have zero reports. Bar length is relative to the largest displayed day.`, 'intel-activity-note');
    } else add(dailyPanel, 'p', 'Report dates unavailable in this sample.', 'intel-activity-note');
    add(details, 'p', 'groups in the published data are not confirmed attribution. Group links open existing evidence where an exact group name is available. Sector and country counts describe this sample, not global exposure.', 'intel-activity-note');
    link(details, 'Read the aggregate JSON', 'ransomware_context.json');
    host.after(details);
    const explore = add(body, 'button', 'Explore the reporting sample', 'intel-brief-action'); explore.type = 'button';
    explore.addEventListener('click', () => { details.open = true; summary.focus(); details.scrollIntoView({ behavior: 'instant', block: 'nearest' }); });
  }).catch(() => { cards.get('activity').textContent = 'The reporting sample is temporarily unavailable. Group associations remain available in Groups.'; })
    .finally(() => clearTimeout(contextTimeout));
})();
