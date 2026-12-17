(() => {
  'use strict';
  const core = window.SwiftIOCGroupCore;
  const service = window.SwiftIOCGroupIntel;
  const $ = (selector) => document.querySelector(selector);
  const el = (tag, text = '', className = '') => {
    const node = document.createElement(tag); node.textContent = text;
    if (className) node.className = className;
    return node;
  };
  const button = (text, action, className = 'group-link-button') => {
    const node = el('button', text, className); node.type = 'button'; node.addEventListener('click', action); return node;
  };
  const link = (text, href, external = false) => {
    const node = el('a', text); node.href = href;
    if (external) { node.target = '_blank'; node.rel = 'noopener noreferrer'; }
    return node;
  };
  let model;
  let state = { view: 'overview', group: '', q: '', coverage: 'all', type: '', mapKind: 'cves', layout: 'lanes' };
  let page = 0;
  let selectedKey = '';
  let currentMap = null;
  let mapCy = null;
  let mapSceneKey = '';
  let mapHover = '';
  let mapAllLinks = false;
  let renderedMapLayout = '';
  let cveContextState = 'idle';
  let kevContextAvailable = false;
  const directoryState = { query: '', kind: '', sort: 'name', page: 0 };
  let changeLimit = 30;
  const labels = { iocs: 'IOCs', cves: 'CVEs', ttps: 'ATT&CK techniques' };
  const coverageLabel = (record) => record.kind === 'ttps' ? 'Group behavior'
    : record.matchStatus === 'retained' ? 'In top feed'
    : record.matchStatus === 'collected_not_retained' ? 'Collected · outside top feed'
    : record.matchStatus === 'not_checked' ? 'Outside top feed · archive not checked'
    : 'No eligible match here';
  function readLocation() {
    if (location.hash === '#group-content') { render(); return; }
    const p = new URLSearchParams(location.hash.slice(1));
    state = { view: ['overview', 'changes', 'cves', 'iocs', 'ttps', 'graph'].includes(p.get('view')) ? p.get('view') : 'overview',
      group: model.groups.has(p.get('group')) ? p.get('group') : '', q: (p.get('q') || '').slice(0, 2048),
      coverage: ['matched', 'new'].includes(p.get('coverage')) ? p.get('coverage') : 'all', type: p.get('type') || '',
      mapKind: ['iocs', 'ttps'].includes(p.get('mapKind')) ? p.get('mapKind') : 'cves',
      layout: p.get('layout') === 'orbit' ? 'orbit' : 'lanes', evidence: p.get('evidence') || '' };
    if (state.type && !Array.from($('[data-record-type]').options).some(option => option.value === state.type)) state.type = '';
    $('[data-group-help]').textContent = '';
    $('[data-map-search]').value = '';
    const requestedPage = Number(p.get('page'));
    page = Number.isSafeInteger(requestedPage) && requestedPage > 0 ? requestedPage - 1 : 0;
    selectedKey = state.evidence;
    render();
    $('[data-group-choice]').value = state.group;
  }
  function navigate(change, replace = false) {
    const switchContext = (change.view && change.view !== state.view) ||
      (Object.hasOwn(change, 'group') && change.group !== state.group);
    state = { ...state, ...change, evidence: change.evidence || '' }; page = 0; selectedKey = state.evidence;
    if (switchContext) {
      $('[data-map-search]').value = '';
      changeLimit = 30;
    }
    render();
    if (switchContext) $('[data-group-help]').textContent = '';
    const target = $('[data-active-group]');
    if (switchContext && !(change.group && state.view === 'graph' && !change.view) && target.getBoundingClientRect().top < $('.top-nav').offsetHeight) {
      if (!document.activeElement.matches('[data-view]')) target.focus({ preventScroll: true });
      target.scrollIntoView({ block: 'start', behavior: 'instant' });
    }
    const p = new URLSearchParams(Object.entries(state).filter(([, value]) => value));
    history[replace ? 'replaceState' : 'pushState'](null, '', `#${p}`);
  }
  function selectGroup(name) {
    $('[data-group-help]').textContent = '';
    navigate({ group: name, q: '', coverage: 'all', type: '' });
  }
  function groupLinks(names) {
    const wrap = el('div', '', 'group-inline-links');
    const add = (host, name) => host.appendChild(button(name, () => selectGroup(name)));
    const ordered = state.group && names.includes(state.group) ? [state.group, ...names.filter((name) => name !== state.group)] : names;
    ordered.slice(0, 2).forEach((name) => add(wrap, name));
    if (ordered.length > 2) {
      const details = el('details'); details.appendChild(el('summary', `+${ordered.length - 2} groups`));
      const rest = el('div', '', 'group-inline-links'); ordered.slice(2).forEach((name) => add(rest, name)); details.appendChild(rest); wrap.appendChild(details);
    }
    return wrap;
  }
  function investigate(record) {
    if (record.kind === 'ttps') return link('ATT&CK ↗', `https://attack.mitre.org/techniques/${record.value.replace('.', '/')}/`, true);
    return link(record.kind === 'cves' ? 'Review CVE →' : 'Check feed →',
      `index.html#${record.kind === 'cves' ? 'cve' : 'ioc'}=${encodeURIComponent(record.value)}`);
  }
  const receiptDate = new Intl.DateTimeFormat('en-GB', {
    day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZone: 'UTC'
  });
  function receiptTime(value) {
    if (!Number.isFinite(Date.parse(value))) return el('span', 'Unavailable');
    const time = el('time', receiptDate.format(new Date(value)) + ' UTC');
    time.dateTime = value;
    time.title = value;
    return time;
  }
  function receiptPanel(record) {
    const panel = el('div', '', 'cve-receipt-panel');
    panel.appendChild(el('strong', 'Reporting details', 'receipt-heading'));
    const source = el('p', 'ransomware.live snapshot · ');
    source.appendChild(receiptTime(model.generatedAt));
    panel.appendChild(source);
    const coverage = {
      retained: 'Exact match in the retained feed.',
      collected_not_retained: 'Collected, outside the top-feed cutoff.',
      not_checked: 'Archive coverage unavailable for this snapshot.'
    };
    panel.appendChild(el('small', record.kind === 'ttps' ? 'Group-level technique.' :
      coverage[record.matchStatus] || 'No exact match in the retained feed or eligible archive.'));
    const names = state.group && record.groups.includes(state.group) ? [state.group] : record.groups;
    names.forEach(name => {
      const observation = core.receipt(model, record, name);
      const group = el('div', '', 'cve-receipt-group');
      group.appendChild(link(name, 'https://ransomware.live/group/' + encodeURIComponent(name), true));
      if (observation) {
        const dates = el('dl');
        for (const [label, value] of [['First recorded by SwiftIOC', observation.first_observed],
          ['Confirmed by provider', observation.provider_confirmed_at], ['SwiftIOC match checked', observation.last_match_checked_at]]) {
          const pair = el('div'), date = el('dd');
          date.appendChild(receiptTime(value)); pair.append(el('dt', label), date); dates.appendChild(pair);
        }
        group.appendChild(dates);
      } else group.appendChild(el('span', 'Observation history unavailable.'));
      panel.appendChild(group);
    });
    panel.appendChild(el('small', 'Dates track reporting and feed checks. Group association alone does not confirm current exploitation or local compromise.'));
    return panel;
  }
  function evidenceReceipt(record) {
    const details = el('details'); details.appendChild(el('summary', 'Evidence receipt'));
    details.appendChild(receiptPanel(record));
    return details;
  }
  const recordLabel = (record) => record.name ? `${record.value} · ${record.name}`
    : record.cveContext?.title && record.cveContext.title !== record.value ? `${record.value} · ${record.cveContext.title}` : record.value;
  function cveSummary(record, compact = false) {
    const host = el('div', '', 'group-cve-summary');
    const info = record.cveContext;
    if (!info) { host.appendChild(el('small', 'Provider descriptions not available here.', 'group-small')); return host; }
    if (info.title !== record.value) host.appendChild(el('strong', info.title, 'group-cve-title'));
    const signals = el('div', '', 'group-cve-signals');
    if (info.knownExploited) {
      const kev = link('CISA KEV · known exploited', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', true);
      kev.className = 'group-signal-link has-kev';
      kev.setAttribute('aria-label', `Open the CISA catalog to look up ${record.value} (opens in a new tab)`);
      signals.appendChild(kev);
    } else {
      signals.appendChild(el('span', 'Known exploitation not established here'));
    }
    if (info.severity) {
      const severity = link(`NVD severity: ${info.severity}`, `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(record.value)}`, true);
      severity.className = 'group-signal-link';
      severity.setAttribute('aria-label', `Open NVD details for ${record.value}, severity ${info.severity} (opens in a new tab)`);
      signals.appendChild(severity);
    }
    if (info.rejected) signals.appendChild(el('span', 'NVD record rejected'));
    host.appendChild(signals);
    if (!compact) {
      if (info.product || info.vendor) host.appendChild(el('p', [info.vendor, info.product].filter(Boolean).join(' / '), 'group-small'));
      const date = info.knownExploited ? info.catalogCheckedAt : info.checkedAt || info.snapshotAt;
      const dateLabel = info.knownExploited ? 'KEV catalog checked' : info.checkedAt ? 'Detail retrieved' : 'Collection';
      host.appendChild(el('small', `${info.sources} · ${dateLabel}: ${Number.isFinite(Date.parse(date)) ? new Date(date).toLocaleString() : 'Unknown'}${info.freshness !== 'current' ? ' · Retained context; freshness not established' : ''}`, 'group-small'));
    }
    return host;
  }
  function ensureCveContext() {
    const needed = state.view === 'overview' || state.view === 'cves' || (state.view === 'graph' && state.mapKind === 'cves');
    const note = $('[data-cve-context-status]');
    note.hidden = !needed;
    if (!needed) return;
    if (cveContextState === 'idle') {
      cveContextState = 'loading';
      service.loadCveContext().then((result) => {
        kevContextAvailable = result.collectionAvailable;
        cveContextState = result.collectionAvailable || result.officialAvailable ? 'ready' : 'unavailable';
        render();
      }).catch(() => { cveContextState = 'unavailable'; render(); });
    }
    note.textContent = cveContextState === 'loading' ? 'Loading CVE descriptions; group evidence is already available.'
      : cveContextState === 'unavailable' ? 'CVE descriptions are unavailable. Reported group associations remain available.'
      : 'CISA lists exploited flaws. NVD rates severity. Group links come from ransomware.live.';
  }
  const plainText = (value) => String(value || '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/\(Citation:[^)]+\)/g, '').replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
  function techniqueContext(record) {
    const details = el('details', '', 'group-technique-context');
    details.appendChild(el('summary', 'Technique context'));
    if (!record.detail) {
      details.appendChild(el('p', 'ATT&CK context is unavailable in this publication. The reported group association remains visible.', 'group-small'));
      return details;
    }
    details.appendChild(el('p', plainText(record.detail.description) || 'No description retained.', 'group-small'));
    if (record.tactics.length) details.appendChild(el('p', `Tactics: ${record.tactics.join(' · ')}`, 'group-small'));
    if (Array.isArray(record.detail.platforms) && record.detail.platforms.length) details.appendChild(el('p', `Platforms: ${record.detail.platforms.join(', ')}`, 'group-small'));
    const strategies = Array.isArray(record.detail.strategies) ? record.detail.strategies : [];
    if (strategies.length) {
      const list = el('ul');
      strategies.slice(0, 4).forEach((strategy) => {
        if (!/^DET\d+$/.test(strategy.id)) return;
        const row = el('li');
        row.appendChild(link(strategy.name || strategy.id, `https://attack.mitre.org/detectionstrategies/${strategy.id}/`, true));
        list.appendChild(row);
      });
      details.append(el('p', 'MITRE reference material', 'group-small'), list);
    }
    details.appendChild(el('p', `ATT&CK context snapshot: ${record.guidanceAt || 'unknown'}. Reference material describes the technique; it does not independently confirm use by this group.`, 'group-small'));
    return details;
  }
  function renderChanges() {
    const history = model.history;
    const cutoff = Date.now() - Number($('[data-change-days]').value) * 86400000;
    const events = (history?.events || []).filter((event) => (!state.group || event.group === state.group)
      && Date.parse(event.at) >= cutoff && Date.parse(event.at) <= Date.now())
      .slice().sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
    $('[data-change-status]').textContent = history ? `${events.length} changes in this window. Tracking began ${new Date(history.started_at).toLocaleString()}. History retains up to 90 days / 5,000 events.${history.truncated ? ' Older events were truncated.' : ''}` : 'Observation tracking begins with the next collection. Existing evidence will establish a baseline, not a new-activity alert.';
    const list = $('[data-change-list]'); list.replaceChildren();
    const actions = { added: 'Association added', returned: 'Association returned', removed: 'No longer in snapshot', matched: 'Now matches SwiftIOC feed' };
    events.slice(0, changeLimit).forEach((event) => {
      const row = el('div', '', 'group-short-row');
      const description = el('div'); description.append(el('strong', actions[event.action] || event.action), el('p', `${event.value} · ${event.group}`, 'group-small'), el('small', new Date(event.at).toLocaleString()));
      row.appendChild(description);
      if (model.groups.has(event.group)) row.appendChild(button('Explore group', () => navigate({ group: event.group, view: 'overview' })));
      list.appendChild(row);
    });
    if (!events.length) list.appendChild(el('p', 'No recorded changes in this selection. This does not establish inactivity.'));
    $('[data-change-more]').hidden = events.length <= changeLimit;
  }
  function downloadJson(value, filename) {
    const href = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
    const a = link('', href); a.download = filename; a.click(); setTimeout(() => URL.revokeObjectURL(href), 1000);
  }
  function renderDirectory() {
    const rows = core.directory(model, directoryState);
    const pages = Math.max(1, Math.ceil(rows.length / 6));
    directoryState.page = Math.max(0, Math.min(directoryState.page, pages - 1));
    $('[data-directory-kind] option[value="kev"]').disabled = !kevContextAvailable;
    const status = $('[data-directory-status]');
    status.textContent = `${rows.length} of ${model.groups.size} groups${directoryState.query ? ' match your search' : ''}.${cveContextState === 'loading' || cveContextState === 'idle' ? ' Product details are still loading.' : ''}`;
    const list = $('[data-directory-rows]'); list.replaceChildren();
    rows.slice(directoryState.page * 6, directoryState.page * 6 + 6).forEach((group) => {
      const row = el('article', '', 'group-directory-row');
      const title = el('h3'); title.appendChild(button(group.name, () => selectGroup(group.name))); row.appendChild(title);
      const counts = el('div', '', 'group-directory-counts');
      for (const kind of ['cves', 'iocs', 'ttps']) {
        const count = button('', () => navigate({ group: group.name, view: kind, q: '', coverage: 'all', type: '' }), 'group-directory-chip');
        count.append(el('strong', group[kind].toLocaleString()), el('span', { cves: 'Flaws', iocs: 'Addresses & files', ttps: 'Techniques' }[kind]));
        count.disabled = group[kind] === 0;
        count.setAttribute('aria-label', `${group.name}: ${group[kind]} ${labels[kind]}`); counts.appendChild(count);
      }
      row.appendChild(counts);
      if (group.match) {
        const match = button(`Matched ${recordLabel(group.match)}`, () => navigate({ group: group.name, view: group.match.kind, q: group.match.value, coverage: 'all', type: '' }), 'group-directory-match');
        row.appendChild(match);
      }
      if (kevContextAvailable && group.kev) {
        const overlap = el('p', group.kev + ' of ' + group.cves + ' flaws on CISA’s known exploited list', 'group-directory-kev');
        overlap.appendChild(evidenceBar(group.kev, group.cves));
        row.appendChild(overlap);
      }
      if (group.iocEndpointAvailable === false) row.appendChild(el('p', 'No IOC collection available in this provider snapshot.', 'group-small'));
      else if (!group.total) row.appendChild(el('p', 'No associations published for this group in this snapshot.', 'group-small'));
      list.appendChild(row);
    });
    if (!rows.length) list.appendChild(el('p', 'No matching groups in the published evidence. Try a shorter name, a CVE ID, or clear the filters.', 'group-small'));
    $('[data-directory-page]').textContent = rows.length ? `Page ${directoryState.page + 1} of ${pages}` : 'No results';
    $('[data-directory-prev]').disabled = directoryState.page === 0;
    $('[data-directory-next]').disabled = directoryState.page >= pages - 1;
    $('[data-directory-reset]').hidden = !directoryState.query && !directoryState.kind && directoryState.sort === 'name';
  }
  function moveDirectoryPage(offset) {
    directoryState.page += offset;
    renderDirectory();
    $('[data-directory-rows] h3 button')?.focus({ preventScroll: true });
    $('[data-directory-rows]').scrollIntoView({ block: 'start', behavior: 'instant' });
  }
  function evidenceBar(count, total) {
    const track = el('span', '', 'evidence-share');
    track.setAttribute('aria-hidden', 'true');
    const fill = el('i');
    fill.style.width = (100 * count / total) + '%';
    track.appendChild(fill);
    return track;
  }
  function renderOverview() {
    const records = state.group ? model.byGroup.get(state.group) : model.records;
    const metrics = $('[data-overview-metrics]'); metrics.replaceChildren();
    for (const kind of ['cves', 'iocs', 'ttps']) {
      const matches = records.filter((r) => r.kind === kind);
      const card = button('', () => navigate({ view: kind, q: '', coverage: 'all', type: '' }), 'group-metric');
      const titles = { cves: 'Security flaws', iocs: 'Addresses & files', ttps: 'Techniques' };
      const covered = matches.filter(r => kind === 'ttps' ? r.tactics.length : r.matched).length;
      const available = kind !== 'iocs' || !state.group || model.groups.get(state.group)?.ioc_endpoint_available !== false;
      card.append(el('strong', available || matches.length ? matches.length.toLocaleString() : '—'), el('span', titles[kind]));
      if (matches.length) {
        card.append(evidenceBar(covered, matches.length),
          el('small', covered.toLocaleString() + (kind === 'ttps' ? ' mapped to attack stages' : ' also in SwiftIOC')));
      } else card.appendChild(el('small', available ? 'None reported' : 'Data unavailable'));
      metrics.appendChild(card);
    }
    const shortlist = $('[data-overview-groups]'); shortlist.replaceChildren();
    $('[data-overview-title]').textContent = state.group ? 'Reported techniques' : 'Find a group';
    $('[data-group-directory]').hidden = Boolean(state.group);
    if (state.group) {
      if (model.groups.get(state.group)?.ioc_endpoint_available === false) {
        shortlist.appendChild(el('p', 'This group has no IOC endpoint in the provider snapshot. Missing IOCs are an evidence gap, not evidence of no activity.', 'group-small'));
      }
      const ttps = records.filter((r) => r.kind === 'ttps');
      if (!ttps.length) shortlist.appendChild(el('p', 'No techniques were reported for this group in this snapshot.', 'group-small'));
      else {
        const intro = el('div', '', 'attack-map-intro');
        intro.append(el('strong', `${ttps.length} reported techniques`, 'attack-map-count'),
          el('p', 'Bars show the share of reported techniques in each MITRE ATT&CK stage. A technique can appear in several stages.', 'group-small'));
        shortlist.appendChild(intro);
        const tacticOrder = ['reconnaissance', 'resource-development', 'initial-access', 'execution', 'persistence', 'privilege-escalation', 'defense-evasion', 'credential-access', 'discovery', 'lateral-movement', 'collection', 'command-and-control', 'exfiltration', 'impact'];
        const buckets = new Map();
        ttps.forEach((record) => {
          const tactics = record.tactics.length ? record.tactics : ['Tactic unavailable'];
          tactics.forEach((tactic) => { if (!buckets.has(tactic)) buckets.set(tactic, []); buckets.get(tactic).push(record); });
        });
        const map = el('div', '', 'attack-tactic-map');
        map.setAttribute('aria-label', 'Reported techniques grouped by MITRE ATT&CK tactic');
        const extraMap = el('div', '', 'attack-tactic-map');
        const orderedTactics = [...buckets.entries()].sort(([a], [b]) => {
          const ai = tacticOrder.indexOf(a), bi = tacticOrder.indexOf(b);
          return (ai < 0 ? 999 : ai) - (bi < 0 ? 999 : bi) || a.localeCompare(b);
        });
        orderedTactics.forEach(([tactic, items], index) => {
          const lane = el('section', '', 'attack-tactic-lane');
          const heading = el('div', '', 'attack-tactic-heading');
          const title = tactic.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
          heading.append(el('h3', title), el('span', String(items.length), 'attack-tactic-total'));
          lane.append(heading, evidenceBar(items.length, ttps.length));
          const list = el('div', '', 'attack-technique-list');
          const addTechnique = (record, target) => {
            const item = link('', `https://attack.mitre.org/techniques/${record.value.replace('.', '/')}/`, true);
            item.className = 'attack-technique';
            item.append(el('span', record.value, 'attack-technique-id'), el('span', record.name || 'Technique details', 'attack-technique-name'));
            item.setAttribute('aria-label', `${record.value}: ${record.name || 'View technique'} on MITRE ATT&CK (opens in a new tab)`);
            target.appendChild(item);
          };
          items.slice(0, 3).forEach((record) => addTechnique(record, list));
          if (items.length > 3) {
            const more = el('details', '', 'attack-tactic-more');
            more.appendChild(el('summary', `Show ${items.length - 3} more`));
            const rest = el('div', '', 'attack-technique-list'); items.slice(3).forEach((record) => addTechnique(record, rest));
            more.appendChild(rest); list.appendChild(more);
          }
          lane.appendChild(list); (index < 4 ? map : extraMap).appendChild(lane);
        });
        shortlist.appendChild(map);
        if (orderedTactics.length > 4) {
          const moreTactics = el('details', '', 'attack-map-more');
          moreTactics.appendChild(el('summary', `Show ${orderedTactics.length - 4} more categories`));
          moreTactics.appendChild(extraMap); shortlist.appendChild(moreTactics);
        }
        shortlist.appendChild(el('p', 'Methods are reported by ransomware.live; categories come from MITRE ATT&CK. One method can appear in several categories. Reports do not confirm current activity.', 'attack-map-note'));
        const actions = el('div', '', 'attack-map-actions');
        actions.append(button('View all techniques →', () => navigate({ view: 'ttps', q: '' })), button('Open evidence map →', () => navigate({ view: 'graph', mapKind: 'ttps' })));
        shortlist.appendChild(actions);
      }
      shortlist.appendChild(link('Group source ↗', `https://ransomware.live/group/${encodeURIComponent(state.group)}`, true));
    } else {
      renderDirectory();
    }
    const cveList = $('[data-overview-cves]'); cveList.replaceChildren();
    const cves = core.filter(model, { group: state.group, kind: 'cves' });
    cves.slice(0, 5).forEach((r) => {
      const row = el('div', '', 'group-short-row');
      row.append(button(r.value, () => navigate({ view: 'cves', q: r.value, coverage: 'all' })), cveSummary(r, true));
      cveList.appendChild(row);
    });
    if (!cves.length) cveList.appendChild(el('p', 'No reported CVEs for this selection.', 'group-small'));
    else cveList.appendChild(button(`Explore ${cves.length} CVEs →`, () => navigate({ view: 'cves', q: '', coverage: 'all' })));
  }
  function renderRecords() {
    const kind = state.view;
    const scoped = core.filter(model, { group: state.group, kind, query: state.q, type: kind === 'iocs' ? state.type : '' });
    const matched = scoped.filter((r) => r.matched).length;
    const coverage = $('[data-record-coverage]');
    coverage.options[1].textContent = `In top feed (${matched})`; coverage.options[1].disabled = matched === 0;
    coverage.options[2].textContent = `Outside top feed (${scoped.length - matched})`; coverage.options[2].disabled = scoped.length === matched;
    coverage.value = state.coverage;
    $('[data-coverage-label]').hidden = kind === 'ttps'; $('[data-type-label]').hidden = kind !== 'iocs';
    $('[data-record-type]').value = state.type;
    $('[data-record-search]').value = state.q;
    $('[data-record-search]').placeholder = kind === 'ttps' ? 'Technique name, ID or tactic…' : kind === 'cves' ? 'CVE, product, vendor or description…' : 'IP, domain, URL or hash…';
    const records = core.filter(model, { group: state.group, kind, query: state.q, coverage: state.coverage, type: kind === 'iocs' ? state.type : '' });
    const pages = Math.ceil(records.length / 20); page = Math.max(0, Math.min(page, pages - 1));
    const recordNames = { iocs: 'addresses and files', cves: 'security flaws', ttps: 'techniques' };
    $('[data-record-status]').textContent = records.length
      ? `${page * 20 + 1}–${Math.min(records.length, page * 20 + 20)} of ${records.length.toLocaleString()} ${recordNames[kind]}`
      : 'No matches. Try another group or clear the filters.';
    if (kind === 'iocs' && state.group && model.groups.get(state.group)?.ioc_endpoint_available === false) {
      $('[data-record-status]').textContent = 'The source has no address or file collection for this group.';
    }
    if (kind === 'iocs' && !state.group && model.groupsWithoutIocCollection > 0) {
      $('[data-record-status]').textContent += ` · ${model.groupsWithoutIocCollection} groups lack address and file coverage.`;
    }
    const body = $('[data-record-rows]');
    const scope = JSON.stringify([kind, state.group, state.coverage, state.type, state.q, page]);
    const expanded = new Set(body.dataset.scope === scope
      ? [...body.querySelectorAll('button[aria-expanded="true"][aria-controls]')].map(b => b.getAttribute('aria-controls'))
      : []);
    body.dataset.scope = scope;
    body.replaceChildren();
    body.closest('table').classList.toggle('cve-record-table', kind === 'cves');
    records.slice(page * 20, page * 20 + 20).forEach((r, index) => {
      const row = el('tr', '', 'group-record-row'); const value = el('td'); value.appendChild(el('code', r.value));
      if (kind !== 'cves') value.appendChild(el('small', r.type, 'group-small'));
      if (r.name) value.appendChild(el('strong', r.name, 'group-technique-name'));
      if (r.kind === 'ttps') value.appendChild(techniqueContext(r));
      if (r.kind === 'cves') value.appendChild(cveSummary(r));
      const groups = el('td'); groups.appendChild(groupLinks(r.groups));
      const actions = el('td'); actions.appendChild(investigate(r));
      actions.appendChild(button('View map', () => {
        navigate({ view: 'graph', group: state.group || r.groups[0] || '', mapKind: r.kind, evidence: r.key });
      }));
      row.append(value, el('td', coverageLabel(r)), groups, actions);
      ['Evidence', 'Coverage', 'Reported groups', 'Details'].forEach((label, index) => { row.cells[index].dataset.label = label; });
      body.appendChild(row);
      {
        const extra = el('tr', '', 'cve-receipt-row group-receipt-row');
        extra.hidden = true;
        extra.id = 'receipt-' + kind + '-' + index;
        const cell = el('td'); cell.colSpan = 4; extra.appendChild(cell); body.appendChild(extra);
        const toggle = button('Evidence', () => {
          if (!cell.firstChild) cell.appendChild(receiptPanel(r));
          extra.hidden = !extra.hidden;
          toggle.setAttribute('aria-expanded', String(!extra.hidden));
        });
        toggle.setAttribute('aria-label', 'Evidence for ' + r.value);
        toggle.setAttribute('aria-controls', extra.id);
        toggle.setAttribute('aria-expanded', 'false');
        if (expanded.has(extra.id)) {
          cell.appendChild(receiptPanel(r));
          extra.hidden = false;
          toggle.setAttribute('aria-expanded', 'true');
        }
        actions.appendChild(toggle);
      }
    });
    $('[data-page-label]').textContent = pages ? `Page ${page + 1} of ${pages}` : 'No results';
    $('[data-prev]').disabled = page === 0; $('[data-next]').disabled = !pages || page + 1 >= pages;
  }
  const svgElement = (tag, attrs, text) => {
    const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.entries(attrs).forEach(([key, value]) => n.setAttribute(key, value)); if (text) n.textContent = text; return n;
  };
  let networkOpen = !window.matchMedia('(max-width: 700px)').matches;
  function followGroup(name) {
    if (name !== state.group) {
      // Keep the same item in view, even if it falls outside the next group's first twelve.
      const evidence = currentMap.selected.groups.includes(name) ? selectedKey : '';
      navigate({ group: name, evidence, q: '', coverage: 'all', type: '' });
      $('[data-map-reader]').scrollIntoView({ block: 'nearest' });
    }
  }
  function renderPath(graph) {
    $('[data-map-reader]').hidden = !graph.selected;
    if (!graph.selected) return;
    const item = graph.selected;
    const index = graph.evidence.indexOf(item);
    $('[data-map-position]').textContent = `${index + 1} of ${graph.evidence.length} mapped`;
    $('[data-map-prev]').disabled = index === 0;
    $('[data-map-next]').disabled = index === graph.evidence.length - 1;
    const path = $('[data-map-path]');
    path.replaceChildren();
    const step = (label, value) => {
      const box = el('div', '', 'map-step');
      box.appendChild(el('small', label));
      if (value) box.appendChild(el('strong', value));
      path.appendChild(box);
      return box;
    };
    step('Group', graph.group);
    const middle = step({ cves: 'Reported flaw', iocs: 'Reported address or file', ttps: 'Reported technique' }[item.kind], item.value);
    if (item.name || item.cveContext?.title) middle.appendChild(el('span', item.name || item.cveContext.title));
    const others = item.groups.filter(name => name !== graph.group);
    const end = step('Also reported for', others.length ? '' : 'No other group in this snapshot');
    const links = el('div', '', 'map-peers');
    end.appendChild(links);
    const add = (host, name) => host.appendChild(button(name, () => followGroup(name), 'map-peer'));
    others.slice(0, 4).forEach(name => add(links, name));
    if (others.length > 4) {
      const extra = el('details');
      extra.appendChild(el('summary', `${others.length - 4} more groups`));
      const rest = el('div', '', 'map-peers');
      others.slice(4).forEach(name => add(rest, name));
      extra.appendChild(rest);
      end.appendChild(extra);
    }
  }
  for (const [selector, offset] of [['[data-map-prev]', -1], ['[data-map-next]', 1]]) {
    $(selector).addEventListener('click', () => {
      const next = currentMap.evidence[currentMap.evidence.indexOf(currentMap.selected) + offset];
      if (next) selectEvidence(next.key);
    });
  }
  $('[data-map-switch]').addEventListener('click', () => {
    networkOpen = !networkOpen;
    renderGraph();
    if (networkOpen && window.matchMedia('(max-width: 700px)').matches) {
      const toolbar = $('[data-map-toolbar]');
      (toolbar.hidden ? $('#connection-network') : toolbar).scrollIntoView({ block: 'start' });
    }
  });
  function selectEvidence(key, focus = false) {
    mapHover = ''; selectedKey = key; state.evidence = key; renderGraph();
    history.replaceState(null, '', `#${new URLSearchParams(Object.entries(state).filter(([, value]) => value))}`);

    if (focus && !mapCy) $('[data-map]').querySelector(`.map-node.is-selected[data-kind="${state.mapKind}"]`)?.focus();
  }
  function mapPositions(graph, layout) {
    const positions = new Map();
    positions.set(`group:${graph.group}`, layout === 'orbit' ? { x: 0, y: 0 } : { x: -310, y: 0 });
    graph.evidence.forEach((record, index) => {
      if (layout === 'orbit') {
        const angle = -Math.PI / 2 + index * 2 * Math.PI / Math.max(graph.evidence.length, 1);
        positions.set(record.key, { x: Math.cos(angle) * 375, y: Math.sin(angle) * 290 });
      } else positions.set(record.key, { x: 0, y: (index - (graph.evidence.length - 1) / 2) * 58 });
    });
    graph.visibleGroups.forEach((name, index) => {
      if (layout === 'orbit') {
        const angle = -Math.PI / 2 + (index + 0.5) * 2 * Math.PI / Math.max(graph.visibleGroups.length, 1);
        positions.set(`group:${name}`, { x: Math.cos(angle) * 580, y: Math.sin(angle) * 440 });
      } else positions.set(`group:${name}`, { x: 330, y: (index - (graph.visibleGroups.length - 1) / 2) * 62 });
    });
    return positions;
  }
  function spotlightMap() {
    if (!mapCy) return;
    mapCy.elements().removeClass('is-muted is-linked is-current is-concealed');
    const active = mapCy.getElementById(mapHover || selectedKey);
    if (!active.length) return;
    const neighborhood = active.closedNeighborhood();
    if (currentMap?.links.length > 40 && !mapAllLinks) {
      const focusEdges = mapCy.edges().filter((edge) => edge.source().data('focus') === 1);
      mapCy.edges().difference(focusEdges.union(active.connectedEdges())).addClass('is-concealed');
    }
    if (mapHover || !mapAllLinks) mapCy.elements().difference(neighborhood).addClass('is-muted');
    neighborhood.addClass('is-linked');
    active.addClass('is-current');
  }
  function applyMapLayout(graph) {
    if (!mapCy) return;
    const positions = mapPositions(graph, state.layout);
    mapCy.layout({ name: 'preset', positions: (node) => positions.get(node.id()) || node.position(),
      animate: !window.matchMedia?.('(prefers-reduced-motion: reduce)').matches,
      animationDuration: 380, fit: true, padding: 46 }).run();
    renderedMapLayout = state.layout;
  }
  function renderCanvasMap(graph) {
    const host = $('[data-map-canvas]');
    if (typeof window.cytoscape !== 'function' || !document.createElement('canvas').getContext) {
      host.hidden = true; $('.group-map-scroll').hidden = false; return false;
    }
    const sceneKey = JSON.stringify([graph.group, graph.evidence.map((r) => r.key), graph.visibleGroups, graph.links]);
    host.hidden = false;
    $('.group-map-scroll').hidden = true;
    if (mapCy && mapSceneKey === sceneKey) {
      if (renderedMapLayout !== state.layout) applyMapLayout(graph);
      spotlightMap(); return true;
    }
    mapCy?.destroy(); mapCy = null; mapSceneKey = ''; mapHover = '';
    const positions = mapPositions(graph, state.layout);
    const groupNode = (name, focus) => ({ data: { id: `group:${name}`, kind: 'group', name, label: name, focus: focus ? 1 : 0 }, position: positions.get(`group:${name}`) });
    const elements = [groupNode(graph.group, true), ...graph.visibleGroups.map((name) => groupNode(name, false)),
      ...graph.evidence.map((record) => ({ data: { id: record.key, kind: 'evidence', evidenceKind: record.kind, key: record.key, label: record.value,
        shortLabel: record.value.length > 27 ? `${record.value.slice(0, 24)}…` : record.value,
        matched: record.matched ? 1 : 0 }, position: positions.get(record.key) })),
      ...graph.links.map((edge, index) => ({ data: { id: `link:${index}`, source: `group:${edge.group}`, target: edge.evidence } }))];
    try {
      mapCy = window.cytoscape({ container: host, elements, layout: { name: 'preset', fit: true, padding: 46 },
        minZoom: .12, maxZoom: 3, wheelSensitivity: .16, boxSelectionEnabled: false,
        style: [
          { selector: 'node', style: { 'label': 'data(label)', 'font-family': 'system-ui, sans-serif', 'font-size': 14,
            'font-weight': 600, 'color': '#f4f7f0', 'text-valign': 'center', 'text-halign': 'center',
            'text-wrap': 'ellipsis', 'text-max-width': 155, 'text-outline-width': 0,
            'shape': 'round-rectangle', 'width': 170, 'height': 44, 'border-width': 2,
            'background-color': '#26352f', 'border-color': '#9cb19a' } },
          { selector: 'node[kind = "group"]', style: { 'width': 154, 'height': 52, 'background-color': '#3c3030', 'border-color': '#d8ad86' } },
          { selector: 'node[focus = 1]', style: { 'background-color': '#75513b', 'border-color': '#ffce9c', 'border-width': 3 } },
          { selector: 'node[kind = "evidence"]', style: { 'label': 'data(shortLabel)', 'background-color': '#203955', 'border-color': '#93b7dd' } },
          { selector: 'node[matched = 1]', style: { 'background-color': '#134c4a', 'border-color': '#5ce1cd' } },
          { selector: 'node[evidenceKind = "ttps"]', style: { 'background-color': '#3a3046', 'border-color': '#c1a4da' } },
          { selector: 'edge', style: { 'curve-style': 'bezier', 'line-color': '#96b6d4', 'width': 1.8, 'opacity': .32 } },
          { selector: 'edge.is-concealed', style: { 'opacity': 0 } },
          { selector: 'edge.is-linked', style: { 'line-color': '#73f3de', 'width': 4, 'opacity': 1 } },
          { selector: 'node.is-linked', style: { 'opacity': 1 } },
          { selector: 'node.is-current', style: { 'border-color': '#fff0bf', 'border-width': 4, 'shadow-blur': 18,
            'shadow-color': '#eac07e', 'shadow-opacity': .55 } },
          { selector: '.is-muted', style: { 'opacity': .48 } },
        ] });
      mapSceneKey = sceneKey;
      renderedMapLayout = state.layout;
      mapCy.on('mouseover', 'node', (event) => { mapHover = event.target.id(); spotlightMap(); host.title = event.target.data('label'); });
      mapCy.on('mouseout', 'node', () => { mapHover = ''; spotlightMap(); host.removeAttribute('title'); });
      mapCy.on('tap', 'node', (event) => {
        const node = event.target.data();
        if (node.kind === 'evidence') selectEvidence(node.key);
        else if (node.name !== state.group) followGroup(node.name);
      });

      spotlightMap();
      return true;
    } catch (error) {
      mapCy?.destroy(); mapCy = null; mapSceneKey = '';
      host.hidden = true; $('.group-map-scroll').hidden = false;
      return false;
    }
  }
  function renderFallbackMap(graph) {
    const svg = $('[data-map]'); svg.replaceChildren();
    const height = Math.max(330, graph.evidence.length * 44 + 100, graph.related.length * 44 + 100); svg.setAttribute('viewBox', `0 0 1000 ${height}`);
    svg.setAttribute('aria-label', `Reported associations: ${state.group}, ${graph.evidence.length} ${labels[state.mapKind]}, and ${graph.related.length} other groups`);
    for (const [x, text] of [[20, 'FOCUS GROUP'], [360, 'REPORTED EVIDENCE'], [750, 'ALSO REPORTED FOR']]) svg.appendChild(svgElement('text', { x, y: 24, class: 'map-heading' }, text));
    const node = (x, y, text, active, action, type) => {
      const g = svgElement('g', { transform: `translate(${x} ${y})`, tabindex: '0', role: 'button', 'aria-label': text, class: `map-node ${active ? 'is-selected' : ''}`, 'data-kind': type });
      g.appendChild(svgElement('title', {}, text)); g.appendChild(svgElement('rect', { width: 230, height: 34, rx: 6 }));
      g.appendChild(svgElement('text', { x: 12, y: 22 }, text.length > 25 ? `${text.slice(0, 22)}…` : text));
      g.addEventListener('click', action); g.addEventListener('keydown', (event) => { if (['Enter', ' '].includes(event.key)) { event.preventDefault(); action(); } }); svg.appendChild(g);
    };
    const edge = (x1, y1, x2, y2, active) => svg.appendChild(svgElement('path', { d: `M${x1},${y1} C${(x1 + x2) / 2},${y1} ${(x1 + x2) / 2},${y2} ${x2},${y2}`, class: `map-edge ${active ? 'is-selected' : ''}` }));
    graph.evidence.forEach((r, index) => edge(250, height / 2, 360, 60 + index * 44 + 17, r.key === selectedKey));
    const selectedY = 77 + Math.max(0, graph.evidence.findIndex((r) => r.key === selectedKey)) * 44;
    graph.related.forEach((name, index) => edge(590, selectedY, 750, height / 2 + (index - (graph.related.length - 1) / 2) * 44, true));
    node(20, height / 2 - 17, state.group, true, () => navigate({ view: 'overview' }), 'group');
    graph.evidence.forEach((r, index) => node(360, 60 + index * 44, r.value, r.key === selectedKey, () => selectEvidence(r.key, true), r.kind));
    graph.related.forEach((name, index) => node(750, height / 2 + (index - (graph.related.length - 1) / 2) * 44 - 17, name, false, () => followGroup(name), 'group'));
  }
  function renderMapRelationships(graph) {
    const host = $('[data-map-relationships]'); host.replaceChildren();
    graph.evidence.forEach((record) => {
      const row = el('div', '', 'group-map-relationship-row');
      row.appendChild(button(recordLabel(record), () => selectEvidence(record.key), 'group-link-button'));
      const shown = record.groups.filter((name) => name === graph.group || graph.visibleGroups.includes(name));
      row.appendChild(el('span', `${coverageLabel(record)} · Reported for ${shown.join(', ')}${record.groups.length > shown.length ? ` · +${record.groups.length - shown.length} outside this map` : ''}`, 'group-small'));
      host.appendChild(row);
    });
  }
  function renderMapSummary(graph) {
    const host = $('[data-map-summary]'); host.replaceChildren();
    if (!graph.total) {
      const empty = el('div', '', 'group-map-empty');
      empty.append(el('strong', `No ${labels[state.mapKind]} reported for ${graph.group}`),
        el('span', 'This is an empty published snapshot for this evidence type, not proof that the group has no activity. Try another evidence type or group.'));
      host.appendChild(empty); return;
    }
    const scopeNote = graph.total > graph.evidence.length ? 'Search can bring any other record into view.' : 'All records of this type are shown.';
    const stats = [
      [`${graph.evidence.length} / ${graph.total}`, `${labels[state.mapKind]} mapped`, scopeNote],
      state.mapKind === 'ttps'
        ? [`${graph.visibleGroups.length} / ${graph.visibleGroupsTotal}`, 'Other groups in this sample', 'Linked to the shown techniques; capped for readability.']
        : [String(graph.summary.exactFeedMatches), 'Exact feed matches', `Of ${graph.evidence.length} shown; not independent confirmation.`],
      state.mapKind === 'ttps'
        ? [String(graph.links.length), 'Direct map links', 'Reported group-to-technique associations.']
        : [String(graph.summary.sharedRecords), 'Records reported for 2+ groups', 'Shared reporting does not imply collaboration.'],
    ];
    stats.forEach(([value, label, note]) => {
      const card = el('div', '', 'group-map-stat');
      card.append(el('strong', value), el('span', label), el('small', note)); host.appendChild(card);
    });
  }
  function renderMapInspector(graph) {
    const host = $('[data-map-inspector]'); host.replaceChildren();
    const record = graph.selected;
    if (!record) { host.appendChild(el('p', 'No evidence of this type in this snapshot. Choose another evidence type or group.')); return; }
    const iocLabels = { ipv4: 'IPv4 IOC', ipv6: 'IPv6 IOC', domain: 'Domain IOC', url: 'URL IOC', sha256: 'SHA-256 IOC', sha1: 'SHA-1 IOC', md5: 'MD5 IOC' };
    const kindLabel = record.kind === 'cves' ? 'CVE' : record.kind === 'ttps' ? 'ATT&CK technique'
      : Object.hasOwn(iocLabels, record.type) ? iocLabels[record.type] : 'IOC';
    const coverage = coverageLabel(record);
    const receipt = core.receipt(model, record, graph.group);
    const shortDate = (value) => {
      const date = new Date(value || '');
      return Number.isFinite(date.getTime()) ? date.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' }) : 'Not available';
    };
    host.append(el('span', `SELECTED ${kindLabel}`, 'group-map-inspector-kicker'), el('strong', record.value));
    if (record.name) host.appendChild(el('h3', record.name));
    if (record.kind === 'ttps') host.appendChild(techniqueContext(record));
    host.appendChild(el('p', record.kind === 'ttps'
      ? 'Reported for the group as a whole; it is not automatically attached to each IOC.'
      : 'A reported group association; it does not establish current use or local compromise.', 'group-map-inspector-note'));
    const facts = el('dl', '', 'group-map-facts');
    for (const [label, value] of [
      [record.kind === 'ttps' ? 'Evidence type' : 'Feed status', coverage], ['Reported groups', String(record.groups.length)],
      ['First tracked locally', shortDate(receipt?.first_observed)],
      ['Confirmed by provider', shortDate(receipt?.provider_confirmed_at || model.generatedAt)],
      ['Local match checked', shortDate(receipt?.last_match_checked_at || model.history?.checked_at)],
    ]) {
      const pair = el('div'); pair.append(el('dt', label), el('dd', value)); facts.appendChild(pair);
    }
    host.appendChild(facts);
    if (record.kind === 'cves') host.appendChild(cveSummary(record));
    host.appendChild(el('h3', 'Where it is reported on this map', 'group-map-inspector-heading'));
    const mapped = [graph.group, ...graph.visibleGroups].filter((name) => record.groups.includes(name));
    const list = el('ul', '', 'group-map-group-list');
    mapped.slice(0, 6).forEach((name) => {
      const row = el('li');
      const action = name === graph.group ? el('strong', name) : button(name, () => followGroup(name), 'group-map-group-button');
      const count = graph.evidence.filter((item) => item.groups.includes(name)).length;
      row.append(action, el('span', `${count} mapped record${count === 1 ? '' : 's'}`, 'group-small'));
      list.appendChild(row);
    });
    host.appendChild(list);
    if (record.groups.length > Math.min(mapped.length, 6)) host.appendChild(el('p',
      `+${record.groups.length - Math.min(mapped.length, 6)} more reported groups in the snapshot.`, 'group-small'));
    host.appendChild(button('See full record in evidence table →', () => navigate({ view: record.kind, q: record.value, coverage: 'all', type: '' }), 'group-link-button'));
    host.appendChild(investigate(record));
    host.appendChild(evidenceReceipt(record));
  }
  function updateMapSearch() {
    const input = $('[data-map-search]'), host = $('[data-map-results]');
    const term = input.value.trim().toLowerCase().replaceAll('[.]', '.');
    host.replaceChildren(); host.hidden = !term;
    if (!term || !model || state.view !== 'graph') return;
    const matches = core.filter(model, { group: state.group, kind: state.mapKind, query: term }).slice(0, 8);
    matches.forEach((record) => host.appendChild(button(`${recordLabel(record)} · ${coverageLabel(record)}`,
      () => { input.value = ''; host.hidden = true; selectEvidence(record.key); }, 'group-map-result')));
    if (!matches.length) host.appendChild(el('p', 'No matching record for this group and evidence type.', 'group-small'));
  }
  function renderGraph() {
    const graph = core.graph(model, state.group, state.mapKind, selectedKey); currentMap = graph; selectedKey = graph.selected?.key || '';
    $('[data-map-kind]').value = state.mapKind;
    $('[data-map-layout]').value = state.layout;
    const choice = $('[data-map-evidence]'); choice.replaceChildren();
    graph.evidence.forEach((r) => { const option = el('option', recordLabel(r)); option.value = r.key; choice.appendChild(option); }); choice.value = selectedKey; choice.disabled = !graph.selected;
    const denseMap = graph.links.length > 40;
    $('[data-map-all-links-wrap]').hidden = graph.evidence.length < 2;
    $('[data-map-all-links]').checked = mapAllLinks;
    renderPath(graph);
    renderMapSummary(graph);
    const toggle = $('[data-map-switch]');
    toggle.textContent = networkOpen ? 'Hide network' : 'Show network';
    toggle.setAttribute('aria-expanded', String(networkOpen));
    $('#connection-network').hidden = !networkOpen;
    $('[data-map-workspace]').classList.toggle('reader-only', !networkOpen);
    $('[data-map-legend]').classList.toggle('is-technique', state.mapKind === 'ttps');
    $('[data-map-legend-matched]').hidden = state.mapKind === 'ttps';
    $('[data-map-legend-candidate]').textContent = state.mapKind === 'ttps' ? 'Group-level technique' : 'Outside top feed';
    $('[data-map-status]').hidden = !graph.total || !networkOpen || (state.mapKind === 'ttps' && (!denseMap || mapAllLinks));
    $('[data-map-status]').textContent = `${state.mapKind === 'ttps' ? '' : `${graph.links.length} direct reported links in this map. `}${denseMap && !mapAllLinks ? 'Dense map: focus and selected links are shown; hover a node or turn on All links to reveal the rest. ' : ''}`.trim();
    $('[data-map-toolbar]').hidden = !graph.total || !networkOpen;
    $('[data-map-workspace]').hidden = !graph.total;
    $('[data-map-relationships-wrap]').hidden = !graph.total;
    if (graph.total && networkOpen) {
      const interactive = renderCanvasMap(graph);
      if (!interactive) {
        renderFallbackMap(graph);
        $('[data-map-status]').hidden = false;
        $('[data-map-status]').textContent = 'Select an item to see its related groups.';
      }
      $('[data-map-toolbar]').hidden = !interactive;
    }
    else if (mapCy) { mapCy.destroy(); mapCy = null; mapSceneKey = ''; }
    renderMapRelationships(graph);
    updateMapSearch();
    renderMapInspector(graph);
    $('[data-map-export]').disabled = !graph.selected;
  }
  function render() {
    if (state.view !== 'iocs') state.type = '';
    if (state.view === 'ttps') state.coverage = 'all';
    if (state.view === 'graph' && !state.group && model) {
      const counts = new Map();
      for (const record of model.records) {
        if (record.kind === state.mapKind) {
          for (const name of record.groups) counts.set(name, (counts.get(name) || 0) + 1);
        }
      }
      let highest = -1;
      for (const name of model.groups.keys()) {
        const count = counts.get(name) || 0;
        if (count > highest) { highest = count; state.group = name; }
      }
    }
    const explanations = {
      overview: 'Select a total to see the reports.',
      changes: 'See when SwiftIOC first observed a change in reported connections.',
      cves: 'Browse security flaws that the source associates with these groups.',
      iocs: 'Browse addresses, websites and files reported in connection with these groups.',
      ttps: 'Explore attack methods reported for these groups.',
      graph: 'Choose an item to see which groups are linked to it.'
    };
    $('[data-view-explainer]').textContent = explanations[state.view];
    if (document.activeElement !== $('[data-group-choice]')) $('[data-group-choice]').value = state.group;
    const active = $('[data-active-group]'); active.replaceChildren();
    active.append(el('h2', state.group || 'All groups'), el('span', 'Reports do not confirm current activity.', 'group-small'));
    document.querySelectorAll('[data-view]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.view === state.view)));
    document.querySelectorAll('[data-panel]').forEach((panel) => { panel.hidden = panel.dataset.panel !== (['iocs', 'cves', 'ttps'].includes(state.view) ? 'records' : state.view); });
    if (state.view !== 'graph' && mapCy) { mapCy.destroy(); mapCy = null; mapSceneKey = ''; }
    if (state.view === 'graph') renderGraph();
    else if (state.view === 'overview') renderOverview();
    else if (state.view === 'changes') renderChanges();
    else if (state.view !== 'graph') renderRecords();
    ensureCveContext();
  }
  window.addEventListener('swiftioc:technique-context', () => { if (model) render(); });
  $('[data-page-retry]').addEventListener('click', () => location.reload());
  service.ready.then((result) => {
    model = result;
    const freshness = window.SwiftIOCCore.evidenceFreshness(model.generatedAt, 48);
    $('[data-page-status]').textContent = freshness === 'unavailable'
      ? 'Provider snapshot date is unavailable, invalid, or in the future. Treat freshness as unknown.'
      : `ransomware.live · ${receiptDate.format(new Date(model.generatedAt))} UTC${freshness === 'stale' ? ' · Update delayed' : ''}`;
    model.groups.forEach((_, name) => { const option = el('option', name); option.value = name; $('#group-suggestions').appendChild(option); });
    [...new Set(model.records.filter((r) => r.kind === 'iocs').map((r) => r.type))].sort().forEach((type) => { const option = el('option', type); option.value = type; $('[data-record-type]').appendChild(option); });
    $('[data-explorer]').hidden = false; readLocation();
    window.addEventListener('hashchange', readLocation);
    document.querySelectorAll('[data-view]').forEach((b) => b.addEventListener('click', () => {
      const view = b.dataset.view;
      const change = { view, q: '', coverage: 'all', type: '' };
      if (view === 'graph') {
        const kinds = new Set((state.group ? model.byGroup.get(state.group) || [] : model.records).map(r => r.kind));
        change.mapKind = [state.view, state.mapKind, 'cves', 'iocs', 'ttps'].find(kind => kinds.has(kind)) || state.mapKind;
      }
      navigate(change);
    }));
    const applyGroup = () => {
      const value = $('[data-group-choice]').value.trim();
      const match = [...model.groups.keys()].find((name) => name.toLowerCase() === value.toLowerCase());
      $('[data-group-help]').textContent = '';
      if (!value) {
        if (state.group) navigate({ group: '', view: state.view === 'graph' ? 'overview' : state.view, q: '', type: '', coverage: 'all' });
      }
      else if (match) { if (state.group !== match) selectGroup(match); }
      else $('[data-group-help]').textContent = 'No exact group found. Choose a suggestion, or use All groups to search the directory.';
    };
    $('[data-group-form]').addEventListener('submit', (event) => { event.preventDefault(); applyGroup(); });
    $('[data-group-choice]').addEventListener('input', () => { $('[data-group-help]').textContent = ''; });
    $('[data-group-choice]').addEventListener('change', (event) => {
      if (event.target.value.trim() && model.groups.has(event.target.value.trim())) applyGroup();
    });
    $('[data-clear-group]').addEventListener('click', () => { $('[data-group-help]').textContent = ''; resetDirectory(); navigate({ group: '', view: 'overview', q: '', coverage: 'all', type: '' }); });
    $('[data-directory-search]').addEventListener('input', (event) => { directoryState.query = event.target.value.slice(0, 2048); directoryState.page = 0; renderDirectory(); });
    $('[data-directory-kind]').addEventListener('change', (event) => { directoryState.kind = event.target.value; directoryState.page = 0; renderDirectory(); });
    $('[data-directory-sort]').addEventListener('change', (event) => { directoryState.sort = event.target.value; directoryState.page = 0; renderDirectory(); });
    $('[data-directory-prev]').addEventListener('click', () => moveDirectoryPage(-1));
    $('[data-directory-next]').addEventListener('click', () => moveDirectoryPage(1));
    function resetDirectory() {
      Object.assign(directoryState, { query: '', kind: '', sort: 'name', page: 0 });
      $('[data-directory-search]').value = ''; $('[data-directory-kind]').value = ''; $('[data-directory-sort]').value = 'name';
    }
    $('[data-directory-reset]').addEventListener('click', () => {
      resetDirectory(); renderDirectory();
      $('[data-directory-search]').focus();
    });
    $('[data-record-search]').addEventListener('input', (event) => navigate({ q: event.target.value }, true));
    $('[data-record-coverage]').addEventListener('change', (event) => navigate({ coverage: event.target.value }));
    $('[data-record-type]').addEventListener('change', (event) => navigate({ type: event.target.value }));
    function turnPage(offset) {
      page += offset;
      renderRecords();
      const params = new URLSearchParams(location.hash.slice(1));
      if (page) params.set('page', String(page + 1));
      else params.delete('page');
      history.pushState(null, '', '#' + params);
      const status = $('[data-record-status]');
      status.focus({ preventScroll: true });
      status.scrollIntoView({ block: 'start', behavior: 'instant' });
    }
    $('[data-prev]').addEventListener('click', () => turnPage(-1));
    $('[data-next]').addEventListener('click', () => turnPage(1));
    $('[data-change-days]').addEventListener('change', () => { changeLimit = 30; renderChanges(); });
    $('[data-change-more]').addEventListener('click', () => { changeLimit += 30; renderChanges(); });
    $('[data-map-kind]').addEventListener('change', (event) => { $('[data-map-search]').value = ''; navigate({ mapKind: event.target.value }); });
    $('[data-map-search]').addEventListener('input', updateMapSearch);
    $('[data-map-evidence]').addEventListener('change', (event) => selectEvidence(event.target.value));
    $('[data-map-all-links]').addEventListener('change', (event) => { mapAllLinks = event.target.checked; renderGraph(); });
    $('[data-map-layout]').addEventListener('change', (event) => {
      state.layout = event.target.value === 'orbit' ? 'orbit' : 'lanes';
      history.replaceState(null, '', `#${new URLSearchParams(Object.entries(state).filter(([, value]) => value))}`);
      if (mapCy && currentMap) applyMapLayout(currentMap);
      else renderGraph();
    });
    $('[data-map-fit]').addEventListener('click', () => mapCy?.fit(undefined, 46));
    for (const [selector, factor] of [['[data-map-zoom-in]', 1.25], ['[data-map-zoom-out]', .8]]) {
      $(selector).addEventListener('click', () => {
        if (!mapCy) return;
        const host = $('[data-map-canvas]');
        mapCy.zoom({ level: Math.max(.12, Math.min(3, mapCy.zoom() * factor)),
          renderedPosition: { x: host.clientWidth / 2, y: host.clientHeight / 2 } });
      });
    }
    $('[data-map-export]').addEventListener('click', () => {
      if (!currentMap) return;
      const nodes = [{ id: `group:${currentMap.group}`, type: 'group', value: currentMap.group },
        ...currentMap.evidence.map((r) => ({ id: r.key, type: r.type, value: r.value, in_swiftioc: r.matched })),
        ...currentMap.visibleGroups.map((name) => ({ id: `group:${name}`, type: 'group', value: name }))];
      const edges = currentMap.links.map((edge) => ({ from: `group:${edge.group}`, to: edge.evidence,
        relationship: edge.relationship }));
      const blob = new Blob([JSON.stringify({ schema_version: 1, source: 'ransomware.live', generated_at: model.generatedAt,
        scope: 'displayed-evidence-map', selected_evidence: currentMap.selected?.key || null,
        limits: { evidence: 12, other_groups: 10 },
        caveat: 'These are reported group-to-record associations. Layout, proximity and shared records do not establish current use, local exposure, collaboration or campaign attribution.',
        nodes, edges }, null, 2)], { type: 'application/json' });
      const href = URL.createObjectURL(blob); const a = link('', href); a.download = 'swiftioc-group-map.json'; a.click(); setTimeout(() => URL.revokeObjectURL(href), 1000);
    });
  }).catch(() => {
    $('[data-page-status]').textContent = 'Group evidence could not be loaded. Other intelligence remains available.';
    $('[data-page-retry]').hidden = false;
  });
})();
