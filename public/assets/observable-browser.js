(() => {
  'use strict';
  const root = document.querySelector('#observable-browser');
  if (!root) return;
  const find = (selector) => root.querySelector(selector);
  const kind = find('[data-observable-kind]');
  const search = find('[data-observable-search]');
  const clear = find('[data-observable-clear]');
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

  const view = find('[data-observable-view]');
  const profile = find('[data-malware-profile]');
  let evidence;
  const cache = new Map();
  function json(path) {
    if (!cache.has(path)) {
      const request = fetch(path, { signal: AbortSignal.timeout(30000) }).then((response) => {
        if (!response.ok) throw new Error('Publication unavailable');
        return response.json();
      }).catch((error) => { cache.delete(path); throw error; });
      cache.set(path, request);
    }
    return cache.get(path);
  }
  const evidenceFile = 'collections/observable-evidence.json';
  // Reuse the same publication requests across both explorers.
  window.SwiftIOCReportData = {
    labels: () => json(evidenceFile),
    files: () => json('collections/ioc-correlations.json'),
  };
  function text(parent, tag, value) {
    const node = document.createElement(tag);
    node.textContent = value;
    parent.appendChild(node);
    return node;
  }
  function lookup(parent, value) {
    const link = text(parent, 'a', value);
    link.href = '#ioc=' + encodeURIComponent(value);
  }
  function profileLink(parent, name) {
    const button = text(parent, 'button', 'Explore ' + name);
    button.className = 'button ghost';
    button.type = 'button';
    button.addEventListener('click', async () => {
      root.open = true;
      await load();
      if (!rows) return;
      label.value = name.toLowerCase();
      view.value = '';
      kind.value = '';
      page = 0;
      render();
      label.focus();
      root.scrollIntoView({ block: 'start' });
    });
  }
  function profileFor(selected, changes) {
    profile.replaceChildren();
    if (label.value) {
      text(profile, 'h3', label.selectedOptions[0].textContent);
      const counts = new Map();
      for (const row of selected) {
        const type = kinds.get(row.type);
        counts.set(type, (counts.get(type) || 0) + 1);
      }
      const types = text(profile, 'div', '');
      types.className = 'observable-fields';
      for (const [type, count] of counts) {
        const button = text(types, 'button', count + ' ' + type.toLowerCase());
        button.type = 'button';
        button.className = 'button ghost';
        button.setAttribute('aria-pressed', String(kind.value === type && !view.value));
        button.addEventListener('click', () => {
          kind.value = type;
          view.value = '';
          page = 0;
          render();
          kind.focus();
        });
      }
      if (!counts.size) text(types, 'p', 'No retained indicators for this label.');
      const feeds = new Set([...selected, ...changes].map((row) => row.feed).filter(Boolean));
      text(profile, 'p', 'Label sources: ' + [...feeds].join(', '));
      const latest = selected.filter((row) => row.last_seen).sort((a, b) => b.last_seen.localeCompare(a.last_seen)).slice(0, 3);
      if (latest.length) {
        const recent = document.createElement('details');
        text(recent, 'summary', 'Latest retained observations');
        for (const row of latest) {
          const line = text(recent, 'p', row.last_seen + ' · ');
          lookup(line, row.indicator);
        }
        profile.appendChild(recent);
      }
    }
    if (evidence.previous_at && (label.value || view.value)) {
      const entered = changes.filter((row) => row.event === 'Entered').length;
      const moved = changes.filter((row) => row.membership_reason === 'outside_main_feed').length;
      const archiveStatus = changes.some((row) => row.membership_reason) ? moved + ' of those that left were still in the eligible archive.' : 'Archive status is unavailable for this older comparison.';
      text(profile, 'p', entered + ' entered the retained feed · ' + (changes.length - entered) + ' left between publications ' +
        evidence.previous_at + ' and ' + evidence.generated_at + '. ' + archiveStatus + ' Leaving does not mean safe. Counts cover all supported types.');
    } else if (!evidence.previous_at) text(profile, 'p', 'A comparable previous publication is unavailable.');
  }

  function loadDisclosure(panel, body, populate) {
    let busy = false;
    panel.addEventListener('toggle', async () => {
      if (!panel.open || busy || panel.dataset.loaded) return;
      busy = true;
      body.textContent = 'Loading evidence…';
      try {
        await populate();
        panel.dataset.loaded = 'true';
      } catch { body.textContent = 'Evidence unavailable. Close and reopen to retry.'; }
      finally { busy = false; }
    });
  }

  const brief = document.querySelector('[data-publisher-brief]');
  if (brief) {
    const body = brief.querySelector('div');
    loadDisclosure(brief, body, async () => {
      const data = await json('collections/publisher-additions.json');
      body.replaceChildren();
      const events = Array.isArray(data.events) ? data.events : [];
      const intro = text(body, 'p', 'See when SwiftIOC first collected the same indicator from another reporting source. Collection dates do not establish independent reports or when an attack happened.');
      intro.className = 'publisher-intro';
      function dateLabel(value) {
        const time = Date.parse(value);
        return Number.isFinite(time)
          ? new Date(time).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZone: 'UTC' }) + ' UTC'
          : 'Date unavailable';
      }
      if (data.tracking_since) {
        const coverage = text(body, 'p', 'Tracking available since ' + dateLabel(data.tracking_since));
        coverage.className = 'publisher-coverage';
      }
      if (!events.length) {
        const empty = text(body, 'p', 'No source additions are available in the tracked records.');
        empty.className = 'publisher-empty';
        return;
      }
      const list = document.createElement('ol');
      list.className = 'publisher-events';
      for (const event of events) {
        const item = document.createElement('li');
        item.className = 'publisher-event';
        const heading = document.createElement('div');
        heading.className = 'publisher-event-heading';
        text(heading, 'span', 'Shared indicator').className = 'publisher-eyebrow';
        lookup(heading, event.indicator);
        item.appendChild(heading);
        const timeline = document.createElement('div');
        timeline.className = 'publisher-timeline';
        for (const [label, source, at] of [['First collected', event.earlier, event.earlier_at], ['Also collected', event.added, event.added_at]]) {
          const step = document.createElement('div');
          step.className = 'publisher-step';
          text(step, 'span', label).className = 'publisher-step-label';
          text(step, 'strong', source || 'Source unavailable');
          const date = text(step, 'time', dateLabel(at));
          if (Number.isFinite(Date.parse(at))) date.dateTime = at;
          timeline.appendChild(step);
        }
        item.appendChild(timeline);
        list.appendChild(item);
      }
      body.appendChild(list);
    });
  }

  const sharedFiles = document.querySelector('[data-shared-files]');
  if (sharedFiles) {
    const body = sharedFiles.querySelector('[data-shared-files-body]');
    loadDisclosure(sharedFiles, body, async () => {
      const correlations = await json('collections/ioc-correlations.json');
      body.replaceChildren();
      const files = new Map();
      for (const entry of correlations.delivery || []) {
        if (!entry.sha256 || !entry.url) continue;
        if (!files.has(entry.sha256)) files.set(entry.sha256, new Map());
        files.get(entry.sha256).set(entry.url, entry);
      }
      const shared = [...files.entries()].filter(([, urls]) => urls.size > 1).sort((a, b) => b[1].size - a[1].size);
      text(body, 'p', 'URLhaus reported these files at multiple URLs. Shared content does not establish common ownership or current activity. Only URLs checked by SwiftIOC are included.');
      const coverage = correlations.coverage?.urlhaus;
      if (coverage) {
        text(body, 'p', `${Number(coverage.requests || 0).toLocaleString()} URLhaus requests attempted in this run · ${Number(coverage.due || 0).toLocaleString()} were due at its start. Unchecked URLs may contain additional connections.`);
        if (coverage.error || coverage.status === 'missing authentication') text(body, 'p', 'The URLhaus batch did not complete normally; coverage may be limited.');
        if (coverage.archive_status === 'unavailable') text(body, 'p', 'Archive coverage was unavailable for URL enrichment in this snapshot.');
      }
      if (!shared.length) { text(body, 'p', 'No shared files in the checked URLs of this snapshot.'); return; }
      for (const [sha, urls] of shared.slice(0, 8)) {
        const details = document.createElement('details');
        text(details, 'summary', `${urls.size} reported URLs for file ${sha.slice(0, 12)}…`);
        const file = text(details, 'p', 'File: '); lookup(file, sha);
        const list = document.createElement('ul');
        for (const entry of [...urls.values()].slice(0, 20)) {
          const item = text(list, 'li', ''); lookup(item, entry.url);
          text(item, 'small', ' · URLhaus checked ' + timestampForAdvisory(entry.checked_at) + (entry.url_scope === 'archive' ? ' · current archive' : entry.url_scope === 'retained' ? ' · retained feed' : ''));
        }
        details.appendChild(list);
        if (urls.size > 20) text(details, 'p', `Showing 20 of ${urls.size} URLs.`);
        body.appendChild(details);
      }
      if (shared.length > 8) text(body, 'p', `Showing 8 of ${shared.length} shared files.`);
    });
  }

  const timestampForAdvisory = value => Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString() : 'Unknown';
  function cveChanges(host, id, includeChanges = true, includeAdvisories = true) {
    const panel = document.createElement('details');
    text(panel, 'summary', 'Changes in group-linked CVE evidence');
    const body = document.createElement('div');
    panel.appendChild(body);
    host.appendChild(panel);
    if (includeAdvisories) {
    const advisories = document.createElement('details');
    text(advisories, 'summary', 'Related public advisories');
    const advisoryBody = document.createElement('div');
    advisories.appendChild(advisoryBody);
    host.appendChild(advisories);
    loadDisclosure(advisories, advisoryBody, async () => {
      const data = await json('iocs/advisory-context.json');
      advisoryBody.replaceChildren();
      const record = data.items[id] || {};
      if (!record.github && !record.cert_eu?.length) {
        text(advisoryBody, 'p', 'No related advisory was found in the checked sources. Coverage is limited; this CVE may not have been checked individually.');
        return;
      }
      if (record.github) {
        const a = text(advisoryBody, 'a', 'GitHub security advisory ↗');
        a.href = record.github.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
        text(advisoryBody, 'p', 'Last checked: ' + timestampForAdvisory(record.github.checked_at));
        for (const pkg of record.github.packages || []) {
          text(advisoryBody, 'p', [pkg.ecosystem, pkg.name, pkg.affected && 'Affected: ' + pkg.affected,
            pkg.fixed && 'Fixed: ' + pkg.fixed].filter(Boolean).join(' · '));
        }
      }
      for (const report of record.cert_eu || []) {
        const a = text(advisoryBody, 'a', 'CERT-EU advisory ↗');
        a.href = report.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
      }
    });
    }
    if (!includeChanges) { panel.remove(); return; }
    loadDisclosure(panel, body, async () => {
      const data = await json('iocs/group-cve-changes.json');
      const record = data.items[id];
      body.replaceChildren();
      if (!record) { text(body, 'p', 'No tracked group-linked comparison for this CVE.'); return; }
      if (!Object.keys(record.changes).length) {
        text(body, 'p', 'No value changes recorded across available comparisons. Publication: ' + data.generated_at);
        return;
      }
      for (const [name, change] of Object.entries(record.changes)) {
        text(body, 'h4', name);
        for (const [key, title] of [['before', 'Previously observed'], ['after', 'Updated value']]) {
          const { checked, value } = change[key];
          text(body, 'strong', title + ' · ' + checked);
          if (Array.isArray(value)) {
            const list = text(body, 'ul', '');
            for (const statement of value) text(list, 'li', statement);
          } else text(body, 'p', typeof value === 'number' ? Number((value * 100).toFixed(5)) + '%' : value ? 'Listed' : 'No KEV evidence in retained record');
        }
      }
    });
  }

  window.SwiftIOCObservableEvidence = { cveChanges, attach(host, row) {
    const panel = document.createElement('details');
    text(panel, 'summary', 'Reporting history & related indicators');
    host.appendChild(panel);
    let pending = false;
    panel.addEventListener('toggle', async () => {
      if (!panel.open || pending || panel.dataset.loaded) return;
      pending = true;
      const body = panel.querySelector('div') || document.createElement('div');
      panel.appendChild(body);
      body.textContent = 'Loading evidence…';
      try {
        const [context, history] = await Promise.all([json(evidenceFile), json('iocs/observable-history.json')]);
        body.replaceChildren();
        const key = row.type + ':' + row.indicator;
        if (context.labels[key]) profileLink(body, context.labels[key][0]);
        const change = (context.changes || []).find(item => item.type === row.type && item.indicator === row.indicator);
        const scoreChange = context.score_changes?.[key];
        if (change || scoreChange) {
          text(body, 'h4', 'Changes since the previous publication');
          if (change) text(body, 'p', change.event === 'Entered' ? 'Entered the retained feed in this publication.' :
            change.membership_reason === 'outside_main_feed' ? 'Moved out of the retained feed but remains eligible in the current archive.' :
            'No longer in the retained feed; this does not establish that the indicator is safe.');
          if (scoreChange) text(body, 'p', `Collector review score changed from ${scoreChange.before} to ${scoreChange.after}. The score is not a probability of compromise.`);
          text(body, 'p', `Compared ${timestampForAdvisory(context.previous_at)} with ${timestampForAdvisory(context.generated_at)}. Collection dates are not attack dates.`);
        }
        const receipts = Object.entries(history.items[key] || {}).sort((a, b) => a[1][0].localeCompare(b[1][0]));
        const currentSources = new Set(history.current_sources?.[key] || []);
        const recent = receipts.filter(([source]) => currentSources.has(source)).length;
        text(body, 'h4', receipts.length && history.current_sources
          ? recent + ' of ' + receipts.length + ' feeds included this item in the latest collection'
          : 'When each feed listed this item');
        const dates = receipts.flatMap(([, pair]) => pair.map(value => Date.parse(value))).filter(Number.isFinite);
        const start = Math.min(...dates);
        const span = Math.max(...dates) - start;
        const shortDate = new Intl.DateTimeFormat('en', { month:'short', day:'numeric',
          year:new Date(start).getFullYear() !== new Date(start + span).getFullYear() ? 'numeric' : undefined });
        if (receipts.length) {
          text(body, 'p', 'Lines connect the first and last collections. Gaps are possible. These dates don’t show when an attack happened.');
        }
        const chart = text(body, 'div', '');
        chart.className = 'feed-chart';
        receipts.sort(([a], [b]) => Number(currentSources.has(b)) - Number(currentSources.has(a)));
        for (const [source, [first, latest]] of receipts) {
          const publisher = window.SwiftIOCCore?.sourceProviders({source})[0]?.label || source;
          const current = currentSources.has(source);
          const known = history.current_sources && history.source_coverage?.[source]?.state === 'collected';
          const line = text(chart, 'div', '');
          line.className = 'feed-line' + (current ? ' is-current' : '');
          text(line, 'strong', publisher).title = source;
          text(line, 'span', current ? 'Collected this run' : known ? 'Earlier only' : 'Current status unknown');
          const track = text(line, 'div', '');
          const from = Date.parse(first), to = Date.parse(latest);
          if (Number.isFinite(from) && Number.isFinite(to) && to >= from) {
            track.className = 'feed-track';
            track.style.setProperty('--from', (span ? (from - start) / span * 100 : 0) + '%');
            track.style.setProperty('--to', (span ? (to - start) / span * 100 : 0) + '%');
          }
          const exact = text(line, 'details', '');
          const range = Number.isFinite(from) && Number.isFinite(to)
            ? shortDate.formatRange ? shortDate.formatRange(from, to) : [shortDate.format(from), shortDate.format(to)].join(' – ') : 'Dates unavailable';
          text(exact, 'summary', range);
          text(exact, 'small', source + ' · First collected ' + timestampForAdvisory(first) +
            ' · Last collected ' + timestampForAdvisory(latest));
        }
        if (!receipts.length) text(body, 'p', 'No dated feed receipts are available for this record.');
        try {
          const observations = await json('collections/source-observations.json');
          const reports = (observations.items || []).filter(item => item.type === row.type && item.indicator === row.indicator);
          if (reports.length) {
            const reportsPanel = document.createElement('details');
            text(reportsPanel, 'summary', 'What each source reported (' + reports.length + ')');
            text(reportsPanel, 'p', 'Details below are from the latest collection and may differ between sources.');
            for (const report of reports) {
              const block = document.createElement('div');
              text(block, 'strong', report.source);
              if (report.context) text(block, 'p', report.context);
              if (report.tags) text(block, 'p', 'Labels: ' + report.tags);
              if (report.reference) {
                try {
                  const url = new URL(report.reference);
                  if (url.protocol === 'https:' || url.protocol === 'http:') {
                    const source = text(block, 'a', 'Open source ↗');
                    source.href = url.href; source.target = '_blank'; source.rel = 'noopener noreferrer';
                  }
                } catch { /* Keep the source description if its link is invalid. */ }
              }
              reportsPanel.appendChild(block);
            }
            body.appendChild(reportsPanel);
          }
        } catch {
          text(body, 'p', 'Source-specific descriptions are currently unavailable.');
        }
        if (row.type === 'ipv4' || row.type === 'ipv6') {
          try {
            const warnings = await json('collections/indicator-warnings.json');
            const names = warnings.items?.[key] || [];
            if (names.length) {
              text(body, 'h4', 'Shared infrastructure context');
              text(body, 'p', 'This address matches a selected shared infrastructure range. A report may still be valid; blocking an entire shared service can affect unrelated users.');
              for (const name of names) {
                const info = warnings.sources?.[name] || {};
                const line = text(body, 'p', name + ' · list checked ' + timestampForAdvisory(info.checked_at) + (info.status === 'stale' ? ' · older cached list' : ''));
                if (info.url && /^https:\/\/raw\.githubusercontent\.com\/MISP\/misp-warninglists\//.test(info.url)) {
                  const link = text(line, 'a', ' · View source ↗'); link.href = info.url; link.target = '_blank'; link.rel = 'noopener noreferrer';
                }
              }
            }
          } catch { /* Optional warning lists may be absent in older publications. */ }
        }
        try {
          const groups = await json('group_evidence.json');
          const canonical = value => String(value).replaceAll('[.]', '.').replace(/^hxxps:/i, 'https:').replace(/^hxxp:/i, 'http:');
          const exact = (groups.iocs || []).find(item => item.type === row.type && canonical(item.indicator) === canonical(row.indicator));
          if (exact?.groups?.length) {
            text(body, 'h4', 'Reported group connection');
            text(body, 'p', 'ransomware.live reports this exact indicator for ' + exact.groups.join(', ') + '. Provider snapshot: ' + timestampForAdvisory(groups.generated_at) + '. This does not establish current use or a local compromise.');
          }
        } catch { /* Group context is optional. */ }
        let shownHostLinks = false;
        try {
          const hostData = await json('collections/host-relationships.json');
          const refang = value => String(value).replaceAll('[.]', '.').replace(/^hxxps:/i, 'https:').replace(/^hxxp:/i, 'http:');
          let hostName = '';
          if (row.type === 'url') {
            try { hostName = new URL(refang(row.indicator)).hostname.replace(/^\[|\]$/g, ''); } catch { /* Invalid URL has no host. */ }
          } else if (['domain', 'ipv4', 'ipv6'].includes(row.type)) hostName = refang(row.indicator);
          hostName = hostName.toLowerCase().replace(/\.$/, '');
          const host = hostData.hosts?.[hostName];
          if (host) {
            shownHostLinks = true;
            text(body, 'h4', 'Reports sharing this exact host');
            text(body, 'p', `${host.url_count} URLs in the current eligible collection share this exact hostname. Shared hosting, compromise and changing content mean this does not establish common ownership. Source names may include historical reports.`);
            const list = document.createElement('ul');
            for (const entry of [...(host.indicators || []), ...(host.urls || [])]) {
              const item = text(list, 'li', ''); lookup(item, entry.indicator);
              text(item, 'small', ` · ${entry.scope === 'retained' ? 'Retained feed' : 'Current archive'} · Sources: ${entry.sources || 'unavailable'} · Last collected or reported ${timestampForAdvisory(entry.last_seen)}`);
            }
            body.appendChild(list);
            if (host.url_count > (host.urls || []).length) text(body, 'p', `Showing ${(host.urls || []).length} of ${host.url_count} URLs for this host.`);
            if (hostData.hosts_truncated) text(body, 'p', 'The hostname index is bounded; some hosts were not included.');
          } else if (hostData.hosts_truncated) text(body, 'p', 'The hostname index is bounded; this host may not have been included.');
        } catch { /* The host index may be absent in older publications. */ }
        const related = context.relationships[key] || [];
        if (related.length && !(shownHostLinks && row.type === 'domain')) {
          text(body, 'h4', row.type === 'domain' ? 'Retained URLs with this exact hostname' : 'Retained network ranges containing this IP');
          const links = document.createElement('ul');
          for (const value of related) {
            const item = text(links, 'li', '');
            lookup(item, value);
            text(item, 'small', ' · ' + context.related_sources[value]);
          }
          body.appendChild(links);
          text(body, 'p', 'Open a match for its reporting sources and dates.');
        } else if (!related.length && !shownHostLinks && ['domain','ipv4','ipv6'].includes(row.type)) {
          text(body, 'p', 'No matching URL hostname or containing range in the retained collection.');
        }
        if (row.type === 'ipv4' || row.type === 'ipv6') {
          const address = String(row.indicator).replaceAll('[.]', '.');
          if (/^[0-9a-fA-F:.]+$/.test(address)) {
            const paragraph = text(body, 'p', '');
            const link = text(paragraph, 'a', 'View IP reports on AbuseIPDB ↗');
            link.href = 'https://www.abuseipdb.com/check/' + encodeURIComponent(address);
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            text(paragraph, 'small', ' · Opens an external site');
          }
        }
        try {
          const correlations = await json('collections/ioc-correlations.json');
          if (row.type === 'url' && correlations.coverage?.urlhaus) {
            const coverage = correlations.coverage.urlhaus;
            const note = text(body, 'p', '', 'discovery-scope');
            const check = correlations.url_checks?.[row.indicator];
            note.textContent = check ? 'URLhaus checked this URL ' + timestampForAdvisory(check.checked_at) +
              '; ' + Number(check.matches || 0).toLocaleString() + ' payload links returned. Results may change.' :
              'This URL has no recorded URLhaus enrichment check in this snapshot. ' + Number(coverage.requests || 0).toLocaleString() +
              ' requests were attempted from ' + Number(coverage.due || 0).toLocaleString() + ' due URLs; absence of a link is not proof none exists.';
          }
          const canonical = (value) => String(value).replaceAll('[.]', '.').replace(/^hxxps:/i, 'https:').replace(/^hxxp:/i, 'http:');
          const normalized = canonical(row.indicator).toLowerCase();
          const hashLinks = (correlations.hash_audit?.links || []).filter(item =>
            (row.type === 'sha256' && item.sha256.toLowerCase() === normalized) ||
            (item.type === row.type && item.indicator.toLowerCase() === normalized));
          if (hashLinks.length) {
            text(body, 'h4', 'Reported ransomware-group connections');
            text(body, 'p', 'The group association comes from ransomware.live. File aliases are linked only where MalwareBazaar reports the hashes for the same file.');
            const groupList = text(body, 'ul', '');
            for (const match of hashLinks.slice(0, 10)) {
              const item = text(groupList, 'li', '');
              text(item, 'span', match.groups.join(', ') + ' · ' + match.basis);
              if (match.first_collected) text(item, 'small', ' · SwiftIOC first collected this file ' + timestampForAdvisory(match.first_collected));
              if (match.currently_retained) text(item, 'small', ' · File in retained feed');
              else if (match.currently_archived) text(item, 'small', ' · File in current archive');
              if (match.indicator.toLowerCase() !== normalized) {
                text(item, 'span', ' · Related hash: ');
                lookup(item, match.indicator);
              }
            }
            if (hashLinks.length > 10) text(body, 'p', 'Showing 10 of ' + hashLinks.length + ' reported connections.');
          }
          if (row.type === 'ipv4' || row.type === 'ipv6') {
            const routing = (correlations.routing || []).find(item => canonical(item.ip) === canonical(row.indicator));
            if (routing?.result?.prefix) {
              text(body, 'h4', 'Network information');
              text(body, 'p', 'RIPEstat reported prefix ' + routing.result.prefix +
                (routing.result.origin_asns?.length ? ' · Origin network: ' + routing.result.origin_asns.map(asn => 'AS' + asn).join(', ') : '') +
                ' · checked ' + timestampForAdvisory(routing.checked_at) + '.');
            }
          }
          const matches = (correlations.delivery || []).filter((item) =>
            row.type === 'url' ? canonical(item.url) === canonical(row.indicator)
              : row.type === 'sha256' && item.sha256.toLowerCase() === row.indicator.toLowerCase());
          if (matches.length) {
            text(body, 'h4', row.type === 'url' ? 'Files observed at this URL' : 'URLs reported serving this file');
            text(body, 'p', 'URLhaus reported these observations. A URL can serve different files over time, and an observed file is not necessarily malicious.');
            const results = text(body, 'ul', '');
            for (const match of matches.slice(0, 10)) {
              const item = text(results, 'li', '');
              lookup(item, row.type === 'url' ? match.sha256 : match.url);
              text(item, 'small', ' · URLhaus checked ' + timestampForAdvisory(match.checked_at) + (match.url_scope === 'archive' ? ' · URL in current archive' : match.url_scope === 'retained' ? ' · URL in retained feed' : ''));
              if (match.first_seen) text(item, 'small', ' · first observed ' + timestampForAdvisory(match.first_seen));
              if (row.type === 'url') {
                const fileLabel = context.labels['sha256:' + match.sha256];
                if (fileLabel) text(item, 'p', fileLabel[1] + ' reports malware label: ' + fileLabel[0]);
                const fileGroups = (correlations.hash_audit?.links || []).filter(link =>
                  link.sha256.toLowerCase() === match.sha256.toLowerCase());
                if (fileGroups.length) {
                  const names = [...new Set(fileGroups.flatMap(link => link.groups))];
                  text(item, 'p', 'Evidence trail: URLhaus reported this URL-to-file observation; ransomware.live separately reports a file hash for ' + names.join(', ') + '. Group snapshot: ' + timestampForAdvisory(correlations.group_snapshot_at) + '. A same-file alias, when used, comes from MalwareBazaar. This does not establish that the groups operated the URL.');
                  for (const fileGroup of fileGroups.slice(0, 3)) {
                    const detail = text(item, 'p', `Reported ${fileGroup.type.toUpperCase()} · ${fileGroup.basis}: `);
                    lookup(detail, fileGroup.indicator);
                  }
                }
                if (!match.in_feed) text(item, 'p', match.file_scope === 'archive' ? 'This file is in the current archive, outside the retained feed.' : match.file_scope === 'unknown' ? 'Archive coverage is unavailable for this file.' : 'This file is outside the current retained feed.');
              }
            }
            if (matches.length > 10) text(body, 'p', 'Showing 10 of ' + matches.length + ' observations.');
          }
        } catch { text(body, 'p', 'URL-to-file observations are currently unavailable.'); }
        panel.dataset.loaded = 'true';
      } catch { body.textContent = 'Evidence unavailable. Close and reopen to retry.'; }
      finally { pending = false; }
    });
  } };

  function render() {
    if (!rows) return;
    const selected = rows.filter((row) => !label.value || row.label.toLowerCase() === label.value);
    const changes = evidence.changes.filter((row) => kinds.has(row.type) && (!label.value || row.label.toLowerCase() === label.value));
    const url = new URL(location.pathname, location.origin);
    for (const [key, control] of [['malware', label], ['indicator_type', kind], ['retention', view]]) {
      if (control.value) url.searchParams.set(key, control.value);
    }
    url.hash = root.id + (search.value.trim() ? '?search=' + encodeURIComponent(search.value.trim()) : '');
    const permalink = find('[data-observable-permalink]');
    permalink.href = url.href;
    permalink.hidden = false;
    profileFor(selected, changes);
    const pool = view.value ? changes.filter((row) => row.event === view.value) : selected;
    const query = search.value.trim().toLowerCase().replaceAll('[.]', '.');
    const matches = pool.filter((row) => {
      if (kind.value && kinds.get(row.type) !== kind.value) return false;
      if (!query) return true;
      return [row.indicator, row.label, row.source].some((value) =>
        String(value || '').toLowerCase().replaceAll('[.]', '.').includes(query));
    });
    const start = page * pageSize;
    list.replaceChildren();
    for (const row of matches.slice(start, start + pageSize)) {
      const item = document.createElement('li');
      const link = document.createElement('a');
      link.textContent = row.indicator;
      link.href = '#ioc=' + encodeURIComponent(row.indicator);
      const top = document.createElement('div');
      top.className = 'observable-result-top';
      const type = document.createElement('span');
      type.className = 'observable-type';
      type.textContent = kinds.get(row.type) || row.type;
      top.append(type, link);
      const summary = document.createElement('div');
      summary.className = 'observable-result-meta';
      const sources = [...new Set(String(row.source || '').split(',').map(value => value.trim()).filter(Boolean))];
      const providers = window.SwiftIOCCore?.sourceProviders({source: row.source}) || [];
      const names = [...new Set(providers.map(provider => provider.label).filter(Boolean))];
      const reporting = text(summary, 'span', sources.length
        ? 'Reported by, currently or previously: ' + (names.length ? names.join(', ') : sources.join(', '))
        : 'Reporting source unavailable');
      reporting.className = 'observable-source';
      if (row.event === 'Left') text(summary, 'span', row.membership_reason === 'outside_main_feed' ? 'Still eligible in the current archive' : row.membership_reason === 'not_in_eligible_collection' ? 'Not in the eligible collection this run' : 'No longer in the retained feed');
      if (row.label) text(summary, 'span', 'Malware label: ' + row.label);
      if (row.last_seen && Number.isFinite(Date.parse(row.last_seen))) {
        const date = document.createElement('time');
        date.dateTime = row.last_seen;
        date.textContent = (row.event === 'Left' ? 'Last listed: ' : 'Last collected or reported: ') +
          new Date(row.last_seen).toLocaleDateString(undefined, {year: 'numeric', month: 'short', day: 'numeric'});
        summary.appendChild(date);
      }
      const action = document.createElement('a');
      action.href = link.href;
      action.className = 'observable-details';
      action.textContent = 'View details';
      action.setAttribute('aria-label', 'View details for ' + row.indicator);
      item.append(top, summary, action);
      if (row.label && !label.value) profileLink(item, row.label);
      list.appendChild(item);
    }
    status.textContent = matches.length
      ? 'Showing ' + (start + 1) + '–' + Math.min(start + pageSize, matches.length) + ' of ' + matches.length.toLocaleString() + (view.value ? ' retention changes' : ' retained indicators')
      : 'No records match these filters.';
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
      evidence = await json(evidenceFile);
      const parsed = (await response.text()).split(/\r?\n/).filter(Boolean).map((line) => JSON.parse(line))
        .filter((row) => kinds.has(row.type)).map((row) => {
          const [name, feed] = evidence.labels[row.type + ':' + row.indicator] || ['', ''];
          return { ...row, label: name, feed };
        });
      const labels = new Map();
      for (const row of [...parsed, ...evidence.changes]) {
        if (row.label) labels.set(row.label.toLowerCase(), row.label);
      }
      for (const [key, name] of [...labels].sort((a, b) => a[0].localeCompare(b[0]))) {
        label.add(new Option(name, key));
      }
      if (location.hash === '#' + root.id || location.hash.startsWith('#' + root.id + '?')) {
        const params = new URLSearchParams(location.search);
        search.value = (new URLSearchParams(location.hash.split('?')[1] || '').get('search') || '').slice(0, 200);
        const name = (params.get('malware') || '').slice(0, 200).toLowerCase();
        if (name && !labels.has(name)) label.add(new Option(name + ' (absent in this publication)', name));
        label.value = name;
        for (const [key, control] of [['indicator_type', kind], ['retention', view]]) {
          const value = params.get(key);
          if ([...control.options].some((option) => option.value === value)) control.value = value;
        }
      }
      rows = parsed;
      render();
    } catch {
      status.textContent = 'The published collection could not be loaded.';
      retry.hidden = false;
    } finally { clearTimeout(timer); loading = false; }
  }

  for (const control of [label, kind, view]) control.addEventListener('change', () => { page = 0; render(); });
  let searchTimer;
  search.addEventListener('input', () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => { page = 0; render(); }, 180);
  });
  clear.addEventListener('click', () => {
    clearTimeout(searchTimer);
    search.value = ''; label.value = ''; kind.value = ''; view.value = '';
    page = 0; render(); search.focus();
  });
  previous.addEventListener('click', () => { page--; render(); });
  next.addEventListener('click', () => { page++; render(); });
  root.addEventListener('toggle', () => { if (root.open) load(); });
  retry.addEventListener('click', load);
  if (location.hash === '#observable-browser' || location.hash.startsWith('#observable-browser?')) root.open = true;
})();
