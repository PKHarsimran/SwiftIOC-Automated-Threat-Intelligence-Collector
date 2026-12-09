(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.SwiftIOCCore = api;
})(typeof window !== 'undefined' ? window : globalThis, function () {
  'use strict';

  const stringValue = (value) => (value == null ? '' : String(value).trim());
  const lower = (value) => stringValue(value).toLowerCase();

  const refang = (value) =>
    stringValue(value)
      .replace(/hxxps:\/\//gi, 'https://')
      .replace(/hxxp:\/\//gi, 'http://')
      .replace(/\[\.\]/g, '.');

  const splQuote = (value) =>
    `"${stringValue(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

  const splIndexClause = (value) => {
    const indexes = stringValue(value)
      .replace(/^index\s*=\s*/i, '')
      .split(/[\s,]+/)
      .filter(Boolean);
    const safe = indexes.filter((index) => /^[a-z0-9_.\-*]+$/i.test(index));
    if (!safe.length || safe.length !== indexes.length) return '';
    const clauses = [...new Set(safe)].map((index) => `index=${index}`);
    return clauses.length === 1 ? clauses[0] : `(${clauses.join(' OR ')})`;
  };

  const buildSplQuery = (row, index = '*', earliest = '-30d') => {
    const original = stringValue(row?.indicator);
    if (!original) return '';
    const indicator = refang(original);
    const type = lower(row?.type).replace(/[\s_-]/g, '');
    const fieldsByType = {
      ipv4: ['src_ip', 'dest_ip', 'clientip', 'ip'],
      ipv6: ['src_ip', 'dest_ip', 'clientip', 'ip'],
      ip: ['src_ip', 'dest_ip', 'clientip', 'ip'],
      domain: ['query', 'domain', 'dest_host', 'host'],
      hostname: ['query', 'domain', 'dest_host', 'host'],
      url: ['url', 'uri', 'request', 'http_referrer'],
      md5: ['file_hash', 'hash', 'md5'],
      sha1: ['file_hash', 'hash', 'sha1'],
      sha256: ['file_hash', 'hash', 'sha256'],
      hash: ['file_hash', 'hash'],
      email: ['sender', 'recipient', 'email'],
      cve: ['cve', 'vulnerability', 'signature'],
    };
    const safeEarliest = /^-[1-9]\d*[smhdw]$/i.test(stringValue(earliest))
      ? stringValue(earliest)
      : '-30d';
    const indexClause = splIndexClause(index);
    if (!indexClause) return '';
    const scope = `${indexClause} earliest=${safeEarliest}`;
    let search;
    if (type === 'ipv4cidr' || type === 'ipv6cidr') {
      search = `${scope}\n| where cidrmatch(${splQuote(indicator)}, src_ip) ` +
        `OR cidrmatch(${splQuote(indicator)}, dest_ip) ` +
        `OR cidrmatch(${splQuote(indicator)}, clientip) ` +
        `OR cidrmatch(${splQuote(indicator)}, ip)`;
    } else {
      const fields = fieldsByType[type] || ['indicator', 'value'];
      const values = [...new Set([indicator, original].filter(Boolean))];
      const terms = [];
      values.forEach((value) => {
        terms.push(splQuote(value));
        fields.forEach((field) => terms.push(`${field}=${splQuote(value)}`));
      });
      search = `${scope} (${terms.join(' OR ')})`;
    }
    return `${search}\n` +
      '| stats count min(_time) as first_seen max(_time) as last_seen values(index) as indexes values(sourcetype) as sourcetypes\n' +
      '| convert ctime(first_seen) ctime(last_seen)';
  };

  const confidenceRank = (value) => {
    if (typeof value === 'number') {
      if (value >= 80) return 3;
      if (value >= 40) return 2;
      return value > 0 ? 1 : 0;
    }
    const text = lower(value);
    if (['critical', 'high', 'very-high'].includes(text)) return 3;
    if (['medium', 'moderate'].includes(text)) return 2;
    if (['low', 'info', 'informational'].includes(text)) return 1;
    return 0;
  };

  const effectiveScore = (row) => {
    if (typeof row?.score === 'number') return row.score;
    return [0, 40, 60, 80][confidenceRank(row?.confidence)] || 0;
  };

  const timestamp = (value) => {
    const text = stringValue(value);
    if (!text) return null;
    // Match dashboard parseTimestamp for Unix seconds/milliseconds supplied
    // as either numbers or strings; do not substitute firstSeen timestamps.
    const numeric = Number(text);
    if (Number.isFinite(numeric)) {
      const time = numeric > 1e12 && numeric < 1e13 ? Math.round(numeric / 1000) : numeric;
      return Number.isNaN(new Date(time * 1000).getTime()) ? null : time;
    }
    const parsed = Date.parse(text);
    return Number.isNaN(parsed) ? null : parsed / 1000;
  };

  const rowSources = (row) =>
    row?.sourceList?.length ? row.sourceList : [row?.source || 'unknown'];

  const selectedValues = (many, one) => {
    if (Array.isArray(many)) return many.filter(Boolean);
    return one && one !== 'all' ? [one] : [];
  };

  // CSV cells beginning with spreadsheet formula prefixes can execute when a
  // downloaded feed file is opened. Prefix them with an apostrophe so
  // an IOC remains data in Excel, LibreOffice, and similar tools.
  const csvCell = (value) => {
    let text = stringValue(value);
    if (/^[=+\-@]/.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
  };

  const rowsToCsv = (rows) => {
    const columns = [
      ['indicator', 'Indicator'],
      ['type', 'Type'],
      ['score', 'Score'],
      ['confidence', 'Confidence'],
      ['source', 'Sources'],
      ['firstSeen', 'First seen'],
      ['lastSeen', 'Last seen'],
      ['tags', 'Tags'],
      ['reference', 'Reference'],
      ['context', 'Context'],
    ];
    const values = Array.isArray(rows) ? rows : [];
    return [
      columns.map(([, label]) => csvCell(label)).join(','),
      ...values.map((row) => columns.map(([key]) => {
        const value = key === 'tags' && Array.isArray(row?.tags)
          ? row.tags.join(', ')
          : key === 'source' && Array.isArray(row?.sourceList)
          ? row.sourceList.join(', ')
          : row?.[key];
        return csvCell(value);
      }).join(',')),
    ].join('\r\n') + '\r\n';
  };

  const canonicalIndicator = (value, type = '') => {
    const clean = refang(value);
    if (lower(type) === 'url' || /^(?:https?|ftp):\/\//i.test(clean)) {
      return clean.replace(/^([a-z]+:\/\/)([^/?#]*)(.*)$/i, (_, scheme, authority, tail) => {
        const at = authority.lastIndexOf('@');
        return scheme.toLowerCase() + authority.slice(0, at + 1) + authority.slice(at + 1).toLowerCase() + tail;
      });
    }
    return clean.toLowerCase();
  };

  const evidenceFreshness = (value, hours = 72, now = Date.now()) => {
    const time = typeof value === 'string' && value.trim() ? Date.parse(value) : NaN;
    if (!Number.isFinite(time) || time < 0 || time > now) return 'unavailable';
    return now - time > hours * 3600000 ? 'stale' : 'current';
  };

  const indicatorKey = (row) => {
    const type = lower(row?.type) || 'unknown';
    const rawIndicator = stringValue(row?.indicator);
    if (!rawIndicator) return '';
    const indicator = canonicalIndicator(rawIndicator, type);
    return `${type}\u0000${indicator}`;
  };

  const providerGroups = [
    ['cisa', 'CISA', ['cisa_kev']],
    ['nvd', 'NIST NVD', ['nist_nvd_recent']],
    ['abuse.ch', 'abuse.ch', ['threatfox_export_json', 'threatfox_recent', 'threatfox', 'urlhaus_recent_urls', 'urlhaus', 'malwarebazaar_recent', 'malwarebazaar', 'feodo_ipblocklist', 'feodo', 'sslbl_ja3', 'sslbl']],
    ['cins', 'CINS Army', ['ci_army_list', 'cins']],
    ['spamhaus', 'Spamhaus', ['spamhaus_drop', 'spamhaus_drop_v6', 'spamhaus']],
    ['dshield', 'SANS ISC / DShield', ['dshield_block', 'dshield', 'sans-isc']],
    ['blocklist.de', 'blocklist.de', ['blocklist_de_ssh', 'blocklist_de_all']],
    ['greensnow', 'GreenSnow', ['greensnow_blocklist', 'greensnow']],
    ['openphish', 'OpenPhish', ['openphish_feed', 'openphish']],
    ['emerging-threats', 'Emerging Threats', ['et_compromised', 'emerging-threats']],
    ['binarydefense', 'Binary Defense', ['binarydefense_banlist', 'binarydefense']],
    ['ipsum', 'IPsum (aggregate)', ['ipsum_level5', 'ipsum'], 'aggregate'],
    ['tor', 'Tor exit directory', ['tor_exit_nodes'], 'context'],
  ];
  const providerAliases = new Map(providerGroups.flatMap(([id, label, aliases, role = 'reporting']) =>
    aliases.map((alias) => [alias, { id, label, role }])));
  const sourceProviders = (row) => {
    const providers = new Map();
    rowSources(row).flatMap((value) => stringValue(value).split(',')).forEach((value) => {
      const raw = stringValue(value);
      if (['', 'n/a', 'none', 'unknown', 'unspecified'].includes(lower(raw))) return;
      const identity = providerAliases.get(lower(raw)) || { id: lower(raw), label: raw, role: 'unmapped' };
      const provider = providers.get(identity.id) || { ...identity, feeds: [] };
      if (!provider.feeds.some((feed) => lower(feed) === lower(raw))) provider.feeds.push(raw);
      providers.set(identity.id, provider);
    });
    return [...providers.values()];
  };
  const graphProviderCount = (row) => sourceProviders(row).filter((provider) => provider.role === 'reporting').length;

  const graphNodeMatches = (node, value) => {
    const query = lower(value);
    if (!query || !node) return false;
    const literal = [node.label, node.row?.type, ...(node.feeds || []),
      ...(node.providers || []).flatMap((provider) => [provider.label, ...provider.feeds]),
      ...(node.row?.tags || []),
    ].map(lower);
    if (literal.some((field) => field.includes(query))) return true;
    // Refang only IOC values. Provider and tag text must retain its literal
    // meaning even when it happens to contain defanging-like punctuation.
    return node.kind === 'indicator' && lower(refang(node.label)).includes(lower(refang(query)));
  };

  const buildCampaignGraph = (value, options = {}) => {
    const rows = Array.isArray(value) ? value.filter((row) => row?.indicator && lower(row.type) !== 'cve') : [];
    const mode = ['all', 'tags', 'sources'].includes(options.mode) ? options.mode : 'all';
    const maxPivots = Math.max(1, Math.min(Number(options.maxPivots) || 6, 10));
    const maxIndicators = Math.max(2, Math.min(Number(options.maxIndicators) || 24, 50));
    const ignoredTags = new Set([
      'aggregated', 'blocklist', 'critical', 'high', 'info', 'ioc', 'low',
      'malicious', 'malware', 'medium', 'threat-intel', 'threat intelligence',
      'json', 'csv', 'txt', 'export', 'export_json', 'multi-list',
    ]);
    const sourceNames = new Set([...providerAliases.keys(), ...providerGroups.map(([id]) => id), ...rows.flatMap((row) => rowSources(row).flatMap((value) => stringValue(value).split(',')).map(lower))]);
    const pivots = new Map();

    const addPivot = (kind, label, row, provider = null) => {
      const clean = stringValue(label);
      if (!clean) return;
      const key = `${kind}:${provider?.id || clean.toLowerCase()}`;
      const pivot = pivots.get(key) || { key, kind, label: clean, role: provider?.role, rows: new Map(), feeds: new Set(), score: 0 };
      provider?.feeds.forEach((feed) => pivot.feeds.add(feed));
      const rowKey = indicatorKey(row);
      if (!rowKey || pivot.rows.has(rowKey)) return;
      pivot.rows.set(rowKey, row);
      pivot.score += effectiveScore(row) + Math.min(graphProviderCount(row), 5) * 5;
      pivots.set(key, pivot);
    };

    rows.forEach((row) => {
      if (mode !== 'sources') {
        const tags = Array.isArray(row.tags) ? row.tags : [];
        tags.slice(0, 25).forEach((tag) => {
          if (!ignoredTags.has(lower(tag)) && !sourceNames.has(lower(tag))) {
            addPivot('tag', tag, row);
          }
        });
      }
      if (mode !== 'tags') {
        sourceProviders(row).slice(0, 25).forEach((provider) => {
          if (provider.role !== 'context') addPivot('source', provider.label, row, provider);
        });
      }
    });

    const rankedPivots = Array.from(pivots.values())
      .filter((pivot) => pivot.rows.size >= 2)
      .sort((a, b) =>
        (b.rows.size * 100 + b.score / b.rows.size) -
          (a.rows.size * 100 + a.score / a.rows.size) ||
        a.key.localeCompare(b.key)
      )
;
    const selectedPivots = [];
    if (mode === 'all') {
      const providers = rankedPivots.filter((pivot) => pivot.kind === 'source');
      const tags = rankedPivots.filter((pivot) => pivot.kind === 'tag');
      for (let i = 0; selectedPivots.length < maxPivots && i < rankedPivots.length; i += 1) {
        for (const pivot of [providers[i], tags[i]]) {
          if (pivot && selectedPivots.length < maxPivots) selectedPivots.push(pivot);
        }
      }
    } else selectedPivots.push(...rankedPivots.slice(0, maxPivots));

    // Round-robin selection gives smaller providers a place in a bounded graph.
    // It never creates providers or links absent from the loaded sample.
    const selectedByKey = new Map();
    const candidates = selectedPivots.map((pivot) => Array.from(pivot.rows.values()).sort((a, b) =>
      effectiveScore(b) - effectiveScore(a) || graphProviderCount(b) - graphProviderCount(a) ||
      stringValue(a.indicator).localeCompare(stringValue(b.indicator))));
    while (selectedByKey.size < maxIndicators) {
      let added = false;
      for (const list of candidates) {
        const row = list.find((candidate) => !selectedByKey.has(indicatorKey(candidate)));
        if (row && selectedByKey.size < maxIndicators) {
          selectedByKey.set(indicatorKey(row), row);
          added = true;
        }
      }
      if (!added) break;
    }
    const selectedRows = [...selectedByKey.values()];
    const selectedKeys = new Set(selectedRows.map(indicatorKey));
    const renderedPivots = selectedPivots.filter((pivot) =>
      Array.from(pivot.rows.keys()).some((key) => selectedKeys.has(key))
    );

    const nodes = [
      ...renderedPivots.map((pivot) => ({
        id: `pivot:${pivot.key}`,
        kind: 'pivot',
        pivotKind: pivot.kind,
        label: pivot.label,
        role: pivot.role,
        feeds: [...pivot.feeds].sort(),
        count: Array.from(pivot.rows.keys()).filter((key) => selectedKeys.has(key)).length,
        totalCount: pivot.rows.size,
        averageScore: Math.round(
          Array.from(pivot.rows.values()).reduce((total, row) => total + effectiveScore(row), 0) /
            Math.max(pivot.rows.size, 1)
        ),
      })),
      ...selectedRows.map((row) => ({
        id: `ioc:${indicatorKey(row)}`,
        kind: 'indicator',
        label: stringValue(row.indicator),
        score: effectiveScore(row),
        sourceCount: graphProviderCount(row),
        providers: sourceProviders(row),
        tagCount: Array.isArray(row.tags) ? row.tags.length : 0,
        row,
      })),
    ];
    const edges = [];
    renderedPivots.forEach((pivot) => {
      pivot.rows.forEach((_row, key) => {
        if (selectedKeys.has(key)) {
          edges.push({
            source: `pivot:${pivot.key}`,
            target: `ioc:${key}`,
            kind: pivot.kind,
          });
        }
      });
    });
    edges.sort((a, b) =>
      a.source.localeCompare(b.source) || a.target.localeCompare(b.target)
    );
    const selectedScores = selectedRows.map(effectiveScore);
    return {
      mode,
      nodes,
      edges,
      stats: {
        pivots: renderedPivots.length,
        indicators: selectedRows.length,
        relationships: edges.length,
        highScore: selectedScores.filter((value) => value >= 80).length,
        corroborated: selectedRows.filter((row) =>
          graphProviderCount(row) >= 2
        ).length,
        averageScore: selectedScores.length
          ? Math.round(selectedScores.reduce((total, value) => total + value, 0) / selectedScores.length)
          : 0,
        tagPivots: renderedPivots.filter((pivot) => pivot.kind === 'tag').length,
        sourcePivots: renderedPivots.filter((pivot) => pivot.kind === 'source').length,
        availableProviders: rankedPivots.filter((pivot) => pivot.kind === 'source').length,
        mappedProviders: renderedPivots.filter((pivot) => pivot.role === 'reporting').length,
        aggregates: renderedPivots.filter((pivot) => pivot.role === 'aggregate').length,
        unmappedFeeds: renderedPivots.filter((pivot) => pivot.role === 'unmapped').length,
      },
    };
  };

  // Rank only paths present in the displayed graph. Rarer shared pivots get
  // more attention; this is a browsing aid, not a probability or attribution.
  const interestingGraphConnections = (graph, limit = 3) => {
    const nodes = new Map((graph?.nodes || []).map((node) => [node.id, node]));
    const neighbors = new Map();
    for (const edge of graph?.edges || []) {
      if (nodes.get(edge.source)?.kind !== 'pivot' || nodes.get(edge.target)?.kind !== 'indicator') continue;
      if (!neighbors.has(edge.source)) neighbors.set(edge.source, new Set());
      neighbors.get(edge.source).add(edge.target);
    }
    const pairs = new Map();
    for (const [pivotId, values] of neighbors) {
      const ids = [...values].sort();
      for (let i = 0; i < ids.length; i += 1) for (let j = i + 1; j < ids.length; j += 1) {
        const key = JSON.stringify([ids[i], ids[j]]);
        if (!pairs.has(key)) pairs.set(key, { left: ids[i], right: ids[j], pivots: [], rank: 0 });
        const pair = pairs.get(key);
        pair.pivots.push(pivotId);
        pair.rank += 1 / Math.max(ids.length - 1, 1);
      }
    }
    const ordered = [...pairs.values()].sort((a, b) => b.pivots.length - a.pivots.length || b.rank - a.rank
      || a.left.localeCompare(b.left) || a.right.localeCompare(b.right));
    const used = new Set(), result = [];
    const max = Math.max(0, Math.min(Number.isFinite(limit) ? Math.floor(limit) : 3, 10));
    for (const pair of ordered) {
      if (used.has(pair.left) || used.has(pair.right)) continue;
      if (result.length >= max) break;
      pair.pivots.sort(); result.push(pair); used.add(pair.left); used.add(pair.right);
    }
    return result;
  };

  // Layout is presentation only: it never adds or removes evidence edges.
  // The orbit groups IOCs by their first displayed pivot, then spaces them
  // evenly so the bounded graph remains readable without a force simulation.
  const layoutCampaignGraph = (graph, style = 'orbit', rotation = 0) => {
    const pivots = (graph?.nodes || []).filter((node) => node.kind === 'pivot');
    const indicators = (graph?.nodes || []).filter((node) => node.kind === 'indicator');
    const positions = new Map();
    const turn = Number.isFinite(rotation) ? Math.trunc(rotation) : 0;
    if (style === 'lanes') {
      const grouped = new Map(pivots.map((pivot) => [pivot.id, []]));
      indicators.forEach((node) => {
        const owners = pivots.filter((pivot) => graph.edges.some((edge) => edge.source === pivot.id && edge.target === node.id));
        owners.sort((a, b) => grouped.get(a.id).length - grouped.get(b.id).length);
        if (owners.length) grouped.get(owners[0].id).push(node);
      });
      let top = 28;
      pivots.forEach((pivot) => {
        const members = grouped.get(pivot.id);
        if (turn % 2) members.reverse();
        const height = Math.max(96, Math.ceil(members.length / 5) * 76 + 22);
        positions.set(pivot.id, { x: 125, y: top + height / 2 });
        members.forEach((node, index) => positions.set(node.id, {
          x: 348 + (index % 5) * 142,
          y: top + 34 + Math.floor(index / 5) * 76,
        }));
        top += height;
      });
      return { positions, width: 1000, height: Math.max(300, top + 28), style: 'lanes' };
    }
    const width = 1000, height = 760, cx = width / 2, cy = height / 2;
    const pivotIndex = new Map(pivots.map((pivot, index) => [pivot.id, index]));
    const ownerIndex = (node) => {
      const linked = graph.edges.filter((edge) => edge.target === node.id).map((edge) => pivotIndex.get(edge.source));
      return linked.length ? Math.min(...linked) : pivots.length;
    };
    const ordered = indicators.slice().sort((a, b) => ownerIndex(a) - ownerIndex(b)
      || b.score - a.score || a.label.localeCompare(b.label));
    const offset = pivots.length ? turn * 2 * Math.PI / pivots.length : 0;
    pivots.forEach((pivot, index) => {
      const angle = -Math.PI / 2 + offset + index * 2 * Math.PI / pivots.length;
      positions.set(pivot.id, { x: cx + Math.cos(angle) * 198, y: cy + Math.sin(angle) * 198 });
    });
    ordered.forEach((node, index) => {
      const angle = -Math.PI / 2 + offset + (index + 0.5) * 2 * Math.PI / ordered.length;
      positions.set(node.id, { x: cx + Math.cos(angle) * 310, y: cy + Math.sin(angle) * 310 });
    });
    return { positions, width, height, style: 'orbit' };
  };

  // A focus view is strictly a presentation subset of observed links. Keep
  // edge objects intact so exports and the inspector use the same evidence.
  const campaignGraphNeighborhood = (graph, nodeId) => {
    const nodes = new Set(nodeId ? [nodeId] : []);
    const edges = new Set();
    if (!(graph?.nodes || []).some((node) => node.id === nodeId)) return { nodes: new Set(), edges };
    for (const edge of graph.edges || []) {
      if (edge.source !== nodeId && edge.target !== nodeId) continue;
      nodes.add(edge.source);
      nodes.add(edge.target);
      edges.add(edge);
    }
    return { nodes, edges };
  };

  // Rank evidence already present in the loaded sample; never infer global
  // rarity, attribution, or new activity from absence in a compact feed.
  const buildDiscovery = (value, mode = 'corroborated', now = Date.now() / 1000) => {
    const unique = new Map();
    for (const row of Array.isArray(value) ? value : []) {
      if (lower(row?.type) === 'cve') continue;
      const key = indicatorKey(row);
      if (key && !unique.has(key)) unique.set(key, row);
    }
    const rows = Array.from(unique.values());
    // Provider-name tags emitted by our adapters are provenance, including
    // when the source uses an alias (ci_army_list → cins) or a custom name.
    // Keep behavior/product/family tags such as tor, scanning, phishing, c2.
    const sourceNames = new Set([
      'threatfox', 'cins', 'feodo', 'sslbl', 'spamhaus', 'dshield', 'sans-isc',
      'openphish', 'greensnow', 'emerging-threats', 'binarydefense', 'ipsum',
      'urlhaus', 'malwarebazaar',
      ...rows.flatMap(rowSources).flatMap((source) => stringValue(source).split(',')).map(lower),
    ]);
    const ignored = new Set(['aggregated', 'blocklist', 'malicious', 'malware', 'high',
      'critical', 'medium', 'low', 'info', 'unknown', 'ioc', 'multi-list']);
    const tagsFor = (row) => Array.from(new Set(
      (Array.isArray(row.tags) ? row.tags : []).map(lower)
        .filter((tag) => tag && !ignored.has(tag) && !sourceNames.has(tag))
    ));
    const counts = new Map();
    rows.forEach((row) => tagsFor(row).forEach((tag) => counts.set(tag, (counts.get(tag) || 0) + 1)));
    const findings = [];
    for (const row of rows) {
      const sources = Array.from(new Set(rowSources(row).flatMap((source) =>
        stringValue(source).split(',').map(lower)
      ).filter((source) => source && !['unknown', 'n/a', 'none', 'unspecified'].includes(source))));
      let rank;
      let reason;
      let label;
      if (mode === 'recent') {
        const seen = timestamp(row.lastSeen ?? row.last_seen);
        const age = seen == null ? Infinity : now - seen;
        if (age < 0 || age > 86400) continue;
        rank = seen;
        label = 'Seen within 24h';
        reason = 'Last reported within the past 24 hours. A recent sighting does not mean newly discovered activity.';
      } else if (mode === 'uncommon') {
        const rare = tagsFor(row).filter((tag) => counts.get(tag) <= 3)
          .sort((a, b) => counts.get(a) - counts.get(b) || a.localeCompare(b))[0];
        if (!rare) continue;
        rank = 4 - counts.get(rare);
        label = rare;
        reason = `“${rare}” appears on ${counts.get(rare)} of ${rows.length} indicators in this filtered sample. This is sample rarity, not global rarity.`;
      } else {
        const groups = sourceProviders(row).filter((provider) =>
          provider.role === 'reporting' || provider.role === 'unmapped');
        if (groups.length < 2) continue;
        rank = groups.length;
        label = `${groups.length} reporting publishers · ${sources.length} feed names`;
        reason = `Reported by ${groups.map((provider) => provider.label).join(', ')}. ` +
          'Distinct groups do not prove independent observation.';
      }
      findings.push({ row, label, reason, rank });
    }
    findings.sort((a, b) => b.rank - a.rank || effectiveScore(b.row) - effectiveScore(a.row) ||
      indicatorKey(a.row).localeCompare(indicatorKey(b.row)));
    return { total: findings.length, sampleSize: rows.length, findings: findings.slice(0, 6) };
  };

  const scoreBand = (row) => {
    const score = effectiveScore(row);
    if (score >= 80) return 'high';
    if (score >= 60) return 'elevated';
    if (score >= 40) return 'moderate';
    return 'aging';
  };

  const ageBand = (row, nowSeconds) => {
    const seen = row.bestTimestamp ?? timestamp(row.lastSeen ?? row.firstSeen);
    if (seen == null) return 'unknown';
    const hours = (nowSeconds - seen) / 3600;
    if (hours < -5 / 60) return 'unknown';
    if (hours <= 24) return 'day';
    if (hours <= 168) return 'week';
    if (hours <= 720) return 'month';
    return 'older';
  };

  const matchesRow = (row, state, nowSeconds = Date.now() / 1000) => {
    if (!row) return false;
    const sourceCount = row.sourceCount || rowSources(row).length;

    if (state.signal === 'high' && effectiveScore(row) < 80) return false;
    if (state.signal === 'corroborated' && sourceCount < 2) return false;
    if (state.signal === 'new') {
      const firstSeen = timestamp(row.firstSeen);
      const age = firstSeen == null ? null : nowSeconds - firstSeen;
      if (age == null || age < -300 || age > 48 * 3600) return false;
    }

    const types = selectedValues(state.types, state.type);
    const sources = selectedValues(state.sources, state.source);
    const tags = selectedValues(state.tags, state.tag);
    if (types.length && !types.includes(lower(row.type))) return false;
    if (
      sources.length &&
      !rowSources(row).some((source) => sources.includes(lower(source)))
    ) return false;
    const rowTags = row.tagsLower || (row.tags || []).map(lower);
    if (tags.length && !rowTags.some((tag) => tags.includes(tag))) return false;

    const scoreBands = selectedValues(state.scoreBands);
    if (scoreBands.length && !scoreBands.includes(scoreBand(row))) return false;
    const ageBands = selectedValues(state.ageBands);
    if (ageBands.length && !ageBands.includes(ageBand(row, nowSeconds))) return false;
    if (effectiveScore(row) < (Number(state.minScore) || 0)) return false;

    if (state.age !== 'all') {
      const seen = row.bestTimestamp ?? timestamp(row.lastSeen ?? row.firstSeen);
      const age = seen == null ? null : nowSeconds - seen;
      if (age == null || age < -300 || age > Number(state.age) * 3600) {
        return false;
      }
    }

    const rawQuery = lower(state.search);
    const refangedQuery = lower(refang(state.search));
    if (rawQuery || refangedQuery) {
      const haystack = [
        row.indicator,
        row.type,
        ...rowSources(row),
        ...(row.tags || []),
        row.context,
      ].filter(Boolean).join(' ').toLowerCase();
      if (
        !haystack.includes(rawQuery) &&
        !refang(haystack).toLowerCase().includes(refangedQuery)
      ) return false;
    }
    return true;
  };

  const compareRows = (a, b, state) => {
    let left;
    let right;
    if (state.sort === 'indicator') {
      left = lower(a.indicator);
      right = lower(b.indicator);
    } else if (state.sort === 'type') {
      left = lower(a.type);
      right = lower(b.type);
    } else if (state.sort === 'sources') {
      left = a.sourceCount || rowSources(a).length;
      right = b.sourceCount || rowSources(b).length;
    } else if (state.sort === 'lastSeen') {
      left = a.bestTimestamp ?? timestamp(a.lastSeen) ?? -Infinity;
      right = b.bestTimestamp ?? timestamp(b.lastSeen) ?? -Infinity;
    } else {
      left = effectiveScore(a);
      right = effectiveScore(b);
    }

    let result = typeof left === 'string'
      ? left.localeCompare(String(right))
      : left - right;
    if (state.direction === 'desc') result *= -1;
    if (result) return result;

    const sourceDifference =
      (b.sourceCount || rowSources(b).length) -
      (a.sourceCount || rowSources(a).length);
    return sourceDifference || lower(a.indicator).localeCompare(lower(b.indicator));
  };

  const readViewState = (search = '', hash = '', defaultLimit = 12) => {
    const params = new URLSearchParams(search);
    const page = Number(params.get('feed_page'));
    const signal = lower(params.get('signal'));
    const score = Number(params.get('score')) || 0;
    const age = params.get('age') || 'all';
    const state = {
      page: Number.isSafeInteger(page) && page > 0 ? page : 1,
      types: params.getAll('type').map(lower).filter(Boolean),
      sources: params.getAll('source').map(lower).filter(Boolean),
      tags: params.getAll('tag').map(lower).filter(Boolean),
      scoreBands: params.getAll('score_band').map(lower).filter((value) =>
        ['high', 'elevated', 'moderate', 'aging'].includes(value)
      ),
      ageBands: params.getAll('age_band').map(lower).filter((value) =>
        ['day', 'week', 'month', 'older', 'unknown'].includes(value)
      ),
      type: lower(params.get('type')) || 'all',
      source: lower(params.get('source')) || 'all',
      tag: lower(params.get('tag')) || 'all',
      signal: ['all', 'high', 'corroborated', 'new'].includes(signal)
        ? signal
        : 'all',
      minScore: [0, 40, 60, 80].includes(score) ? score : 0,
      age: ['all', '24', '48', '168', '720'].includes(age) ? age : 'all',
      limit: [6, 12, 25, 50, 100].includes(Number(params.get('rows')))
        ? Number(params.get('rows'))
        : ([6, 12].includes(defaultLimit) ? defaultLimit : 12),
      sort: ['indicator', 'type', 'score', 'sources', 'lastSeen'].includes(
        params.get('sort')
      ) ? params.get('sort') : 'score',
      direction: params.get('dir') === 'asc' ? 'asc' : 'desc',
      search: '',
    };
    if (hash.startsWith('#view=')) {
      try {
        const shared = JSON.parse(decodeURIComponent(hash.slice(6)));
        if (typeof shared?.q === 'string') state.search = shared.q;
      } catch (error) {
        // Invalid fragments are intentionally ignored.
      }
    }
    return state;
  };

  const writeViewUrl = (currentUrl, state, includeSearch = false, defaultLimit = 12) => {
    const url = new URL(currentUrl);
    ['type', 'source', 'tag', 'score_band', 'age_band', 'signal', 'score', 'age', 'rows', 'sort', 'dir', 'feed_page']
      .forEach((key) => url.searchParams.delete(key));
    selectedValues(state.types, state.type).forEach((value) =>
      url.searchParams.append('type', value)
    );
    selectedValues(state.sources, state.source).forEach((value) =>
      url.searchParams.append('source', value)
    );
    selectedValues(state.tags, state.tag).forEach((value) =>
      url.searchParams.append('tag', value)
    );
    selectedValues(state.scoreBands).forEach((value) =>
      url.searchParams.append('score_band', value)
    );
    selectedValues(state.ageBands).forEach((value) =>
      url.searchParams.append('age_band', value)
    );
    if (state.signal !== 'all') url.searchParams.set('signal', state.signal);
    if (state.minScore) url.searchParams.set('score', String(state.minScore));
    if (state.age !== 'all') url.searchParams.set('age', state.age);
    if (state.page > 1 && (includeSearch || !state.search)) url.searchParams.set('feed_page', String(state.page));
    if (includeSearch || state.limit !== defaultLimit) url.searchParams.set('rows', String(state.limit));
    if (state.sort !== 'score') url.searchParams.set('sort', state.sort);
    if (state.direction !== 'desc') url.searchParams.set('dir', state.direction);
    if (includeSearch && state.search) {
      url.hash = 'view=' + encodeURIComponent(JSON.stringify({ q: state.search }));
    } else if (url.hash.startsWith('#view=')) {
      url.hash = '';
    }
    return url;
  };

  // NVD timestamps without offsets are UTC, not the analyst's local time.
  const vulnerabilityDate = (value, now) => {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}(?:$|T)/.test(value)) return null;
    const day = value.slice(0, 10);
    const calendar = Date.parse(`${day}T00:00:00Z`);
    if (!Number.isFinite(calendar) || new Date(calendar).toISOString().slice(0, 10) !== day) return null;
    const utc = value.includes('T') && !/(?:Z|[+-]\d{2}:?\d{2})$/i.test(value) ? `${value}Z` : value;
    const time = Date.parse(utc) / 1000;
    return Number.isFinite(time) && time <= now ? time : null;
  };

  const vulnerabilityFacts = (item, now = Date.now() / 1000) => ({
    added: vulnerabilityDate(item.reports?.cisa_kev?.date_added, now),
    checked: vulnerabilityDate(item.reports?.cisa_kev?.catalog_checked_at, now),
    published: vulnerabilityDate(item.reports?.nvd?.published_at, now),
    modified: vulnerabilityDate(item.reports?.nvd?.modified_at, now),
    rejected: lower(item.reports?.nvd?.status) === 'rejected',
    ransomware: item.exploitation_status === 'known_exploited' && lower(item.reports?.cisa_kev?.ransomware_use) === 'known',
  });

  // CISA catalog notes may contain multiple guidance links, including vendor
  // pages and government instructions. Do not infer that any is a patch.
  const vulnerabilityGuidanceLinks = (item) => {
    const notes = item?.reports?.cisa_kev?.notes;
    if (typeof notes !== 'string') return [];
    const links = new Map();
    for (const match of notes.match(/https:\/\/[^\s<>"']+/gi) || []) {
      const raw = match.replace(/[),.;\]}]+$/, '');
      try {
        const url = new URL(raw);
        if (url.protocol !== 'https:' || url.username || url.password || !url.hostname || url.port) continue;
        if (!links.has(url.href)) links.set(url.href, { url: url.href, host: url.hostname });
      } catch { /* Ignore malformed references. */ }
      if (links.size >= 8) break;
    }
    return [...links.values()];
  };

  // Only call a link a vendor page when the CISA vendor and hostname both
  // match a known publisher. Other links remain clearly labeled as CISA-listed.
  const vulnerabilityGuidanceChoice = (item) => {
    const links = vulnerabilityGuidanceLinks(item);
    const vendor = lower(item?.reports?.cisa_kev?.vendor).trim();
    const hosts = {
      microsoft: ['msrc.microsoft.com'],
      cisco: ['sec.cloudapps.cisco.com', 'tools.cisco.com', 'cisco.com'],
      fortinet: ['fortiguard.com'],
      'palo alto networks': ['security.paloaltonetworks.com'],
      adobe: ['helpx.adobe.com'],
      apple: ['support.apple.com'],
      vmware: ['support.broadcom.com'],
    }[vendor] || [];
    const isVendor = (link) => hosts.some((host) => link.host === host || link.host.endsWith(`.${host}`));
    const selected = links.find(isVendor) || links[0] || null;
    return { primary: selected, vendor: !!selected && isVendor(selected),
      others: links.filter((link) => link !== selected) };
  };

  const vulnerabilityPriority = (item, group = null, now = Date.now() / 1000) => {
    const facts = vulnerabilityFacts(item, now);
    const severity = lower(item.reports?.nvd?.severity);
    const recentKev = facts.added != null && now - facts.added <= 30 * 86400;
    const groupCount = Array.isArray(group?.groups) ? group.groups.length : 0;
    const reasons = [];
    if (item.exploitation_status === 'known_exploited') reasons.push('CISA KEV known exploitation');
    else if (item.exploitation_status === 'reported_exploitation') reasons.push('reported exploitation');
    if (facts.ransomware) reasons.push('CISA ransomware campaign evidence');
    if (groupCount) reasons.push(`associated with ${groupCount} ransomware ${groupCount === 1 ? 'group' : 'groups'}`);
    if (recentKev) reasons.push('recently added to KEV');
    if (['critical', 'high'].includes(severity)) reasons.push(`${severity} NVD severity`);
    if (facts.rejected) reasons.push('NVD record is rejected');
    let key = 'context';
    if (!facts.rejected && item.exploitation_status === 'known_exploited' && (facts.ransomware || groupCount || recentKev)) key = 'act';
    else if (!facts.rejected && ['known_exploited', 'reported_exploitation'].includes(item.exploitation_status)) key = 'investigate';
    else if (!facts.rejected && (groupCount || ['critical', 'high'].includes(severity))) key = 'monitor';
    const labels = { act: 'Act now', investigate: 'Investigate', monitor: 'Monitor', context: 'Context only' };
    const why = reasons.length ? `${reasons.slice(0, 3).join(', ')}.` : 'No structured exploitation, group, or severity signal is available.';
    return { key, label: labels[key], why, reasons, recentKev, groupCount };
  };

  const vulnerabilityTimeline = (item, group = null, observations = [], now = Date.now() / 1000) => {
    const facts = vulnerabilityFacts(item, now);
    const events = [];
    const push = (time, label, source, rawDate) => {
      if (time == null || !Number.isFinite(time) || time < 0 || time > now) return;
      const event = { time, label, source };
      if (typeof rawDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(rawDate)) event.dateOnly = rawDate;
      events.push(event);
    };
    push(facts.published, 'Published by NVD', 'NVD', item.reports?.nvd?.published_at);
    push(facts.added, 'Added to CISA KEV', 'CISA', item.reports?.cisa_kev?.date_added);
    push(facts.modified, 'NVD record updated', 'NVD', item.reports?.nvd?.modified_at);
    observations.forEach((entry) => {
      const first = Date.parse(entry?.receipt?.first_observed) / 1000;
      const last = Date.parse(entry?.receipt?.last_observed) / 1000;
      push(first, `First observed for ${entry.group}`, 'ransomware.live snapshot');
      if (last !== first) push(last, `Last confirmed for ${entry.group}`, 'ransomware.live snapshot');
    });
    const changed = Date.parse(group?.recentChange?.at) / 1000;
    push(changed, `${group?.recentChange?.action || 'Association'}: ${group?.recentChange?.group || 'group'}`, 'SwiftIOC evidence history');
    return events.sort((a, b) => a.time - b.time || a.label.localeCompare(b.label));
  };

  const vulnerabilityAggregation = (items) => {
    const count = (values) => [...values.reduce((map, value) => {
      if (typeof value === 'string' && value.trim()) map.set(value.trim(), (map.get(value.trim()) || 0) + 1);
      return map;
    }, new Map())].map(([name, total]) => ({ name, total }))
      .sort((a, b) => b.total - a.total || a.name.localeCompare(b.name));
    return {
      vendors: count(items.map((item) => item.reports?.cisa_kev?.vendor)),
      products: count(items.map((item) => item.reports?.cisa_kev?.product)),
    };
  };

  // Bound public view filters without storing personal workflow state.
  const normaliseVulnerabilityView = (state) => {
    if (!state || typeof state !== 'object' || Array.isArray(state)) return null;
    const choice = (key, values, fallback) => values.includes(state[key]) ? state[key] : fallback;
    const str = (key, max) => typeof state[key] === 'string' ? state[key].slice(0, max) : '';
    return { view: choice('view', ['exploited', 'priority', 'group-linked', 'ransomware', 'kev30', 'published7', 'updated7'], 'priority'),
      search: str('search', 200), exploitation: choice('exploitation', ['all', 'known_exploited', 'reported_exploitation', 'not_established'], 'all'),
      group: str('group', 200), groupOnly: state.groupOnly === true, includeRejected: state.includeRejected === true,
      layout: choice('layout', ['cards', 'table'], 'cards'), tier: choice('tier', ['all', 'act', 'investigate', 'monitor', 'context'], 'all'),
      severity: choice('severity', ['all', 'critical', 'high', 'medium', 'low', 'unknown'], 'all'),
      vendor: str('vendor', 100), product: str('product', 160),
      comparison: Array.isArray(state.comparison) ? [...new Set(state.comparison.filter((name) => typeof name === 'string' && name.length <= 200))].slice(0, 3) : [],
      comparisonMode: choice('comparisonMode', ['shared', 'union', 'unique'], 'shared') };
  };

  const filterVulnerabilities = (items, search = '', status = 'all', options = {}) => {
    const query = lower(search).trim();
    const now = options.now ?? Date.now() / 1000;
    const view = ['exploited', 'ransomware', 'group-linked', 'kev30', 'published7', 'updated7'].includes(options.view) ? options.view : 'priority';
    const groupEvidence = options.groupEvidence instanceof Map ? options.groupEvidence : new Map();
    const selectedGroup = typeof options.group === 'string' ? options.group : '';
    const priority = { known_exploited: 0, reported_exploitation: 1, not_established: 2 };
    const changePriority = { added: 0, returned: 0, matched: 1 };
    const recent = (time, days) => time != null && now - time <= days * 86400;
    const orderDate = (item, facts) => view === 'updated7' ? facts.modified
      : view === 'published7' ? facts.published
      : item.exploitation_status === 'known_exploited' ? facts.added : facts.published;
    return items.map((item) => ({ item, facts: vulnerabilityFacts(item, now), group: groupEvidence.get(lower(item.cve_id)) || null })).filter(({ item, facts, group }) => {
      if (!options.includeRejected && facts.rejected) return false;
      if (status !== 'all' && item.exploitation_status !== status) return false;
      if (view === 'exploited' && item.exploitation_status !== 'known_exploited') return false;
      if (view === 'ransomware' && !facts.ransomware) return false;
      if ((view === 'group-linked' || options.groupOnly || selectedGroup) && !group) return false;
      if (selectedGroup && !group.groups?.includes(selectedGroup)) return false;
      if (view === 'kev30' && (item.exploitation_status !== 'known_exploited' || !recent(facts.added, 30))) return false;
      if (view === 'published7' && !recent(facts.published, 7)) return false;
      if (view === 'updated7' && !recent(facts.modified, 7)) return false;
      const kev = item.reports?.cisa_kev || {};
      const nvd = item.reports?.nvd || {};
      if (/^cve-\d{4}-\d{4,}$/.test(query)) return lower(item.cve_id) === query;
      return !query || lower([item.cve_id, item.title, item.description, kev.vendor,
        kev.product, kev.description, nvd.description, ...(item.sources || []), ...(group?.groups || [])].join(' ')).includes(query);
    }).sort((a, b) => Number(a.facts.rejected) - Number(b.facts.rejected)
      || (view === 'group-linked' ? (priority[a.item.exploitation_status] ?? 3) - (priority[b.item.exploitation_status] ?? 3) : 0)
      || (view === 'group-linked' ? (changePriority[a.group?.recentChange?.action] ?? 2) - (changePriority[b.group?.recentChange?.action] ?? 2) : 0)
      || (view === 'group-linked' ? (b.group?.groups?.length || 0) - (a.group?.groups?.length || 0) : 0)
      || (view === 'priority' ? (priority[a.item.exploitation_status] ?? 3) - (priority[b.item.exploitation_status] ?? 3) : 0)
      || (orderDate(b.item, b.facts) ?? -Infinity) - (orderDate(a.item, a.facts) ?? -Infinity)
      || a.item.cve_id.localeCompare(b.item.cve_id)).map(({ item }) => item);
  };

  return {
    buildSplQuery,
    canonicalIndicator,
    evidenceFreshness,
    filterVulnerabilities,
    vulnerabilityFacts,
    vulnerabilityPriority,
    vulnerabilityGuidanceLinks,
    vulnerabilityGuidanceChoice,
    vulnerabilityTimeline,
    vulnerabilityAggregation,
    normaliseVulnerabilityView,
    compareRows,
    buildCampaignGraph,
    interestingGraphConnections,
    layoutCampaignGraph,
    campaignGraphNeighborhood,
    graphNodeMatches,
    sourceProviders,
    buildDiscovery,
    effectiveScore,
    indicatorKey,
    matchesRow,
    readViewState,
    refang,
    rowsToCsv,
    writeViewUrl,
  };
});
