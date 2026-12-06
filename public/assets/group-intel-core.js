/* Shared static-evidence model for the group explorer and relationship map. */
(function (root, factory) {
  const api = factory(typeof module === 'object' && module.exports ? require('./dashboard-core.js') : root.SwiftIOCCore);
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.SwiftIOCGroupCore = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, (evidence) => {
  'use strict';
  const identity = (value, type) => {
    return evidence.canonicalIndicator(value, type);
  };
  function build(data, guidance = null) {
    if (data?.schema_version !== 1 || !['groups', 'iocs', 'cves'].every((key) => Array.isArray(data[key]))) throw new Error('Invalid evidence snapshot');
    const groups = new Map(data.groups.filter((g) => g && typeof g.name === 'string' && g.name.trim())
      .map((g) => [g.name, { ...g, ttps: Array.isArray(g.ttps) ? g.ttps : [] }]));
    const techniques = new Map();
    groups.forEach((group) => (group.ttps || []).forEach((id) => {
      if (!/^T\d{4}(?:\.\d{3})?$/.test(id)) return;
      if (!techniques.has(id)) techniques.set(id, new Set());
      techniques.get(id).add(group.name);
    }));
    const records = [];
    for (const kind of ['cves', 'iocs']) for (const item of data[kind]) {
      if (!item || typeof item !== 'object') continue;
      const value = kind === 'cves' ? item.cve_id : item.indicator;
      if (typeof value !== 'string' || !value.trim() || !Array.isArray(item.groups)) continue;
      if (kind === 'cves' && !/^CVE-\d{4}-\d{4,19}$/i.test(value)) continue;
      if (kind === 'iocs' && typeof item.type !== 'string') continue;
      const names = [...new Set(item.groups.filter((name) => groups.has(name)))].sort();
      if (!names.length) continue;
      records.push({ key: `${kind}:${item.type || 'cve'}:${value}`, kind, value,
        type: kind === 'cves' ? 'cve' : item.type, matched: item.in_swiftioc === true,
        matchStatus: ['retained', 'collected_not_retained', 'not_collected', 'not_checked'].includes(item.match_status)
          ? item.match_status : item.in_swiftioc === true ? 'retained' : 'not_checked',
        groups: names });
    }
    techniques.forEach((names, value) => {
      const detail = guidance?.schema_version === 1 ? guidance.techniques?.[value] : null;
      records.push({ key: `ttps:${value}`, kind: 'ttps', type: 'technique', value, groups: [...names].sort(), matched: false,
        name: typeof detail?.name === 'string' ? detail.name : '',
        tactics: Array.isArray(detail?.tactics) ? detail.tactics.filter((value) => typeof value === 'string') : [],
        detail, guidanceAt: guidance?.generated_at || null });
    });
    records.sort((a, b) => Number(b.matched) - Number(a.matched) || b.groups.length - a.groups.length || a.value.localeCompare(b.value));
    const byGroup = new Map([...groups.keys()].map((name) => [name, []]));
    for (const record of records) for (const name of record.groups) byGroup.get(name).push(record);
    const byIdentity = new Map(records.map((r) => [`${r.type}:${identity(r.value, r.type)}`, r]));
    return { groups, records, byGroup, byIdentity, generatedAt: data.generated_at, history: data.evidence_history || null,
      groupsWithoutIocCollection: Number.isInteger(data.groups_without_ioc_endpoint) ? data.groups_without_ioc_endpoint : null };
  }
  function attachGuidance(model, guidance) {
    if (guidance?.schema_version !== 1 || !guidance.techniques || typeof guidance.techniques !== 'object') return false;
    for (const record of model.records) if (record.kind === 'ttps') {
      const detail = guidance.techniques[record.value];
      record.name = typeof detail?.name === 'string' ? detail.name : '';
      record.tactics = Array.isArray(detail?.tactics) ? detail.tactics.filter((value) => typeof value === 'string') : [];
      record.detail = detail || null;
      record.guidanceAt = guidance.generated_at || null;
    }
    return true;
  }
  function attachCveContext(model, collection, signals) {
    const valid = collection?.schema_version === 1 && Array.isArray(collection.items) && collection.items.length <= 10000;
    const items = new Map((valid ? collection.items : []).filter((item) => item && typeof item.cve_id === 'string'
      && /^CVE-\d{4}-\d{4,19}$/.test(item.cve_id)).map((item) => [item.cve_id, item]));
    const text = (value) => typeof value === 'string' ? value.replace(/\s+/g, ' ').trim() : '';
    const excerpt = (value) => value.length > 160 ? `${value.slice(0, 157).replace(/\s+\S*$/, '')}…` : value;
    let detailed = 0;
    for (const record of model.records) if (record.kind === 'cves') {
      const item = items.get(record.value.toUpperCase());
      const official = officialCveContext(signals, record.value.toUpperCase());
      if (!item && !official) { record.cveContext = null; continue; }
      const report = (value) => value && typeof value === 'object' && !Array.isArray(value) ? value : null;
      const kev = report(item?.reports?.cisa_kev);
      const nvd = report(item?.reports?.nvd);
      const title = text(item?.title);
      const description = text(item?.description) || official?.description || '';
      const knownExploited = item?.exploitation_status === 'known_exploited' && kev && typeof kev === 'object'
        && !Array.isArray(kev) && Object.keys(kev).length > 0;
      const facts = item ? evidence.vulnerabilityFacts(item) : null;
      record.cveContext = {
        title: title && title !== item?.cve_id ? title : excerpt(description) || record.value,
        description, vendor: text(kev?.vendor), product: text(kev?.product), severity: text(nvd?.severity),
        knownExploited: Boolean(knownExploited), added: facts?.added ?? null, rejected: facts?.rejected || false,
        sources: item ? [kev ? 'CISA KEV' : '', nvd ? 'NVD' : ''].filter(Boolean).join(' / ') || 'Published CVE report' : 'Official CVE record',
        snapshotAt: item ? collection.generated_at : null,
        catalogCheckedAt: knownExploited ? text(kev.catalog_checked_at) || null : null,
        checkedAt: !item ? official.checkedAt : null,
        freshness: !item ? official.freshness : knownExploited ? evidence.evidenceFreshness(kev.catalog_checked_at, 48) : evidence.evidenceFreshness(collection.generated_at, 48),
      };
      detailed++;
    }
    return { collectionAvailable: valid, officialAvailable: signals?.schema_version === 1 && Boolean(signals.items), detailed };
  }
  const compareCves = (a, b) => Number(b.cveContext?.knownExploited || false) - Number(a.cveContext?.knownExploited || false)
    || (b.cveContext?.knownExploited ? (b.cveContext.added ?? 0) - (a.cveContext?.added ?? 0) : 0)
    || b.groups.length - a.groups.length || a.value.localeCompare(b.value);
  function filter(model, { group = '', kind = 'cves', query = '', coverage = 'all', type = '' } = {}) {
    const term = query.trim().toLowerCase();
    const exact = kind === 'cves' && /^cve-\d{4}-\d{4,19}$/.test(term) || kind === 'ttps' && /^t\d{4}(?:\.\d{3})?$/.test(term);
    const matches = (group ? model.byGroup.get(group) || [] : model.records).filter((r) =>
      r.kind === kind && (!type || r.type === type) && (!term || (exact ? r.value.toLowerCase() === term :
        (kind === 'iocs' ? identity(r.value, r.type).includes(identity(query, r.type)) : `${r.value} ${r.name || ''} ${(r.tactics || []).join(' ')} ${r.cveContext?.title || ''} ${r.cveContext?.vendor || ''} ${r.cveContext?.product || ''} ${r.cveContext?.description || ''}`.toLowerCase().includes(term)))) &&
      (kind === 'ttps' || coverage === 'all' || (coverage === 'matched' ? r.matched : !r.matched)));
    return kind === 'cves' ? matches.sort(compareCves) : matches;
  }
  function graph(model, group, kind = 'cves', selectedKey = '') {
    const all = filter(model, { group, kind });
    const evidence = all.slice(0, 12);
    const requested = all.find((r) => r.key === selectedKey);
    if (requested && !evidence.includes(requested)) evidence[evidence.length - 1] = requested;
    const selected = evidence.find((r) => r.key === selectedKey) || evidence[0] || null;
    const related = selected ? selected.groups.filter((name) => name !== group) : [];
    const counts = new Map();
    evidence.forEach((record) => record.groups.forEach((name) => {
      if (name !== group) counts.set(name, (counts.get(name) || 0) + 1);
    }));
    const selectedGroups = new Set(related);
    const visibleGroups = [...counts.keys()].sort((a, b) =>
      Number(selectedGroups.has(b)) - Number(selectedGroups.has(a)) ||
      counts.get(b) - counts.get(a) || a.localeCompare(b)
    ).slice(0, 10);
    const visibleSet = new Set(visibleGroups);
    const links = evidence.flatMap((record) => [group, ...record.groups.filter((name) => name !== group && visibleSet.has(name))]
      .map((name) => ({ group: name, evidence: record.key, relationship: 'reported_association' })));
    return { group, evidence, total: all.length, selected, related: related.slice(0, 8), relatedTotal: related.length,
      visibleGroups, visibleGroupsTotal: counts.size, links,
      summary: { exactFeedMatches: evidence.filter((record) => record.matched).length,
        sharedRecords: evidence.filter((record) => record.groups.length > 1).length } };
  }
  function directory(model, { query = '', kind = '', sort = 'name' } = {}) {
    const term = query.trim().toLowerCase();
    const exact = /^cve-\d{4}-\d{4,19}$/.test(term) || /^t\d{4}(?:\.\d{3})?$/.test(term);
    const rows = [];
    model.groups.forEach((group, name) => {
      const records = model.byGroup.get(name) || [];
      const counts = { cves: 0, iocs: 0, ttps: 0, kev: 0 };
      records.forEach((record) => {
        counts[record.kind]++;
        if (record.kind === 'cves' && record.cveContext?.knownExploited && !record.cveContext.rejected) counts.kev++;
      });
      if (['cves', 'iocs', 'ttps', 'kev'].includes(kind) && !counts[kind]) return;
      const match = term ? records.find((record) => record.kind !== 'iocs' && (exact
        ? record.value.toLowerCase() === term
        : `${record.value} ${record.name || ''} ${record.cveContext?.title || ''} ${record.cveContext?.vendor || ''} ${record.cveContext?.product || ''}`.toLowerCase().includes(term))) : null;
      if (term && !match && (exact || !name.toLowerCase().includes(term))) return;
      rows.push({ name, ...counts, total: records.length, match: match || null,
        iocEndpointAvailable: group.ioc_endpoint_available });
    });
    const field = ['cves', 'iocs', 'ttps', 'kev', 'total'].includes(sort) ? sort : '';
    return rows.sort((a, b) => (field ? b[field] - a[field] : 0) || a.name.localeCompare(b.name));
  }
  function receipt(model, record, group) {
    if (!model.receiptIndex) {
      const index = new Map();
      for (const item of Object.values(model.history?.observations || {})) {
        if (!item || typeof item !== 'object') continue;
        const key = JSON.stringify([item.group, item.kind, item.type, item.value]);
        if (!index.has(key)) index.set(key, item);
      }
      model.receiptIndex = index;
    }
    return model.receiptIndex.get(JSON.stringify([group, record.kind, record.type, record.value])) || null;
  }
  function officialCveContext(signals, cveId) {
    const official = signals?.items?.[cveId]?.official_cve;
    if (!official || typeof official.description !== 'string') return null;
    const description = official.description.replace(/\s+/g, ' ').trim();
    if (!description) return null;
    const affected = Array.isArray(official.affected) ? official.affected.find((item) => typeof item?.product === 'string') : null;
    const product = [affected?.vendor, affected?.product].filter((part) => typeof part === 'string' && part.trim()).join(' · ');
    const excerpt = description.length > 245
      ? `${description.slice(0, 242).replace(/\s+\S*$/, '') || description.slice(0, 242)}…` : description;
    return { product: product || 'Official CVE record', description: excerpt,
      checkedAt: official.checked_at || null, freshness: evidence.evidenceFreshness(official.checked_at) };
  }
  return { build, filter, graph, identity, receipt, officialCveContext, attachGuidance, attachCveContext, directory };
});
