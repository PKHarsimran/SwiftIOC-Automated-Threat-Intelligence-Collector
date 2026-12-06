const test = require('node:test');
const assert = require('node:assert/strict');
const core = require('./group-intel-core.js');

test('receipts are specific to the group and evidence type', () => {
  const data = fixture();
  data.evidence_history = { observations: { a: { group: 'A', kind: 'cves', type: 'cve', value: 'CVE-2025-1234', first_observed: '2026-09-22' } } };
  const model = core.build(data);
  const cve = model.records.find((r) => r.kind === 'cves');
  assert.equal(core.receipt(model, cve, 'A').first_observed, '2026-09-22');
  assert.equal(core.receipt(model, cve, 'B'), null);
});
test('official CVE context is concise and stays separate from group associations', () => {
  const signals = { items: { 'CVE-2025-1234': { official_cve: {
    description: 'A vulnerable product.\nAffected versions require review.', affected: [{ vendor: 'Example', product: 'Gateway' }],
  } } } };
  assert.deepEqual(core.officialCveContext(signals, 'CVE-2025-1234'),
    { product: 'Example · Gateway', description: 'A vulnerable product. Affected versions require review.', checkedAt: null, freshness: 'unavailable' });
  assert.equal(core.officialCveContext(signals, 'CVE-2025-5678'), null);
  signals.items['CVE-2025-1234'].official_cve.description = 'x'.repeat(300);
  assert.match(core.officialCveContext(signals, 'CVE-2025-1234').description, /^x+…$/);
});

const fixture = () => ({ schema_version: 1, generated_at: '2026-09-22T00:00:00Z',
  groups: [{ name: 'A', ttps: ['T1486'] }, { name: 'B', ttps: ['T1486', 'T1059.001'] }, { name: 'C', ttps: [] }],
  cves: [{ cve_id: 'CVE-2025-1234', groups: ['A', 'B'], in_swiftioc: true }],
  iocs: [{ type: 'url', indicator: 'https://example.org/Case', groups: ['A', 'C'], in_swiftioc: false }],
});

test('directory finds partial names and exact reported CVE or technique links with evidence reasons', () => {
  const data = fixture();
  data.groups.push({ name: 'Alpha', ttps: ['T1059'] });
  data.cves.push({ cve_id: 'CVE-2025-12345', groups: ['C'] });
  const model = core.build(data);
  assert.deepEqual(core.directory(model, { query: 'alp' }).map((g) => g.name), ['Alpha']);
  assert.deepEqual(core.directory(model, { query: 'CVE-2025-1234' }).map((g) => g.name), ['A', 'B']);
  const technique = core.directory(model, { query: 'T1059' });
  assert.deepEqual(technique.map((g) => g.name), ['Alpha']);
  assert.equal(technique[0].match.value, 'T1059');
  assert.deepEqual(core.filter(model, { kind: 'ttps', query: 'T1059' }).map((r) => r.value), ['T1059']);
});

test('directory joins readable context without promoting group claims to KEV or feed matches', () => {
  const model = core.build(fixture(), { schema_version: 1, techniques: { T1486: { name: 'Data Encrypted for Impact' } } });
  core.attachCveContext(model, { schema_version: 1, items: [{ cve_id: 'CVE-2025-1234', title: 'Example Gateway flaw',
    exploitation_status: 'known_exploited', reports: { cisa_kev: { vendor: 'Example', product: 'Gateway' } } }] }, null);
  assert.deepEqual(core.directory(model, { query: 'Gateway', kind: 'kev' }).map((g) => g.name), ['A', 'B']);
  assert.deepEqual(core.directory(model, { query: 'Encrypted' }).map((g) => g.name), ['A', 'B']);
  assert.equal(core.directory(model, { query: 'Gateway' })[0].match.cveContext.title, 'Example Gateway flaw');
  core.attachCveContext(model, null, { items: { 'CVE-2025-1234': { official_cve: { description: 'Gateway flaw' } } } });
  assert.equal(core.directory(model, { kind: 'kev' }).length, 0);
  assert.equal(model.records.find((r) => r.kind === 'iocs').matched, false);
});

test('directory includes empty groups and limits availability to published records', () => {
  const data = fixture();
  data.groups.push({ name: 'Empty', ttps: [], ioc_endpoint_available: false });
  const model = core.build(data);
  assert.equal(core.directory(model).find((g) => g.name === 'Empty').total, 0);
  assert.equal(core.directory(model).find((g) => g.name === 'Empty').iocEndpointAvailable, false);
  assert.deepEqual(core.directory(model, { kind: 'iocs' }).map((g) => g.name), ['A', 'C']);
  assert.deepEqual(core.directory(model, { sort: 'ttps' }).map((g) => g.name), ['B', 'A', 'C', 'Empty']);
});
test('group graph uses direct reported links and keeps IOC, CVE and technique evidence distinct', () => {
  const model = core.build(fixture());
  assert.deepEqual(core.graph(model, 'A', 'cves').related, ['B']);
  assert.deepEqual(core.graph(model, 'A', 'cves').summary, { exactFeedMatches: 1, sharedRecords: 1 });
  assert.deepEqual(core.graph(model, 'A', 'iocs').related, ['C']);
  assert.deepEqual(core.graph(model, 'A', 'iocs').summary, { exactFeedMatches: 0, sharedRecords: 1 });
  assert.deepEqual(core.graph(model, 'A', 'ttps').related, ['B']);
  assert.equal(core.filter(model, { group: 'C', kind: 'ttps' }).length, 0);
  assert.equal(core.filter(model, { kind: 'iocs', coverage: 'matched' }).length, 0);
});
test('group evidence preserves collected-but-pruned status separately from feed matches', () => {
  const data = fixture();
  data.iocs[0].match_status = 'collected_not_retained';
  const record = core.build(data).records.find((item) => item.kind === 'iocs');
  assert.equal(record.matchStatus, 'collected_not_retained');
  assert.equal(record.matched, false);
  assert.equal(core.build(fixture()).records.find((item) => item.kind === 'iocs').matchStatus, 'not_checked');
});
test('exact lookup associations preserve URL path case', () => {
  const model = core.build(fixture());
  assert.ok(model.byIdentity.has('url:https://example.org/Case'));
  assert.equal(model.byIdentity.has('url:https://example.org/case'), false);
});
test('map caps clutter, reports totals, and includes an explicitly selected record beyond the initial sample', () => {
  const data = fixture();
  for (let i = 0; i < 20; i++) data.cves.push({ cve_id: `CVE-2025-${3000 + i}`, groups: ['A', 'B'], in_swiftioc: false });
  const model = core.build(data);
  const selected = model.records.find((r) => r.value === 'CVE-2025-3019');
  const graph = core.graph(model, 'A', 'cves', selected.key);
  assert.equal(graph.evidence.length, 12);
  assert.equal(graph.total, 21);
  assert.equal(graph.selected.value, selected.value);
  assert.ok(graph.evidence.includes(selected));
});

test('map shows bounded exact cross-group links for every displayed record', () => {
  const data = fixture();
  data.cves.push({ cve_id: 'CVE-2025-5678', groups: ['A', 'C'], in_swiftioc: false });
  const model = core.build(data);
  const scene = core.graph(model, 'A', 'cves');
  assert.deepEqual(scene.visibleGroups, ['B', 'C']);
  assert.equal(scene.links.length, 4);
  assert.deepEqual(scene.links.filter((edge) => edge.group === 'C').map((edge) => edge.evidence),
    [model.records.find((r) => r.value === 'CVE-2025-5678').key]);
  assert.ok(scene.links.every((edge) => model.groups.has(edge.group) && scene.evidence.some((r) => r.key === edge.evidence)));
  assert.equal(core.graph(model, 'missing', 'cves').links.length, 0);
});
test('unknown groups and empty evidence do not invent connections', () => {
  const graph = core.graph(core.build(fixture()), 'missing', 'cves');
  assert.equal(graph.total, 0);
  assert.equal(graph.selected, null);
  assert.deepEqual(graph.related, []);
});

test('CVE context joins exact IDs and keeps named-group reporting separate from exploitation evidence', () => {
  const model = core.build(fixture());
  const record = model.records.find((r) => r.kind === 'cves');
  const previousGroups = [...record.groups];
  core.attachCveContext(model, { schema_version: 1, generated_at: '2026-11-29T00:00:00Z', items: [
    { cve_id: 'CVE-2025-1234', title: 'Gateway authentication bypass', description: 'An issue in the gateway.',
      exploitation_status: 'known_exploited', reports: { cisa_kev: { vendor: 'Example', product: 'Gateway', date_added: '2026-11-20' }, nvd: { severity: 'high' } } },
    { cve_id: 'CVE-2025-9999', title: 'CVE-2025-1234 mentioned in unrelated text', reports: {} },
  ] }, null);
  assert.equal(record.cveContext.title, 'Gateway authentication bypass');
  assert.equal(record.cveContext.knownExploited, true);
  assert.equal(record.cveContext.freshness, 'unavailable', 'A fresh collection cannot imply a fresh KEV catalog check');
  assert.equal(core.filter(model, { kind: 'cves', query: 'Gateway' }).length, 1);
  assert.equal(core.filter(model, { kind: 'cves', query: 'CVE-2025-9999' }).length, 0);
  assert.deepEqual(record.groups, previousGroups);
  assert.equal(record.matched, true);
});

test('official CVE context alone cannot establish KEV evidence or promote a feed match', () => {
  const data = fixture(); data.cves[0].in_swiftioc = false;
  const model = core.build(data);
  core.attachCveContext(model, null, { schema_version: 1, items: { 'CVE-2025-1234': {
    official_cve: { description: 'Gateway issue', checked_at: '2026-11-29T00:00:00Z', cisa_ssvc: { options: { Exploitation: 'active' } } },
  } } });
  const record = core.filter(model, { kind: 'cves' })[0];
  assert.equal(record.cveContext.knownExploited, false);
  assert.equal(record.cveContext.sources, 'Official CVE record');
  assert.equal(record.matched, false);
});

test('group CVEs order KEV evidence by catalog date, rather than CVE year or modification date', () => {
  const data = fixture();
  data.cves.push({ cve_id: 'CVE-2026-5678', groups: ['A'], in_swiftioc: true });
  const model = core.build(data);
  core.attachCveContext(model, { schema_version: 1, generated_at: '2026-11-29T00:00:00Z', items: [
    { cve_id: 'CVE-2025-1234', exploitation_status: 'known_exploited', reports: { cisa_kev: { date_added: '2026-11-20' } } },
    { cve_id: 'CVE-2026-5678', exploitation_status: 'known_exploited', reports: { cisa_kev: { date_added: '2026-10-01' }, nvd: { modified_at: '2026-11-28' } } },
  ] }, null);
  assert.deepEqual(core.filter(model, { kind: 'cves' }).map((record) => record.value), ['CVE-2025-1234', 'CVE-2026-5678']);
});

test('optional context failures leave all original group evidence usable', () => {
  const model = core.build(fixture());
  const before = model.records.length;
  const result = core.attachCveContext(model, { schema_version: 2, items: [] }, null);
  assert.equal(result.collectionAvailable, false);
  assert.equal(model.records.length, before);
  assert.equal(core.filter(model, { kind: 'cves' }).length, 1);
  assert.equal(core.attachGuidance(model, null), false);
  assert.equal(core.graph(model, 'A').links.length, 2);
});

test('technique context supports name and tactic search without inventing group evidence', () => {
  const guide = { schema_version: 1, generated_at: '2026-11-29T00:00:00Z', techniques: {
    T1486: { name: 'Data Encrypted for Impact', tactics: ['impact'], platforms: ['Windows'] },
    T1059: { name: 'Not reported for a group', tactics: [] },
  } };
  const model = core.build(fixture(), guide);
  assert.equal(core.filter(model, { kind: 'ttps', query: 'encrypted' })[0].value, 'T1486');
  assert.equal(core.filter(model, { kind: 'ttps', query: 'impact' }).length, 1);
  assert.equal(model.records.some((r) => r.value === 'T1059'), false);
  assert.deepEqual(model.records.find((r) => r.value === 'T1486').groups, ['A', 'B']);
});

test('group URL searches normalize scheme and host without folding path case', () => {
  const model = core.build(fixture());
  assert.equal(core.filter(model, { kind: 'iocs', query: 'HXXPS://EXAMPLE[.]ORG/Case' }).length, 1);
  assert.equal(core.filter(model, { kind: 'iocs', query: 'https://example.org/case' }).length, 0);
});

test('malformed optional group fields and orphan records cannot break the published explorer', () => {
  const data = fixture();
  data.groups.push(null, { name: 'D', ttps: 'T1486' });
  data.iocs.push(null, { type: 'domain', indicator: 'orphan.example', groups: ['missing'] });
  const model = core.build(data);
  assert.equal(core.filter(model, { kind: 'ttps', group: 'D' }).length, 0);
  assert.equal(model.records.some((record) => record.value === 'orphan.example'), false);
});

test('group index preserves record order and receipt index keeps the first matching observation', () => {
  const data = fixture();
  data.evidence_history = { observations: {
    first: { group: 'A', kind: 'cves', type: 'cve', value: 'CVE-2025-1234', first_observed: 'first' },
    duplicate: { group: 'A', kind: 'cves', type: 'cve', value: 'CVE-2025-1234', first_observed: 'second' },
  } };
  const model = core.build(data);
  assert.deepEqual(model.byGroup.get('A'), model.records.filter(record => record.groups.includes('A')));
  assert.deepEqual(model.byGroup.get('B'), model.records.filter(record => record.groups.includes('B')));
  const record = model.records.find(item => item.kind === 'cves');
  assert.equal(core.receipt(model, record, 'A').first_observed, 'first');
  assert.equal(core.receipt(model, record, 'B'), null);
});
