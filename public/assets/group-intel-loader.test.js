const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const core = require('./group-intel-core.js');
const source = fs.readFileSync(require('node:path').join(__dirname, 'group-intel.js'), 'utf8');

test('group evidence is usable before optional guidance finishes, and CVE context loads only on demand', async () => {
  const calls = [];
  let resolveGuide;
  let guidanceAttached;
  const attached = new Promise((resolve) => { guidanceAttached = resolve; });
  const window = { SwiftIOCGroupCore: core, dispatchEvent: guidanceAttached };
  vm.runInNewContext(source, {
    window, document: { body: { dataset: { iocRoot: '.' } }, querySelector: () => null },
    fetch: async (url) => {
      calls.push(url);
      if (url.endsWith('attack_guidance.json')) return new Promise((resolve) => { resolveGuide = resolve; });
      if (url.endsWith('group_evidence.json')) return Response.json({ schema_version: 1,
        groups: [{ name: 'A', ttps: ['T1486'] }], iocs: [], cves: [{ cve_id: 'CVE-2025-1234', groups: ['A'] }] });
      throw new Error('Optional CVE source unavailable');
    },
    AbortController, setTimeout, clearTimeout, CustomEvent: class { constructor(type) { this.type = type; } },
  });
  try {
    const model = await window.SwiftIOCGroupIntel.ready;
    assert.equal(model.groups.size, 1);
    assert.equal(calls.some((url) => url.includes('vulnerabilities.json')), false);
    const first = window.SwiftIOCGroupIntel.loadCveContext();
    assert.equal(window.SwiftIOCGroupIntel.loadCveContext(), first);
    const result = await first;
    assert.equal(result.collectionAvailable, false);
    assert.equal(model.records.filter((r) => r.kind === 'cves').length, 1);
  } finally {
    resolveGuide(Response.json({ schema_version: 1, techniques: { T1486: { name: 'Data Encrypted for Impact' } } }));
    await attached;
  }
});
