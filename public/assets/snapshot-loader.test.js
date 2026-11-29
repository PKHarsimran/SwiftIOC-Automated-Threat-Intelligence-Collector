const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash, webcrypto } = require('node:crypto');
const source = fs.readFileSync(path.join(__dirname, 'snapshot-loader.js'), 'utf8');
const hash = (text) => createHash('sha256').update(text).digest('hex');

function browser({ corrupt = false, missing = false, legacy = false, slow = false,
  generatedAt = '2026-11-29T12:00:00Z', groupAt = '2026-11-29T00:00:00Z' } = {}) {
  const content = '{"generation":"old-but-consistent"}';
  const manifest = JSON.stringify({ schema_version: 1, generated_at: generatedAt,
    components: { ransomware_groups: groupAt }, files: { 'iocs/latest.jsonl': { sha256: hash(content), bytes: content.length } } });
  const generation = hash(manifest);
  const calls = [];
  const listeners = {};
  const window = { fetch: async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    calls.push(url);
    if (url.endsWith('/snapshot.json')) {
      if (slow) await new Promise((resolve) => setTimeout(resolve, 30));
      return new Response(legacy ? '' : JSON.stringify({
      generation, generated_at: '2099-01-01T00:00:00Z', manifest: `snapshots/${generation}/manifest.json`, components: {},
    }), { status: legacy ? 404 : 200 });
    }
    if (url.endsWith('/manifest.json')) return new Response(manifest);
    if (url.includes('/snapshots/')) return new Response(corrupt ? 'wrong generation' : content, { status: missing ? 404 : 200 });
    return new Response('canonical changed');
  } };
  const bars = [];
  const main = { prepend: (bar) => bars.push(bar) };
  const element = () => ({ classes: new Set(), textContent: '', append() {}, addEventListener() {}, setAttribute() {},
    classList: { toggle(name, enabled) { if (enabled) bars[0].classes.add(name); }, add(name) { bars[0].classes.add(name); } } });
  vm.runInNewContext(source, {
    window, document: { baseURI: 'https://site.test/project/index.html', addEventListener(name, handler) { listeners[name] = handler; },
      createElement: element, querySelector: () => main },
    URL, Request, Response, crypto: webcrypto, TextDecoder, AbortController, setTimeout, clearTimeout,
  });
  return { window, calls, content, generation, listeners, bars };
}

test('published fetches are pinned to immutable data even when canonical files change', async () => {
  const { window, calls, content, generation } = browser();
  assert.equal(await (await window.fetch('https://site.test/project/iocs/latest.jsonl')).text(), content);
  assert.equal(window.SwiftIOCSnapshot.generation, generation);
  assert.ok(calls.at(-1).includes('/snapshots/'));
  assert.equal(await (await window.fetch('https://external.test/api')).text(), 'canonical changed');
});

test('integrity errors and missing generations never fall back to mixed canonical data', async () => {
  const bad = browser({ corrupt: true });
  await assert.rejects(bad.window.fetch('https://site.test/project/iocs/latest.jsonl'), /integrity/);
  const gone = browser({ missing: true });
  await assert.rejects(gone.window.fetch('https://site.test/project/iocs/latest.jsonl'), /Pinned data unavailable/);
});

test('legacy deployments without a pointer can still load canonical feeds', async () => {
  const { window } = browser({ legacy: true });
  assert.equal(await (await window.fetch('https://site.test/project/iocs/latest.jsonl')).text(), 'canonical changed');
});

test('download links follow the same pinned publication as displayed evidence', async () => {
  const { window, listeners, generation } = browser();
  await window.SwiftIOCSnapshot.ready;
  const anchor = { href: 'https://site.test/project/iocs/latest.jsonl' };
  listeners.click({ target: { closest: () => anchor } });
  assert.equal(anchor.href, `https://site.test/project/snapshots/${generation}/iocs/latest.jsonl`);
});

test('freshness metadata comes from the hash-checked manifest, not mutable pointer dates', async () => {
  const { window } = browser();
  const snapshot = await window.SwiftIOCSnapshot.ready;
  assert.equal(snapshot.generated_at, '2026-11-29T12:00:00Z');
  assert.equal(snapshot.components.ransomware_groups, '2026-11-29T00:00:00Z');
});

test('an aborted data request stops waiting without canceling the shared publication', async () => {
  const { window } = browser({ slow: true });
  const controller = new AbortController();
  const request = window.fetch('https://site.test/project/iocs/latest.jsonl', { signal: controller.signal });
  controller.abort();
  await assert.rejects(request, { name: 'AbortError' });
  await window.SwiftIOCSnapshot.ready;
  assert.ok(window.SwiftIOCSnapshot.generation);
});

test('future core dates and invalid provider dates produce degraded publication status', async () => {
  const { listeners, bars } = browser({ generatedAt: '2099-01-01T00:00:00Z', groupAt: 'invalid' });
  await listeners.DOMContentLoaded();
  assert.ok(bars[0].classes.has('is-degraded'));
  assert.match(bars[0].textContent, /Delayed or invalid date/);
});
