const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash, webcrypto } = require('node:crypto');
const source = fs.readFileSync(path.join(__dirname, 'snapshot-loader.js'), 'utf8');
const hash = (text) => createHash('sha256').update(text).digest('hex');

function browser({ corrupt = false, missing = false, legacy = false } = {}) {
  const content = '{"generation":"old-but-consistent"}';
  const manifest = JSON.stringify({ files: { 'iocs/latest.jsonl': { sha256: hash(content), bytes: content.length } } });
  const generation = hash(manifest);
  const calls = [];
  const listeners = {};
  const window = { fetch: async (input) => {
    const url = input instanceof Request ? input.url : String(input);
    calls.push(url);
    if (url.endsWith('/snapshot.json')) return new Response(legacy ? '' : JSON.stringify({
      generation, manifest: `snapshots/${generation}/manifest.json`, components: {},
    }), { status: legacy ? 404 : 200 });
    if (url.endsWith('/manifest.json')) return new Response(manifest);
    if (url.includes('/snapshots/')) return new Response(corrupt ? 'wrong generation' : content, { status: missing ? 404 : 200 });
    return new Response('canonical changed');
  } };
  vm.runInNewContext(source, {
    window, document: { baseURI: 'https://site.test/project/index.html', addEventListener(name, handler) { listeners[name] = handler; } },
    URL, Request, Response, crypto: webcrypto, TextDecoder,
  });
  return { window, calls, content, generation, listeners };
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
