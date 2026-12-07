'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

function element(tag = 'div') {
  return {
    tag, children: [], dataset: {}, listeners: {}, className: '', textContent: '', open: false,
    appendChild(child) { this.children.push(child); return child; },
    replaceChildren(...children) { this.children = children; this.textContent = ''; },
    addEventListener(name, listener) { this.listeners[name] = listener; },
    querySelector() { return null; },
  };
}
function setup(payload, fixtures) {
  const controls = new Map();
  const root = element('details');
  root.querySelector = selector => {
    if (!controls.has(selector)) controls.set(selector, element());
    return controls.get(selector);
  };
  const panel = element('details');
  const body = element();
  panel.querySelector = () => body;
  const document = {
    querySelector(selector) { return selector === '#observable-browser' ? root : selector === '[data-publisher-brief]' ? panel : null; },
    createElement: element,
  };
  let requests = 0;
  const context = { document, window: {}, location: { hash: '' }, AbortSignal, setTimeout, clearTimeout, URL, URLSearchParams,
    fetch: async path => { requests++; const value = fixtures ? fixtures[path] : payload;
      return { ok: value !== undefined, json: async () => value }; } };
  vm.runInNewContext(fs.readFileSync(require.resolve('./observable-browser.js'), 'utf8'), context);
  return { panel, body, window: context.window, requests: () => requests };
}

test('publisher additions show readable collection dates and preserve indicator links', async () => {
  const { panel, body, requests } = setup({ tracking_since: '2026-11-30T13:52:31Z', events: [{ indicator: '1[.]2[.]3[.]4', earlier: 'first', earlier_at: '2026-12-01T01:25:44Z', added: 'second', added_at: '2026-12-02T12:50:30Z' }] });
  panel.open = true;
  await panel.listeners.toggle();
  const list = body.children.find(child => child.tag === 'ol');
  const [heading, timeline] = list.children[0].children;
  assert.equal(heading.children[1].href, '#ioc=1%5B.%5D2%5B.%5D3%5B.%5D4');
  assert.equal(timeline.children[0].children[1].textContent, 'first');
  assert.match(timeline.children[1].children[2].textContent, /2026.*UTC/);
  assert.equal(timeline.children[1].children[2].dateTime, '2026-12-02T12:50:30Z');
  await panel.listeners.toggle();
  assert.equal(requests(), 1);
});

test('publisher additions handle missing events and invalid dates', async () => {
  const { panel, body } = setup({ tracking_since: 'bad' });
  panel.open = true;
  await panel.listeners.toggle();
  assert.ok(body.children.some(child => child.textContent.includes('Date unavailable')));
  assert.ok(body.children.some(child => child.textContent.includes('No source additions')));
});


test('indicator evidence distinguishes current sources, older reports and shared infrastructure', async () => {
  const key = 'ipv4:8[.]8[.]8[.]8';
  const fixtures = {
    'collections/observable-evidence.json': { labels: {}, relationships: {}, related_sources: {} },
    'iocs/observable-history.json': { items: { [key]: { current: ['2026-12-01', '2026-12-07'], old: ['2026-12-01', '2026-12-02'] } },
      current_sources: { [key]: ['current'] }, source_coverage: { old: { state: 'failed' } } },
    'collections/source-observations.json': { items: [] },
    'collections/indicator-warnings.json': { items: { [key]: ['cloudflare'] }, sources: {
      cloudflare: { checked_at: '2026-12-07', status: 'current', url: 'https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/cloudflare/list.json' } } },
    'group_evidence.json': { iocs: [], generated_at: '2026-12-07' },
    'collections/ioc-correlations.json': { routing: [], hash_audit: { links: [] }, delivery: [] },
  };
  const { window } = setup(null, fixtures);
  const host = element();
  window.SwiftIOCObservableEvidence.attach(host, { type: 'ipv4', indicator: '8[.]8[.]8[.]8' });
  const panel = host.children[0];
  panel.open = true;
  await panel.listeners.toggle();
  const body = panel.children.find(node => node.tag === 'div');
  const rendered = body.children.map(node => node.textContent).join(' | ');
  assert.match(rendered, /Collected this run/);
  assert.match(rendered, /Current status unknown/);
  assert.match(rendered, /Shared infrastructure context/);
  assert.match(rendered, /unrelated users/);
});
