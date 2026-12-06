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
function setup(payload) {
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
    fetch: async () => { requests++; return { ok: true, json: async () => payload }; } };
  vm.runInNewContext(fs.readFileSync(require.resolve('./observable-browser.js'), 'utf8'), context);
  return { panel, body, requests: () => requests };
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
