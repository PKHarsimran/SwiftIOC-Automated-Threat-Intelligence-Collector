/* Serve public/ locally. Uses synthetic indicators and Playwright + Chromium.
 * BASE_URL defaults to http://127.0.0.1:8765.
 */
const { chromium } = require('playwright');
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({ headless: true,
    ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
      ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
  });
  const base = process.env.BASE_URL || 'http://127.0.0.1:8765';
  try {
    const context = await browser.newContext({ reducedMotion: 'reduce', viewport: { width: 1440, height: 1000 } });
    const feed = Array.from({ length: 30 }, (_, i) => JSON.stringify({
      indicator: `192.0.2.${i + 1}`, type: 'ipv4', score: 90, confidence: 'high',
      source: 'fixture-a,fixture-b', tags: 'fixture-shared', last_seen: new Date().toISOString(),
    })).join('\n');
    await context.route('**/snapshot.json*', (route) => route.fulfill({ status: 404, body: 'Legacy fixture' }));
    await context.route('**/iocs/dashboard.jsonl', (route) => route.fulfill({ contentType: 'application/x-ndjson', body: feed }));
    const sha = 'a'.repeat(64);
    const md5 = 'b'.repeat(32);
    await context.route('**/collections/observable-evidence.json', route => route.fulfill({ json: {
      labels: { 'domain:example.org': ['Example', 'ThreatFox'],
        'domain:example.net': ['ExamplePlus', 'ThreatFox'] },
    } }));
    await context.route('**/collections/ioc-correlations.json', route => route.fulfill({ json: {
      hash_audit: { links: [{ sha256: sha, type: 'md5', indicator: md5, groups: ['Fixture group'],
        malware_label: { name: 'Example', source: 'MalwareBazaar', checked_at: '2026-10-01T00:00:00Z' }, basis: 'MalwareBazaar same-file hashes' }] },
      delivery: [{ url: 'https://example.org/Case', sha256: sha }],
    } }));
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', (error) => errors.push(error.message));
    await page.goto(base, { waitUntil: 'networkidle' });
    const rows = page.locator('[data-preview-body] > tr:not(.preview-detail-row)');
    assert.equal(await rows.count(), 12);
    const firstActions = rows.first().locator('.preview-row-actions');
    assert.equal(await firstActions.locator(':scope > button').count(), 1);
    assert.equal(await firstActions.locator('[data-row-actions-menu]').count(), 1);
    await firstActions.locator('.row-actions-toggle').click();
    assert.equal(await firstActions.locator('.row-actions-menu-items button').count(), 3);
    await page.keyboard.press('Escape');
    assert.equal(await firstActions.locator('[data-row-actions-menu]').getAttribute('open'), null);
    await firstActions.getByRole('button', { name: /details/i }).click();
    assert.equal(await page.locator('.preview-detail-row').first().isVisible(), true);
    assert.equal(await firstActions.locator('[data-row-actions-menu]').getAttribute('open'), null);
    assert.equal(await page.locator('[data-tool-disclosure][open]').count(), 0);
    // Native summary controls must work with the keyboard.
    const exports = page.locator('details').filter({ has: page.locator('#exports') });
    const summary = exports.locator(':scope > summary');
    await summary.focus();
    await page.keyboard.press('Enter');
    assert.equal(await exports.getAttribute('open'), '');
    await page.keyboard.press('Enter');
    assert.equal(await exports.getAttribute('open'), null);
    await page.locator('.nav-links a[href="#exports"]').click();
    await page.waitForFunction(() => document.getElementById('exports').closest('details').open);
    await exports.evaluate((element) => { element.open = false; });
    await page.locator('.nav-links a[href="#exports"]').click();
    await page.waitForFunction(() => document.getElementById('exports').closest('details').open);
    // Existing direct links must reveal ancestors on initial navigation.
    for (const id of ['sources', 'tags', 'indicator-types', 'campaign-graph']) {
      await page.goto(`${base}/#${id}`, { waitUntil: 'networkidle' });
      assert.equal(await page.locator(`#${id}`).evaluate((element) => element.closest('details').open), true);
    }
    await page.locator('[data-link-mode=groups]').click();
    const trace = page.locator('[data-link-path]');
    await page.locator('[data-link-query]').fill('https://example.org/Case');
    await trace.getByText('Fixture group', { exact: false }).first().waitFor();
    assert.match(await trace.innerText(), /URLhaus/);
    assert.match(await trace.innerText(), /Same file/);
    assert.match(await trace.innerText(), /Malware label from MalwareBazaar · 2026-10-01/);
    await trace.getByText('Example · Find related items').click();
    assert.equal(await page.locator('[data-link-count]').innerText(), '1 of 4');
    await page.locator('[data-link-mode=reports]').click();
    const pair = page.locator('.report-steps');
    await pair.waitFor();
    await page.locator('[data-pair-next]').click();
    const pairText = await pair.innerText();
    await page.locator('[data-campaign-style]').selectOption('lanes');
    assert.equal(await pair.innerText(), pairText);
    assert.ok(await page.locator('.campaign-edge.is-connected').count() >= 2);
    const downloaded = page.waitForEvent('download');
    await page.locator('[data-campaign-export]').click();
    const data = JSON.parse(require('node:fs').readFileSync(await (await downloaded).path(), 'utf8'));
    assert.equal(data.scope, 'highlighted-connection');
    assert.equal(data.edges.length, await page.locator('.campaign-edge.is-connected').count());
    await page.locator('[data-campaign-reset]').click();
    await page.locator('[data-campaign-style]').selectOption('orbit');
    await page.locator('[data-graph-node]').first().click();
    assert.equal(await page.locator('[data-graph-node][aria-pressed="true"]').count(), 1);
    await page.locator('[data-campaign-graph]').click({ position: { x: 4, y: 4 } });
    assert.equal(await page.locator('[data-graph-node][aria-pressed="true"]').count(), 0);
    assert.equal(await page.locator('.campaign-edge.is-dimmed').count(), 0);
    await page.locator('[data-graph-node]').first().click();
    assert.equal(await page.locator('[data-graph-node][aria-pressed="true"]').count(), 1);
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('[data-graph-node][aria-pressed="true"]').count(), 0);
    // Malformed fragments cannot break bootstrap or expose a selector error.
    await page.goto(`${base}/#%E0%A4%A`, { waitUntil: 'networkidle' });
    assert.equal(await rows.count(), 12);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(base, { waitUntil: 'networkidle' });
    assert.equal(await rows.count(), 6);
    assert.equal(await page.locator('[data-preview-limit]').inputValue(), '6');
    await page.locator('[data-feed-next]').click();
    assert.match(await page.locator('[data-preview-status]').innerText(), /7–12 of 30/);
    await page.reload({ waitUntil: 'networkidle' });
    assert.match(await page.locator('[data-preview-status]').innerText(), /7–12 of 30/);
    await page.locator('[data-feed-options] > summary').click();
    await page.locator('[data-preview-limit]').selectOption('12');
    assert.match(await page.locator('[data-preview-status]').innerText(), /1–12 of 30/);
    await page.reload({ waitUntil: 'networkidle' });
    assert.equal(await rows.count(), 12);
    await page.locator('[data-feed-options] > summary').click();
    await page.locator('[data-preview-limit]').selectOption('6');
    await page.reload({ waitUntil: 'networkidle' });
    assert.equal(await rows.count(), 6);
    const menu = page.locator('.section-toggle');
    for (const width of [320, 390, 768, 900, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      assert.equal(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth), false, `Page overflow at ${width}px`);
      if (width <= 760) {
        const row = rows.first();
        assert.ok(await row.locator('[data-title="Sources"]').isVisible());
        assert.ok(await row.evaluate(el => el.scrollWidth <= el.clientWidth), 'Feed row overflow');
        assert.equal(await row.locator('td').nth(4).evaluate(el => getComputedStyle(el).whiteSpace), 'normal');
      }
      const compact = width <= 992;
      await menu.waitFor({ state: compact ? 'visible' : 'hidden' });
      if (compact) await menu.click();
      const links = page.locator('.nav-links a');
      for (const link of await links.all()) {
        const rect = await link.boundingBox();
        assert.ok(rect && rect.height >= 44, 'Navigation touch target too short');
        assert.ok(rect.x >= 0 && rect.x + rect.width <= width, 'Navigation clipped');
        // A bounding box alone cannot detect clipping by a sticky ancestor.
        assert.ok(await link.evaluate((el) => {
          const r = el.getBoundingClientRect();
          return el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2));
        }), 'Navigation link is covered');
      }
      if (compact) {
        await page.keyboard.press('Escape');
        assert.equal(await menu.getAttribute('aria-expanded'), 'false');
        await menu.click();
        await links.filter({ hasText: 'Vulnerabilities' }).click();
        await page.waitForFunction(() => {
          const top = document.querySelector('#vulnerabilities').getBoundingClientRect().top;
          const bottom = document.querySelector('.top-nav').getBoundingClientRect().bottom;
          return top >= bottom && top < bottom + 32;
        });
        assert.equal(await menu.getAttribute('aria-expanded'), 'false');
      }
    }
    await page.locator('.nav-links a[href="#today"]').click();
    await page.waitForFunction(() => document.querySelector('.nav-links a[href="#today"]')?.getAttribute('aria-current') === 'location');
    await page.locator('.nav-links a[href="#vulnerabilities"]').click();
    await page.waitForFunction(() => document.querySelector('.nav-links a[href="#vulnerabilities"]')?.getAttribute('aria-current') === 'location');
    assert.deepEqual(errors, []);
    // Downloads remain available if dashboard JavaScript fails or is disabled.
    const noJs = await browser.newPage({ javaScriptEnabled: false });
    await noJs.setViewportSize({ width: 390, height: 844 });
    await noJs.goto(base);
    assert.equal(await noJs.locator('.section-toggle').isVisible(), false);
    assert.equal(await noJs.locator('.nav-links a[href="#today"]').isVisible(), true);
    const downloadSummary = noJs.locator('.tool-disclosure > summary').filter({ hasText: 'Downloads & integrations' });
    await downloadSummary.click();
    assert.equal(await noJs.locator('#exports a').first().isVisible(), true);
    console.log('PASS: keyboard disclosures, bookmarks, repeated anchors, graph selection, compact/shared rows, mobile navigation, and no-JS downloads.');
  } finally { await browser.close(); }
})().catch((error) => { console.error(error); process.exitCode = 1; });
