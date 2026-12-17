/* Serve public/ locally and run with Playwright. No provider requests. */
const { chromium } = require('playwright');
const assert = require('node:assert/strict');

(async () => {
  const browser = await chromium.launch({
    ...(process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH
      ? { executablePath: process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH } : {}),
  });
  try {
    const page = await browser.newPage({ reducedMotion: 'reduce', viewport: { width: 390, height: 844 } });
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    const fixture = {
      schema_version: 1, generated_at: new Date().toISOString(),
      groups: [{ name: 'Example', ttps: ['T1486'] }, { name: 'Other', ttps: [] }],
      cves: [{ cve_id: 'CVE-2025-1234', groups: ['Other'] }],
      iocs: Array.from({ length: 25 }, (_, i) => ({
        type: 'ipv4', indicator: '192.0.2.' + (i + 1), groups: i === 0 ? ['Example', 'Other'] : ['Example'], in_swiftioc: false,
      })),
    };
    await page.route('**/snapshot.json*', route => route.fulfill({ status: 404, body: 'Legacy fixture' }));
    await page.route('**/group_evidence.json', route => route.fulfill({ json: fixture }));
    const base = (process.env.BASE_URL || 'http://127.0.0.1:8765') + '/groups.html';
    const view = name => page.locator('[data-view="' + name + '"]');
    await page.goto(base);
    await page.locator('.group-directory-row').first().waitFor();
    assert.ok(await page.locator('.publication-status').isVisible());
    await page.locator('[data-directory-search]').fill('Example');
    await page.locator('.group-directory-row h3 button').click();
    await view('graph').click();
    assert.equal(await page.locator('[data-map-kind]').inputValue(), 'iocs');
    assert.ok(await page.locator('[data-map-workspace]').isVisible());
    const network = page.locator('[data-map-switch]');
    const choice = page.locator('[data-map-evidence]');
    const first = await choice.inputValue();
    assert.equal(await network.getAttribute('aria-expanded'), 'false');
    await page.locator('[data-map-next]').click();
    assert.notEqual(await choice.inputValue(), first);
    await page.locator('[data-map-prev]').click();
    await page.locator('.map-peer').first().click();
    assert.equal(await choice.inputValue(), first);
    assert.equal(await page.locator('[data-active-group] h2').innerText(), 'Other');
    await network.click();
    await page.locator('[data-map-canvas] canvas').first().waitFor();
    await page.locator('[data-map-layout]').selectOption('orbit');
    for (const action of ['zoom-in', 'zoom-out', 'fit']) await page.locator('[data-map-' + action + ']').click();
    await network.click();
    assert.equal(await choice.inputValue(), first);
    await page.locator('[data-clear-group]').click();
    assert.equal(await page.locator('[data-directory-search]').inputValue(), '');
    assert.equal(await page.locator('.group-directory-row').count(), 2);
    await view('iocs').click();
    await page.locator('[data-next]').click();
    assert.match(await page.locator('[data-record-status]').innerText(), /21–25 of 25/);
    assert.ok(await page.locator('[data-record-status]').evaluate(el => {
      const top = el.getBoundingClientRect().top;
      return top >= document.querySelector('.top-nav').getBoundingClientRect().bottom && top < innerHeight;
    }));
    await page.goBack();
    await page.locator('[data-record-status]').filter({ hasText: '1–20 of 25' }).waitFor();
    await page.locator('[data-record-search]').fill('no-match');
    assert.equal(await page.locator('[data-page-label]').innerText(), 'No results');
    await page.goto(base + '#group=Example&view=graph&mapKind=cves');
    await page.locator('.group-map-empty').waitFor();
    await page.route('**/cytoscape.min.js*', route => route.abort());
    await page.reload();
    await page.locator('[data-map-kind]').selectOption('iocs');
    await network.click();
    await page.locator('.map-node').first().waitFor();
    assert.ok(await page.locator('[data-map-toolbar]').isHidden());
    for (const width of [320, 390, 768, 1280]) {
      await page.setViewportSize({ width, height: 844 });
      for (const name of ['overview', 'changes', 'iocs', 'cves', 'ttps', 'graph']) {
        await view(name).click();
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), name + ' overflow at ' + width);
      }
    }
    assert.deepEqual(errors, []);
    console.log('PASS: Groups navigation, paging, directory reset, map selection, fallback and responsive widths.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
