(() => {
  'use strict';
  const root = document.querySelector('[data-archive-root]');
  if (!root) return;
  const form = root.querySelector('[data-archive-form]');
  const input = root.querySelector('[data-archive-query]');
  const status = root.querySelector('[data-archive-status]');
  const results = root.querySelector('[data-archive-results]');
  let rowsPromise;
  let searched = false;
  let requestVersion = 0;
  fetch('iocs/archive-manifest.json', { cache: 'no-cache' })
    .then((response) => response.ok ? response.json() : null)
    .then((manifest) => {
      if (searched) return;
      status.textContent = manifest
        ? `${Number(manifest.count || 0).toLocaleString()} additional observations available for on-demand exact lookup.`
        : 'The archive becomes available after the next successful collection.';
    })
    .catch(() => { if (!searched) status.textContent = 'Archive availability could not be checked. Try searching when online.'; });
  const clean = (value) => {
    const refanged = String(value || '').trim().replaceAll('[.]', '.')
      .replace(/^hxxps:/i, 'https:').replace(/^hxxp:/i, 'http:');
    // URL path/query case is significant; domains, hashes and CVE IDs are not.
    return /^https?:\/\//i.test(refanged)
      ? refanged.replace(/^(https?:\/\/)([^/?#]*)(.*)$/i, (_, scheme, authority, tail) => {
        const at = authority.lastIndexOf('@');
        return scheme.toLowerCase() + authority.slice(0, at + 1) + authority.slice(at + 1).toLowerCase() + tail;
      }) : refanged.toLowerCase();
  };
  async function load() {
    const [manifestResponse, archiveResponse] = await Promise.all([
      fetch('iocs/archive-manifest.json', { cache: 'no-cache' }),
      fetch('iocs/archive.jsonl.gz', { cache: 'no-cache' }),
    ]);
    if (!manifestResponse.ok || !archiveResponse.ok) throw new Error('Archive unavailable. Try the download link.');
    const manifest = await manifestResponse.json();
    const bytes = new Uint8Array(await archiveResponse.arrayBuffer());
    const zipped = bytes[0] === 0x1f && bytes[1] === 0x8b;
    if (zipped && !('DecompressionStream' in window)) throw new Error('This browser cannot open the compressed archive. Use the download link.');
    const text = zipped
      ? await new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).text()
      : new TextDecoder().decode(bytes);
    return { manifest, rows: text.split('\n').filter(Boolean).map((line) => JSON.parse(line)) };
  }
  window.SwiftIOCArchive = {
    async lookup(value) {
      rowsPromise ||= load().catch((error) => { rowsPromise = null; throw error; });
      const { manifest, rows } = await rowsPromise;
      return { manifest, matches: rows.filter((row) => clean(row.indicator) === clean(value)) };
    },
  };
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    searched = true;
    const version = ++requestVersion;
    const query = clean(input.value);
    results.replaceChildren();
    if (query.length < 3) { status.textContent = 'Enter at least three characters.'; return; }
    status.textContent = 'Searching the collected-but-not-retained index…';
    try {
      rowsPromise ||= load().catch((error) => { rowsPromise = null; throw error; });
      const { manifest, rows } = await rowsPromise;
      if (version !== requestVersion) return;
      const matches = rows.filter((row) => clean(row.indicator) === query);
      status.textContent = `${matches.length} exact match${matches.length === 1 ? '' : 'es'} among ${Number(manifest.count || rows.length).toLocaleString()} archived observations. No match here does not mean safe or absent from the main feed.`;
      for (const row of matches.slice(0, 20)) {
        const card = document.createElement('p');
        const value = document.createElement('code'); value.textContent = row.indicator;
        const context = document.createElement('small');
        context.textContent = ` ${row.type} · ${row.source} · score ${row.score} · last seen ${row.last_seen} · collected, not retained`;
        card.append(value, context); results.appendChild(card);
      }
      if (matches.length > 20) status.textContent += ' Showing the first 20.';
    } catch (error) {
      if (version === requestVersion) status.textContent = error.message || 'Archive lookup failed.';
    }
  });
})();
