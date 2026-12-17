/* Pin published data to one integrity-checked generation for this tab. */
(() => {
  'use strict';
  const nativeFetch = window.fetch.bind(window);
  const base = document.currentScript?.src ? new URL('../', document.currentScript.src) : new URL('./', document.baseURI);
  const dataFiles = /^(?:iocs\/|collections\/|detections\/|misp\/|diagnostics\/(?:run\.json|collection-attempt\.json|ransomware-provider\.json|history\.json)|(?:group_evidence|ransomware_context|cve_signals|attack_guidance|badge)\.json$|feed\.xml$)/;
  const hash = async (bytes) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)),
    (n) => n.toString(16).padStart(2, '0')).join('');
  let pinned;
  const ready = (async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const response = await nativeFetch(new URL('snapshot.json', base), { cache: 'no-store', signal: controller.signal });
      if (response.status === 404) return null; // Older/local deployments.
      if (!response.ok) throw new Error('Publication manifest unavailable; reload to retry.');
      const pointer = await response.json();
      if (!/^[a-f0-9]{64}$/.test(pointer.generation)
        || pointer.manifest !== `snapshots/${pointer.generation}/manifest.json`) throw new Error('Invalid publication manifest.');
      const manifestResponse = await nativeFetch(new URL(pointer.manifest, base), { cache: 'no-cache', signal: controller.signal });
      if (!manifestResponse.ok) throw new Error('Pinned publication unavailable; reload to update.');
      const bytes = await manifestResponse.arrayBuffer();
      if (await hash(bytes) !== pointer.generation) throw new Error('Publication manifest integrity check failed.');
      const manifest = JSON.parse(new TextDecoder().decode(bytes));
      if (manifest.schema_version !== 1 || !manifest.files || typeof manifest.files !== 'object'
        || Array.isArray(manifest.files) || !manifest.components || typeof manifest.components !== 'object') throw new Error('Invalid publication contents.');
      pinned = { ...pointer, generated_at: manifest.generated_at, components: manifest.components, files: manifest.files };
      return pinned;
    } finally { clearTimeout(timer); }
  })();
  const withAbort = (promise, signal) => {
    if (!signal) return promise;
    if (signal.aborted) return Promise.reject(signal.reason);
    return new Promise((resolve, reject) => {
      const abort = () => reject(signal.reason);
      signal.addEventListener('abort', abort, { once: true });
      promise.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
    });
  };
  // Only same-origin published data reads are pinned; APIs and static assets
  // keep the browser's original fetch behavior.
  window.fetch = async (input, options) => {
    const url = new URL(input instanceof Request ? input.url : input, document.baseURI);
    const method = String(options?.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
    const name = url.pathname.startsWith(base.pathname) ? url.pathname.slice(base.pathname.length) : '';
    if (url.origin !== base.origin || method !== 'GET' || !dataFiles.test(name)) return nativeFetch(input, options);
    const signal = options?.signal || (input instanceof Request ? input.signal : null);
    const snapshot = await withAbort(ready, signal);
    if (!snapshot) return nativeFetch(input, options);
    const entry = snapshot.files[name];
    if (!entry) return new Response('Not in this publication generation', { status: 404 });
    const target = new URL(`snapshots/${snapshot.generation}/${name}`, base);
    const response = await nativeFetch(input instanceof Request ? new Request(target, input) : target, options);
    if (!response.ok) throw new Error('Pinned data unavailable; reload to update the publication.');
    const bytes = await response.arrayBuffer();
    const actual = await hash(bytes);
    if (signal?.aborted) throw signal.reason;
    if (actual !== entry.sha256 && actual !== entry.uncompressed_sha256) throw new Error('Published data integrity check failed.');
    return new Response(bytes, { status: response.status, statusText: response.statusText, headers: response.headers });
  };
  window.SwiftIOCSnapshot = { ready, get generation() { return pinned?.generation || null; } };
  const pinLink = (event) => {
    const anchor = event.target?.closest?.('a[href]');
    if (!anchor || !pinned) return;
    const url = new URL(anchor.href, document.baseURI);
    const name = url.pathname.startsWith(base.pathname) ? url.pathname.slice(base.pathname.length) : '';
    if (url.origin === base.origin && dataFiles.test(name) && pinned.files[name]) {
      anchor.href = new URL(`snapshots/${pinned.generation}/${name}`, base).href;
    }
  };
  document.addEventListener('click', pinLink, true);
  document.addEventListener('auxclick', pinLink, true);
  document.addEventListener('contextmenu', pinLink, true);
  // Catch once for an accessible status; data fetches still fail closed.
  ready.catch(() => {});
  document.addEventListener('DOMContentLoaded', async () => {
    const bar = document.createElement('p');
    bar.className = 'publication-status';
    bar.setAttribute('role', 'status');
    const anchor = document.querySelector('[data-publication-slot]') || document.querySelector('main') || document.body;
    const disclosure = anchor.closest?.('details');
    anchor.prepend(bar);
    try {
      const snapshot = await ready;
      if (!snapshot) {
        if (disclosure) disclosure.open = true;
        bar.textContent = 'Local/legacy publication · version manifest unavailable';
        return;
      }
      const date = (value) => typeof value === 'string' && Number.isFinite(Date.parse(value)) ? new Date(value).toLocaleString() : 'unavailable';
      const current = (value, hours) => typeof value === 'string' && Number.isFinite(Date.parse(value))
        && Date.parse(value) >= 0 && Date.parse(value) <= Date.now() && Date.now() - Date.parse(value) <= hours * 3600000;
      const groupDate = snapshot.components.ransomware_groups;
      const feedCurrent = current(snapshot.generated_at, 24);
      const groupCurrent = current(groupDate, 48);
      if (disclosure && (!feedCurrent || !groupCurrent)) disclosure.open = true;
      bar.classList.toggle('is-degraded', !feedCurrent || !groupCurrent);
      bar.textContent = `Feed: ${date(snapshot.generated_at)}${feedCurrent ? '' : ' · Delayed or invalid date'} · Ransomware evidence: ${date(groupDate)}${groupCurrent ? '' : ' · Delayed or invalid date'} · Publication ${snapshot.generation.slice(0, 8)}.`;
      const reload = document.createElement('button');
      reload.type = 'button'; reload.className = 'button ghost'; reload.textContent = 'Load latest publication';
      reload.addEventListener('click', () => location.reload());
      bar.append(' ', reload);
      const response = await window.fetch(new URL('diagnostics/ransomware-provider.json', base));
      if (response.ok) {
        const state = await response.json();
        if (state.retry_at && Date.parse(state.retry_at) > Date.now()) {
          if (disclosure) disclosure.open = true;
          bar.append(` Provider retry after ${date(state.retry_at)}.`);
        }
      }
    } catch (error) {
      if (disclosure) disclosure.open = true;
      bar.classList.add('is-degraded');
      bar.textContent = error.message || 'Publication unavailable. Reload to retry.';
    }
  });
})();
