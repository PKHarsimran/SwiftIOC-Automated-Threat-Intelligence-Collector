(function () {
  'use strict';

  const dashboardCore = window.SwiftIOCCore || null;

  /* ==========================================================================
   *  CONFIG & CONSTANTS
   * ========================================================================= */

  const resolveIocUrl = (path) => {
    const base = document.body?.dataset.iocRoot || './';
    return new URL(path, new URL(base, window.location.href)).toString();
  };

  const DEFAULT_PREVIEW_LIMIT = 12;
  const PREVIEW_LOOKAHEAD_MULTIPLIER = 12;
  const PREVIEW_CACHE_LIMIT = Math.max(
    DEFAULT_PREVIEW_LIMIT * PREVIEW_LOOKAHEAD_MULTIPLIER,
    240
  );

  // Compact, strongest-first feed produced specifically for the dashboard
  // (~100 KB). The full latest.jsonl runs to many MB, so it is only a
  // fallback for deployments that predate dashboard.jsonl.
  const DASHBOARD_FEED_URL = resolveIocUrl('iocs/dashboard.jsonl');
  const INDICATORS_JSONL_URL = resolveIocUrl('iocs/latest.jsonl');
  const INDICATORS_JSON_FALLBACK_URL = resolveIocUrl('iocs/latest.json');
  // Tiny JSON of full-feed aggregates (totals, score bands, per-source/type/
  // tag counts) written by the collector each run.
  const RUN_DIAG_URL = resolveIocUrl('diagnostics/run.json');
  // Rolling per-run history (capped) for the trend sparkline.
  const HISTORY_URL = resolveIocUrl('diagnostics/history.json');
  // Per-indicator historical summary (first-publicly-seen, peak score, run
  // count) built from git history by scripts/build_history_index.py. Optional.
  const HISTORY_SUMMARY_URL = resolveIocUrl('history_summary.json');
  const DETECTION_MANIFEST_URL = resolveIocUrl('detections/manifest.json');

  const DATASET_STORAGE_KEY = 'swiftioc-dashboard-cache-v2';
  const DATASET_CACHE_TTL = 5 * 60 * 1000; // 5 minutes

  const numberFormatter = new Intl.NumberFormat('en-US');
  const formatNumber = (value) => numberFormatter.format(value ?? 0);
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)');
  const metricAnimationFrames = new WeakMap();

  const relativeTimeFormatter =
    typeof Intl !== 'undefined' &&
    typeof Intl.RelativeTimeFormat === 'function'
      ? new Intl.RelativeTimeFormat('en', { numeric: 'auto' })
      : null;

  const dateTimeFormatter =
    typeof Intl !== 'undefined' && typeof Intl.DateTimeFormat === 'function'
      ? new Intl.DateTimeFormat('en-CA', {
          dateStyle: 'medium',
          timeStyle: 'short',
        })
      : null;

  const dateFormatter =
    typeof Intl !== 'undefined' && typeof Intl.DateTimeFormat === 'function'
      ? new Intl.DateTimeFormat('en-CA', {
          dateStyle: 'medium',
        })
      : null;

  const timeFormatter =
    typeof Intl !== 'undefined' && typeof Intl.DateTimeFormat === 'function'
      ? new Intl.DateTimeFormat('en-CA', {
          timeStyle: 'short',
        })
      : null;

  /* ==========================================================================
   *  DOM HELPERS
   * ========================================================================= */

  const qs = (selector, root = document) => root.querySelector(selector);
  const qsa = (selector, root = document) =>
    Array.from(root.querySelectorAll(selector));

  document.addEventListener('click', (event) => {
    if (event.target.closest?.('[data-row-actions-menu]')) return;
    qsa('[data-row-actions-menu][open]').forEach((menu) => { menu.open = false; });
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    const openMenus = qsa('[data-row-actions-menu][open]');
    if (!openMenus.length) return;
    openMenus.forEach((menu) => { menu.open = false; });
    openMenus[0].querySelector('summary')?.focus();
  });

  const setText = (el, value) => {
    if (!el) return;
    el.textContent = value ?? '';
  };

  const setMetricText = (el, value) => {
    const text = String(value ?? '');
    if (
      !el?.classList.contains('metric-value') ||
      reducedMotion?.matches ||
      !/^[\d,]+$/.test(text)
    ) {
      setText(el, value);
      return;
    }
    const target = Number(text.replace(/,/g, ''));
    const rendered = normaliseString(el.textContent).replace(/,/g, '');
    const current = /^\d+$/.test(rendered) ? Number(rendered) : 0;
    const previousFrame = metricAnimationFrames.get(el);
    if (previousFrame) window.cancelAnimationFrame(previousFrame);
    if (!Number.isFinite(target) || current === target) {
      setText(el, value);
      return;
    }
    const started = performance.now();
    const tick = (now) => {
      const progress = Math.min(1, (now - started) / 720);
      const eased = 1 - Math.pow(1 - progress, 3);
      setText(el, formatNumber(Math.round(current + (target - current) * eased)));
      if (progress < 1) {
        metricAnimationFrames.set(el, window.requestAnimationFrame(tick));
      } else {
        metricAnimationFrames.delete(el);
      }
    };
    metricAnimationFrames.set(el, window.requestAnimationFrame(tick));
  };

  const setStatText = (name, value) => {
    qsa(`[data-stat="${name}"]`).forEach((el) => {
      setMetricText(el, value);
    });
  };

  const normaliseString = (value) => {
    if (value == null) return '';
    if (typeof value === 'string') return value.trim();
    return String(value).trim();
  };

  const normaliseLower = (value) => normaliseString(value).toLowerCase();

  // Undo defang_min() from the collector (hxxp[s]:// -> http[s]://, [.] -> .)
  // so a user can paste either a defanged or a raw indicator into search.
  const refang = dashboardCore?.refang || ((value) =>
    normaliseString(value)
      .replace(/hxxps:\/\//gi, 'https://')
      .replace(/hxxp:\/\//gi, 'http://')
      .replace(/\[\.\]/g, '.'));

  const copySplQuery = async (row) => {
    if (!dashboardCore?.buildSplQuery) {
      showToast('SPL query builder is unavailable.', 'error');
      return;
    }
    let previous = '*';
    try {
      previous = window.localStorage?.getItem('swiftioc-spl-index') || '*';
    } catch (error) {
      // Reading storage can also fail in privacy mode.
    }
    const chosen = window.prompt(
      'Splunk index (use * for every index, a wildcard such as security_*, or a comma-separated list):',
      previous
    );
    if (chosen === null) return;
    const index = normaliseString(chosen) || '*';
    try {
      window.localStorage?.setItem('swiftioc-spl-index', index);
    } catch (error) {
      // Storage can be unavailable in privacy mode; copying still works.
    }
    const query = dashboardCore.buildSplQuery(row, index);
    if (!query) {
      showToast('Enter *, wildcard index names, or a comma-separated index list.', 'error');
      return;
    }
    await copyOrPrompt(query, 'Smart SPL query copied.', 'Copy this SPL query:');
  };

  const coalesceString = (...values) => {
    for (const v of values) {
      const s = normaliseString(v);
      if (s) return s;
    }
    return '';
  };

  const uniqueStrings = (values) => {
    const seen = new Set();
    const result = [];
    for (const value of values || []) {
      const s = normaliseString(value);
      if (!s) continue;
      const key = s.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      result.push(s);
    }
    return result;
  };

  const clamp = (value, min, max) =>
    Math.min(max, Math.max(min, value));

  const showToast = (message) => {
    const toast = qs('[data-toast]');
    if (!toast) return;
    toast.textContent = message;
    toast.hidden = false;
    window.clearTimeout(showToast.timer);
    showToast.timer = window.setTimeout(() => {
      toast.hidden = true;
    }, 2400);
  };

  const copyToClipboard = async (value) => {
    const text = normaliseString(value);
    if (!text) return false;
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.setAttribute('readonly', '');
    textarea.style.position = 'fixed';
    textarea.style.left = '-9999px';
    document.body.appendChild(textarea);
    textarea.select();
    const success = document.execCommand('copy');
    textarea.remove();
    return success;
  };

  // Clipboard access can fail silently in real browsers, not just this test
  // harness — a background/unfocused tab, a corporate permission policy, or
  // older Firefox without the async Clipboard API all reject or no-op the
  // copy. Falling back to window.prompt() (pre-filled + auto-selected) means
  // "Share view"/"Copy" never dead-ends the user with nothing to act on.
  const copyOrPrompt = async (text, successMessage, promptLabel) => {
    let copied = false;
    try {
      copied = await copyToClipboard(text);
    } catch (error) {
      copied = false;
    }
    if (copied) {
      showToast(successMessage);
    } else {
      window.prompt(promptLabel, text);
    }
  };

  const safeHttpUrl = (value) => {
    const text = normaliseString(value);
    if (!text) return null;
    try {
      const url = new URL(text);
      return ['http:', 'https:'].includes(url.protocol) ? url.toString() : null;
    } catch (error) {
      return null;
    }
  };

  const downloadJson = (row) => {
    const payload = row?.raw && typeof row.raw === 'object' ? row.raw : row;
    const blob = new Blob([JSON.stringify(payload, null, 2) + '\n'], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    const safeType = normaliseLower(row?.type).replace(/[^a-z0-9_-]+/g, '-') || 'ioc';
    anchor.href = url;
    anchor.download = 'swiftioc-' + safeType + '.json';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  };

  const downloadCsv = (rows) => {
    if (!dashboardCore?.rowsToCsv || !rows.length) return false;
    const blob = new Blob([dashboardCore.rowsToCsv(rows)], {
      type: 'text/csv;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'swiftioc-matching-indicators.csv';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    return true;
  };

  const downloadJsonCollection = (rows) => {
    if (!rows.length) return false;
    const blob = new Blob([JSON.stringify(rows, null, 2) + '\n'], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'swiftioc-investigation-workspace.json';
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    return true;
  };

  const downloadDetection = (content, filename, mediaType) => {
    if (!content) return false;
    const blob = new Blob([content], { type: `${mediaType};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
    return true;
  };

  const INVESTIGATION_STORAGE_KEY = 'swiftioc-investigation-workspace-v1';
  const INVESTIGATION_LIMIT = 50;
  const investigationListeners = new Set();
  const investigationKey = (row) => {
    if (dashboardCore) return dashboardCore.investigationKey(row);
    const type = normaliseLower(row?.type) || 'unknown';
    const rawIndicator = normaliseString(row?.indicator);
    const indicator = type === 'url' ? rawIndicator : rawIndicator.toLowerCase();
    return rawIndicator ? `${type}\u0000${indicator}` : '';
  };
  const cleanInvestigationRows = (value) => dashboardCore?.normaliseInvestigationRows(
    value,
    INVESTIGATION_LIMIT
  ) || (Array.isArray(value) ? value.filter((row) => row?.indicator).slice(0, INVESTIGATION_LIMIT) : []);

  let investigationRows = [];
  let investigationStorageFailed = false;
  try {
    investigationRows = cleanInvestigationRows(
      JSON.parse(window.localStorage.getItem(INVESTIGATION_STORAGE_KEY) || '[]')
    );
  } catch (error) {
    investigationRows = [];
    investigationStorageFailed = true;
  }

  const notifyInvestigationListeners = () => {
    const snapshot = investigationRows.slice();
    investigationListeners.forEach((listener) => listener(snapshot));
  };

  const saveInvestigationRows = () => {
    try {
      window.localStorage.setItem(
        INVESTIGATION_STORAGE_KEY,
        JSON.stringify(investigationRows)
      );
      investigationStorageFailed = false;
    } catch (error) {
      investigationStorageFailed = true;
      console.warn('Investigation workspace could not be saved', error);
    }
    notifyInvestigationListeners();
  };

  let investigationUndoRows = null;

  const investigationWorkspace = {
    getRows: () => investigationRows.slice(),
    importRows: (value) => {
      const result = dashboardCore.mergeInvestigationImport(investigationRows, value);
      if (result.added) {
        investigationUndoRows = investigationRows.slice();
        investigationRows = result.rows;
        saveInvestigationRows();
      }
      return result;
    },
    canUndo: () => investigationUndoRows !== null,
    undo: () => {
      if (investigationUndoRows === null) return false;
      investigationRows = investigationUndoRows;
      investigationUndoRows = null;
      saveInvestigationRows();
      return true;
    },
    has: (row) => investigationRows.some(
      (candidate) => investigationKey(candidate) === investigationKey(row)
    ),
    add: (row) => {
      if (!row?.indicator || investigationWorkspace.has(row)) return false;
      if (investigationRows.length >= INVESTIGATION_LIMIT) {
        showToast(`The workspace holds up to ${INVESTIGATION_LIMIT} indicators.`);
        return false;
      }
      investigationUndoRows = investigationRows.slice();
      investigationRows = cleanInvestigationRows([...investigationRows, row]);
      saveInvestigationRows();
      return true;
    },
    remove: (row) => {
      const key = investigationKey(row);
      const next = investigationRows.filter(
        (candidate) => investigationKey(candidate) !== key
      );
      if (next.length === investigationRows.length) return false;
      investigationUndoRows = investigationRows.slice();
      investigationRows = next;
      saveInvestigationRows();
      return true;
    },
    toggle: (row) => investigationWorkspace.has(row)
      ? investigationWorkspace.remove(row)
      : investigationWorkspace.add(row),
    clear: () => {
      if (!investigationRows.length) return;
      investigationUndoRows = investigationRows.slice();
      investigationRows = [];
      saveInvestigationRows();
    },
    subscribe: (listener) => {
      investigationListeners.add(listener);
      return () => investigationListeners.delete(listener);
    },
  };

  const syncInvestigationButtons = () => {
    qsa('[data-investigation-toggle]').forEach((button) => {
      const row = button._investigationRow;
      if (!row) return;
      const selected = investigationWorkspace.has(row);
      button.setAttribute('aria-pressed', String(selected));
      button.textContent = selected ? 'Queued ✓' : 'Add to queue';
      button.title = selected
        ? 'Remove this indicator from the investigation queue'
        : 'Keep this indicator in the browser-local investigation queue';
    });
  };

  const makeInvestigationButton = (row) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'button ghost row-action queue-action';
    button.dataset.investigationToggle = '';
    button._investigationRow = row;
    button.addEventListener('click', () => {
      const wasSelected = investigationWorkspace.has(row);
      if (investigationWorkspace.toggle(row)) {
        showToast(wasSelected
          ? 'Removed from the investigation queue.'
          : 'Added to the investigation queue.');
      }
      syncInvestigationButtons();
    });
    const selected = investigationWorkspace.has(row);
    button.setAttribute('aria-pressed', String(selected));
    button.textContent = selected ? 'Queued ✓' : 'Add to queue';
    button.title = selected
      ? 'Remove this indicator from the investigation queue'
      : 'Keep this indicator in the browser-local investigation queue';
    return button;
  };

  const initialiseInvestigationWorkspace = () => {
    const root = qs('[data-investigation-root]');
    if (!root) return;
    const storageStatus = qs('[data-investigation-storage]', root);
    const retrySave = qs('[data-investigation-retry]', root);
    const importFile = qs('[data-investigation-import]');
    const importStatus = qs('[data-investigation-import-status]');
    importFile?.addEventListener('change', async () => {
      const file = importFile.files?.[0];
      if (!file) return;
      importFile.disabled = true;
      importStatus?.classList.remove('hunt-error');
      setText(importStatus, 'Reading queue export…');
      try {
        if (file.size > 500000) throw new Error('Choose a JSON export smaller than 500 KB. Nothing was imported.');
        let value;
        try { value = JSON.parse(await file.text()); }
        catch { throw new Error('The file could not be read as JSON. Nothing was imported.'); }
        const result = investigationWorkspace.importRows(value);
        setText(importStatus, `${result.added} indicators imported; ${result.duplicates} duplicates skipped. Existing queued evidence kept.${result.added ? ' Use Workspace to review them or Undo last change to revert.' : ''}${investigationStorageFailed ? ' Browser save failed: export before leaving or retry saving.' : ''}`);
      } catch (error) {
        importStatus?.classList.add('hunt-error');
        setText(importStatus, error.message);
      } finally {
        importFile.value = '';
        importFile.disabled = false;
      }
    });
    retrySave?.addEventListener('click', () => {
      saveInvestigationRows();
      if (!investigationStorageFailed) {
        (investigationRows.length ? qs('#investigation-heading', root) : qs('[data-lookup-input]'))?.focus({ preventScroll: true });
      }
    });
    const dock = qs('[data-workspace-dock]');
    const returnButton = qs('[data-workspace-return]');
    const undoButton = qs('[data-workspace-undo]');
    const openButton = qs('[data-workspace-open]');
    undoButton?.addEventListener('click', () => {
      if (!investigationWorkspace.undo()) return;
      (investigationWorkspace.getRows().length ? openButton : qs('[data-lookup-input]'))?.focus({ preventScroll: true });
      showToast('Previous investigation queue restored.');
    });
    let returnPosition = null;
    const scrollBehavior = () => matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth';
    qs('[data-workspace-open]')?.addEventListener('click', () => {
      const bounds = root.getBoundingClientRect();
      if (returnPosition == null && (bounds.top < 0 || bounds.top > innerHeight)) {
        returnPosition = window.scrollY;
        if (returnButton) returnButton.hidden = false;
      }
      qs('#investigation-heading', root)?.focus({ preventScroll: true });
      root.scrollIntoView({ behavior: scrollBehavior(), block: 'start' });
    });
    returnButton?.addEventListener('click', () => {
      if (returnPosition == null) return;
      window.scrollTo({ top: returnPosition, behavior: scrollBehavior() });
      qs('[data-workspace-open]')?.focus({ preventScroll: true });
      returnPosition = null;
      returnButton.hidden = true;
    });
    const list = qs('[data-investigation-list]', root);
    const count = qs('[data-investigation-count]', root);
    const copy = qs('[data-investigation-copy]', root);
    const csv = qs('[data-investigation-csv]', root);
    const json = qs('[data-investigation-json]', root);
    const sigma = qs('[data-investigation-sigma]', root);
    const suricata = qs('[data-investigation-suricata]', root);
    const clear = qs('[data-investigation-clear]', root);
    const splCode = qs('[data-investigation-spl-code]', root);
    const splStatus = qs('[data-investigation-spl-status]', root);
    const splCopy = qs('[data-investigation-spl-copy]', root);
    const splDownload = qs('[data-investigation-spl-download]', root);
    let currentSpl = '';
    splCopy?.addEventListener('click', () => {
      if (currentSpl) copyOrPrompt(currentSpl, 'Selected-IOC SPL copied.');
    });
    splDownload?.addEventListener('click', () => {
      if (currentSpl) downloadDetection(currentSpl, 'swiftioc-selected-iocs.spl', 'text/plain');
    });

    const indexInput = qs('[data-spl-index]', root);
    const timeInput = qs('[data-spl-time]', root);
    const fieldInputs = qsa('[data-spl-field]', root);
    const renderHunt = (rows) => {
      const cveCount = rows.filter((row) => normaliseLower(row.type) === 'cve').length;
      const cveGuide = qs('[data-cve-next-steps]', root);
      const splBuilder = qs('[data-investigation-spl-builder]', root);
      if (cveGuide) cveGuide.hidden = !cveCount;
      if (splBuilder) splBuilder.hidden = rows.length > 0 && cveCount === rows.length;
      setText(qs('[data-cve-queue-summary]', root), `${cveCount} queued CVE${cveCount === 1 ? '' : 's'} excluded from IOC SPL. A CVE identifier alone cannot tell you whether a system is affected.`);
      const hunt = dashboardCore.rowsToSpl(rows, {
        index: indexInput?.value,
        earliest: timeInput?.value,
        fields: Object.fromEntries(fieldInputs.map((input) => [input.dataset.splField, input.value])),
      });
      currentSpl = hunt.spl;
      setText(splCode, currentSpl || (hunt.error ? 'Correct the hunt settings to generate SPL.' : 'Add a supported observable to generate SPL.'));
      setText(splStatus, hunt.error || `${hunt.included} queued IOCs included. ${hunt.skipped.length} unsupported or invalid entries skipped${hunt.skipped.length ? ': ' + hunt.skipped.map((row) => `${row.type || 'unknown'} ${row.indicator || ''}`).join('; ') : ''}.${indexInput?.value === 'YOUR_INDEX' ? ' Replace YOUR_INDEX before running.' : ' Query updated for your settings.'}`);
      splStatus?.classList.toggle('hunt-error', !!hunt.error);
      if (splCopy) splCopy.disabled = !currentSpl;
      if (splDownload) splDownload.disabled = !currentSpl;
    };
    [indexInput, timeInput, ...fieldInputs].filter(Boolean).forEach((input) => input.addEventListener('input', () => renderHunt(investigationWorkspace.getRows())));
    qs('[data-spl-reset]', root)?.addEventListener('click', () => {
      if (indexInput) indexInput.value = 'YOUR_INDEX';
      if (timeInput) timeInput.value = '-24h';
      fieldInputs.forEach((input) => { input.value = input.dataset.splField; });
      renderHunt(investigationWorkspace.getRows());
    });
    const render = (rows) => {
      root.hidden = !rows.length && !investigationStorageFailed;
      setText(storageStatus, investigationStorageFailed
        ? 'Browser save failed. Changes are only in this tab; export the queue before leaving or retry saving. A previous saved queue may reappear after reload.'
        : `${rows.length} of ${INVESTIGATION_LIMIT} slots used · Saved in this browser.${rows.length === INVESTIGATION_LIMIT ? ' Queue full: remove an indicator before adding another.' : ''}`);
      storageStatus?.classList.toggle('hunt-error', investigationStorageFailed);
      if (retrySave) retrySave.hidden = !investigationStorageFailed;
      if (dock) dock.hidden = !rows.length && !investigationWorkspace.canUndo();
      if (openButton) openButton.hidden = !rows.length;
      if (undoButton) undoButton.hidden = !investigationWorkspace.canUndo();
      setText(qs('[data-workspace-dock-count]'), formatNumber(rows.length));
      if (!rows.length) {
        returnPosition = null;
        if (returnButton) returnButton.hidden = true;
      }
      renderHunt(rows);
      setText(count, formatNumber(rows.length));
      if (!list) return;
      list.innerHTML = '';
      rows.forEach((row, index) => {
        const item = document.createElement('li');
        const identity = document.createElement('div');
        identity.className = 'investigation-identity';
        const indicator = document.createElement('code');
        indicator.textContent = row.indicator;
        const meta = document.createElement('span');
        meta.textContent = [
          row.type || 'unknown',
          typeof row.score === 'number' ? `score ${row.score}` : row.confidence,
          primarySourceLabel(row),
        ].filter(Boolean).join(' · ');
        identity.append(indicator, meta);

        const remove = document.createElement('button');
        remove.type = 'button';
        remove.className = 'button ghost row-action';
        remove.textContent = 'Remove';
        remove.setAttribute('aria-label', `Remove ${row.indicator} from investigation queue`);
        remove.addEventListener('click', () => {
          investigationWorkspace.remove(row);
          const remaining = qsa('.row-action', list);
          (remaining[Math.min(index, remaining.length - 1)] || qs('[data-lookup-input]'))?.focus({ preventScroll: true });
          showToast('Removed from the investigation queue.');
        });
        const actions = document.createElement('div');
        actions.className = 'queue-row-actions';
        if (normaliseLower(row.type) === 'cve' && /^CVE-\d{4}-\d{4,}$/i.test(row.indicator)) {
          const review = document.createElement('button');
          review.type = 'button';
          review.className = 'button ghost';
          review.textContent = 'Review evidence';
          review.setAttribute('aria-label', `Review evidence for ${row.indicator}`);
          review.addEventListener('click', () => window.dispatchEvent(new CustomEvent('swiftioc:review-cve', { detail: { id: row.indicator } })));
          actions.appendChild(review);
        }
        actions.appendChild(remove);
        item.append(identity, actions);
        list.appendChild(item);
      });
      syncInvestigationButtons();
    };

    copy?.addEventListener('click', async () => {
      const rows = investigationWorkspace.getRows();
      await copyOrPrompt(
        rows.map((row) => row.indicator).join('\n'),
        `Copied ${formatNumber(rows.length)} queued indicators.`,
        'Copy these queued indicators:'
      );
    });
    csv?.addEventListener('click', () => {
      const rows = investigationWorkspace.getRows();
      if (downloadCsv(rows)) showToast(`Exported ${formatNumber(rows.length)} queued indicators.`);
    });
    json?.addEventListener('click', () => {
      const rows = investigationWorkspace.getRows();
      if (downloadJsonCollection(rows)) showToast(`Exported ${formatNumber(rows.length)} queued indicators.`);
    });
    sigma?.addEventListener('click', () => {
      const rows = investigationWorkspace.getRows();
      const content = dashboardCore?.rowsToSigma?.(rows) || '';
      if (downloadDetection(content, 'swiftioc-investigation.yml', 'application/yaml')) {
        showToast('Built Sigma detections from deployable IP and domain indicators.');
      } else {
        showToast('Sigma export needs at least one valid IP, CIDR, or domain.');
      }
    });
    suricata?.addEventListener('click', () => {
      const rows = investigationWorkspace.getRows();
      const deployable = dashboardCore?.detectionRows?.(rows) || [];
      const content = deployable.length ? dashboardCore?.rowsToSuricata?.(deployable) : '';
      if (downloadDetection(content, 'swiftioc-investigation.rules', 'text/plain')) {
        showToast('Built Suricata rules with stable local SIDs.');
      } else {
        showToast('Suricata export needs at least one valid IP, CIDR, or domain.');
      }
    });
    clear?.addEventListener('click', () => {
      investigationWorkspace.clear();
      qs('[data-lookup-input]')?.focus({ preventScroll: true });
      showToast('Investigation queue cleared.');
    });

    investigationWorkspace.subscribe(render);
    render(investigationWorkspace.getRows());
  };

  // Compact label for a possibly multi-source row: "feodo +2".
  const primarySourceLabel = (row) => {
    if (!row) return 'unknown';
    const list = Array.isArray(row.sourceList) ? row.sourceList : [];
    if (!list.length) return row.source || 'unknown';
    if (list.length === 1) return list[0];
    return `${list[0]} +${list.length - 1}`;
  };

  const parseTimestamp = (value) => {
    if (value == null) return null;

    if (typeof value === 'number') {
      const time =
        value > 1e12 && value < 1e13 ? Math.round(value / 1000) : value;
      const date = new Date(time * 1000);
      if (Number.isNaN(date.getTime())) return null;
      return {
        time,
        iso: date.toISOString(),
      };
    }

    const string = normaliseString(value);
    if (!string) return null;

    const numeric = Number(string);
    if (!Number.isNaN(numeric)) {
      return parseTimestamp(numeric);
    }

    // Try to parse ISO-ish strings
    const parsed = Date.parse(string);
    if (Number.isNaN(parsed)) return null;

    const time = Math.round(parsed / 1000);
    return {
      time,
      iso: new Date(time * 1000).toISOString(),
    };
  };

  const isoToParts = (isoString) => {
    if (!isoString || typeof isoString !== 'string') {
      return { date: null, time: null };
    }
    const [datePart, timePart] = isoString.split('T');
    const time = timePart ? timePart.slice(0, 8) : null;
    return { date: datePart || null, time };
  };

  const formatRelativeTimeFromNow = (timestamp) => {
    if (!relativeTimeFormatter || typeof timestamp !== 'number') {
      return null;
    }

    const now = Date.now();
    const diff = timestamp * 1000 - now;
    const absDiff = Math.abs(diff);

    const minute = 60 * 1000;
    const hour = 60 * minute;
    const day = 24 * hour;
    const week = 7 * day;
    const month = 30 * day;
    const year = 365 * day;

    const divisions = [
      { amount: 60, unit: 'second' },
      { amount: 60, unit: 'minute' },
      { amount: 24, unit: 'hour' },
      { amount: 7, unit: 'day' },
      { amount: 4.34524, unit: 'week' },
      { amount: 12, unit: 'month' },
      { amount: Infinity, unit: 'year' },
    ];

    let delta = Math.round(diff / 1000);
    for (const division of divisions) {
      if (Math.abs(delta) < division.amount || division.amount === Infinity) {
        return relativeTimeFormatter.format(delta, division.unit);
      }
      delta = Math.round(delta / division.amount);
    }
    return null;
  };

  const formatAbsoluteTimestamp = (timestamp) => {
    if (typeof timestamp !== 'number') return null;

    // Timestamps throughout the dashboard are normalised to seconds.
    // Ensure we convert to milliseconds for Date() to avoid 1970-era fallbacks
    // when recent epoch seconds are mistakenly treated as milliseconds.
    const millis = timestamp > 1e12 ? timestamp : timestamp * 1000;
    const date = new Date(millis);
    if (Number.isNaN(date.getTime())) return null;
    if (dateTimeFormatter) return dateTimeFormatter.format(date);
    return date.toISOString();
  };

  const formatTimestampForDisplay = (value) => {
    const parsed = parseTimestamp(value);
    if (!parsed) {
      const fallback = normaliseString(value);
      return fallback || '—';
    }
    const absolute = formatAbsoluteTimestamp(parsed.time);
    if (absolute) return absolute;
    const parts = isoToParts(parsed.iso);
    if (parts.date && parts.time) return `${parts.date} ${parts.time}`;
    if (parts.date) return parts.date;
    return parsed.iso;
  };

  const formatDateParts = (value) => {
    const parsed = parseTimestamp(value);
    if (!parsed) {
      return {
        date: '—',
        time: '—',
        relative: '—',
      };
    }

    const date = new Date(parsed.time * 1000);
    const dateLabel = dateFormatter
      ? dateFormatter.format(date)
      : isoToParts(parsed.iso).date ?? parsed.iso;
    const timeLabel = timeFormatter
      ? timeFormatter.format(date)
      : isoToParts(parsed.iso).time ?? '';

    const relativeLabel = formatRelativeTimeFromNow(parsed.time) ?? '—';

    return {
      date: dateLabel,
      time: timeLabel,
      relative: relativeLabel,
    };
  };

  const formatDatePartsFromSeconds = (seconds) => {
    if (typeof seconds !== 'number') return null;
    return formatDateParts(seconds * 1000);
  };

  const formatDateTimeLabel = (parts) => {
    if (!parts) return '—';
    const date = normaliseString(parts.date);
    const time = normaliseString(parts.time);
    if (date && time) return `${date} ${time}`;
    if (date) return date;
    if (time) return time;
    return '—';
  };

  /* ==========================================================================
   *  CONFIDENCE
   * ========================================================================= */

  const confidenceRankForValue = (value) => {
    if (value == null) return 0;

    if (typeof value === 'string') {
      const lower = value.toLowerCase().trim();
      if (!lower) return 0;
      if (['high', 'critical', 'very-high'].includes(lower)) return 3;
      if (['medium', 'moderate'].includes(lower)) return 2;
      if (['low', 'info', 'informational'].includes(lower)) return 1;

      const numeric = Number(lower.replace(/[^\d.]+/g, ''));
      if (!Number.isNaN(numeric)) {
        if (numeric >= 80) return 3;
        if (numeric >= 40) return 2;
        if (numeric > 0) return 1;
      }
      return 0;
    }

    if (typeof value === 'number') {
      const numeric = clamp(value, 0, 100);
      if (numeric >= 80) return 3;
      if (numeric >= 40) return 2;
      if (numeric > 0) return 1;
      return 0;
    }

    return 0;
  };

  const confidenceRankForRow = (row) => {
    if (!row) return 0;
    if (typeof row.confidenceRank === 'number') return row.confidenceRank;
    const rank = confidenceRankForValue(row.confidenceLower || row.confidence);
    row.confidenceRank = rank;
    return rank;
  };

  const confidenceClassFor = (confidence) => {
    const rank = confidenceRankForValue(confidence);
    if (rank >= 3) return 'confidence-high';
    if (rank === 2) return 'confidence-medium';
    if (rank === 1) return 'confidence-low';
    return null;
  };

  const scoreBandLabel = (row) => {
    if (typeof row?.score === 'number') {
      if (row.score >= 80) return 'High';
      if (row.score >= 60) return 'Elevated';
      if (row.score >= 40) return 'Moderate';
      return 'Aging';
    }
    const rank = confidenceRankForRow(row);
    if (rank >= 3) return 'High';
    if (rank === 2) return 'Moderate';
    if (rank === 1) return 'Low';
    return 'Unscored';
  };

  const explainScore = (row) => {
    const factors = row?.scoreFactors;
    if (factors && typeof factors.confidence_base === 'number') {
      const age = typeof factors.age_hours === 'number'
        ? Math.round(factors.age_hours) + 'h old'
        : 'unknown age';
      if (!Array.isArray(factors.reporting_groups)) {
        return 'Published score ' + factors.score + ' = confidence base ' +
          factors.confidence_base + ' + feed-name bonus ' +
          factors.corroboration_bonus + ', adjusted for ' + age +
          ' using a ' + Math.round(factors.half_life_hours / 24) +
          '-day half-life. This older snapshot counted feed names; the next collection will use reporting groups.';
      }
      const groups = factors.reporting_groups.join(', ') || 'none';
      return 'Score ' + factors.score + ' = confidence base ' +
        factors.confidence_base + ' + reporting-group bonus ' +
        factors.corroboration_bonus + ', adjusted for ' + age +
        ' using a ' + Math.round(factors.half_life_hours / 24) + '-day half-life. Reporting groups: ' +
        groups + '. Distinct groups do not prove independent observation. This score is not CVE severity, exploitation evidence, or an automatic block decision.';
    }
    const sourceText = (row?.sourceCount || 0) >= 2
      ? 'listed by ' + row.sourceCount + ' reporting groups (not independent verification)'
      : (row?.sourceCount || 0) === 1 ? 'listed by one reporting group' : 'listed by aggregate/context feeds only';
    const age = formatRelativeTimeFromNow(row?.bestTimestamp);
    const freshnessText = age ? ' and last seen ' + age : '';
    if (typeof row?.score === 'number') {
      return scoreBandLabel(row) + ' collector relevance: ' + sourceText + freshnessText +
        '. Score combines source-assigned confidence, reporting groups, and freshness; it is not CVE severity, proof of exploitation, or a block decision.';
    }
    return scoreBandLabel(row) + ' source-assigned confidence; a numeric relevance score is not available for this legacy row.';
  };

  /* ==========================================================================
   *  TAGS
   * ========================================================================= */

  const extractTags = (value) => {
    if (!value) return [];
    if (Array.isArray(value)) return uniqueStrings(value);
    if (typeof value === 'string') return uniqueStrings(value.split(/[,;\|]/));
    if (typeof value === 'object') return uniqueStrings(Object.values(value));
    return [];
  };

  /* ==========================================================================
   *  STAT ACCUMULATORS
   * ========================================================================= */

  const createStatsAccumulator = () => {
    let total = 0;
    let duplicatesRemoved = 0;
    let corroborated = 0;
    let highScore = 0;
    let highConfidence = 0;
    let scoreSum = 0;
    let scoredCount = 0;
    // Score bands for the distribution bar: critical / high / medium / low.
    const scoreBands = { critical: 0, high: 0, medium: 0, low: 0 };
    const sources = new Set();
    const types = new Set();
    const tags = new Map();

    let earliestFirstSeen = null;
    let newestFirstSeen = null;
    let earliestLastSeen = null;
    let newestLastSeen = null;

    const registerFirstSeen = (value) => {
      const parsed = parseTimestamp(value);
      if (!parsed) return;
      const time = parsed.time;
      if (!earliestFirstSeen || time < earliestFirstSeen) {
        earliestFirstSeen = time;
      }
      if (!newestFirstSeen || time > newestFirstSeen) {
        newestFirstSeen = time;
      }
    };

    const registerLastSeen = (value) => {
      const parsed = parseTimestamp(value);
      if (!parsed) return;
      const time = parsed.time;
      if (!earliestLastSeen || time < earliestLastSeen) {
        earliestLastSeen = time;
      }
      if (!newestLastSeen || time > newestLastSeen) {
        newestLastSeen = time;
      }
    };

    const ingest = (row) => {
      if (!row || typeof row !== 'object') return;

      total += 1;

      const source = normaliseString(row.source);
      const type = normaliseString(row.type);
      const indicator = normaliseString(row.indicator);

      // Multi-source rows carry comma-separated feeds; count each feed as a
      // distinct source instead of treating "feodo,threatfox" as one.
      const sourceParts = Array.isArray(row.sourceList)
        ? row.sourceList
        : uniqueStrings(source.split(','));
      sourceParts.forEach((part) => {
        const key = normaliseLower(part);
        if (key) sources.add(key);
      });

      const multiSource = (row.sourceCount || 0) >= 2;
      if (multiSource) {
        corroborated += 1;
      }

      const legacyConfidenceRank = confidenceRankForValue(row.confidence);

      if (typeof row.score === 'number') {
        scoreSum += row.score;
        scoredCount += 1;
        if (row.score >= 80) highScore += 1;
        if (row.score >= 80) scoreBands.critical += 1;
        else if (row.score >= 60) scoreBands.high += 1;
        else if (row.score >= 40) scoreBands.medium += 1;
        else scoreBands.low += 1;
      } else if (legacyConfidenceRank >= 3) {
        highScore += 1;
        scoreBands.critical += 1;
      } else if (legacyConfidenceRank === 2) {
        scoreBands.high += 1;
      } else if (legacyConfidenceRank === 1) {
        scoreBands.medium += 1;
      }

      // Review subset: a reporting group plus high score or multi-group reporting.
      if (
        (row.sourceCount || 0) >= 1 && (
          (typeof row.score === 'number' && row.score >= 80) ||
          (typeof row.score !== 'number' && legacyConfidenceRank >= 3) ||
          multiSource
        )
      ) {
        highConfidence += 1;
      }

      if (type) {
        types.add(type);
      }

      if (indicator && row.isDuplicate) {
        duplicatesRemoved += 1;
      }

      registerFirstSeen(row.firstSeen || row.first_seen);
      registerLastSeen(row.lastSeen || row.last_seen);

      const combinedTags = uniqueStrings([
        ...extractTags(row?.tags),
        ...extractTags(row?.labels),
        ...extractTags(row?.label),
        ...extractTags(row?.classifications),
        ...extractTags(row?.malware_family),
      ]);

      combinedTags.forEach((tag) => {
        tags.set(tag, (tags.get(tag) || 0) + 1);
      });
    };

    const finalise = () => {
      const earliestFirstSeenParts =
        formatDatePartsFromSeconds(earliestFirstSeen) || {
          date: '—',
          time: '—',
          relative: '—',
        };

      const newestFirstSeenParts =
        formatDatePartsFromSeconds(newestFirstSeen) || {
          date: '—',
          time: '—',
          relative: '—',
        };

      const earliestLastSeenParts = formatDatePartsFromSeconds(earliestLastSeen);
      const newestLastSeenParts = formatDatePartsFromSeconds(newestLastSeen);

      let collectionWindow = '—';
      const windowStart = earliestFirstSeen || earliestLastSeen;
      const windowEnd = newestLastSeen || newestFirstSeen;
      if (windowStart && windowEnd) {
        const startLabel = dateFormatter
          ? dateFormatter.format(new Date(windowStart * 1000))
          : formatDateTimeLabel(
              formatDatePartsFromSeconds(windowStart) ||
                formatDateParts(windowStart * 1000)
            );
        const endLabel = dateFormatter
          ? dateFormatter.format(new Date(windowEnd * 1000))
          : formatDateTimeLabel(
              formatDatePartsFromSeconds(windowEnd) ||
                formatDateParts(windowEnd * 1000)
            );
        collectionWindow = `${startLabel} → ${endLabel}`;
      }

      return {
        total,
        duplicatesRemoved,
        corroborated,
        highScore,
        highConfidence,
        scoreBands,
        avgScore: scoredCount > 0 ? Math.round(scoreSum / scoredCount) : null,
        hasScores: scoredCount > 0,
        activeSources: sources.size,
        indicatorTypes: types.size,
        tags,
        earliestFirstSeen: earliestFirstSeenParts,
        newestFirstSeen: newestFirstSeenParts,
        earliestLastSeen: earliestLastSeenParts,
        newestLastSeen: newestLastSeenParts,
        earliestFirstSeenTs: earliestFirstSeen,
        newestFirstSeenTs: newestFirstSeen,
        earliestLastSeenTs: earliestLastSeen,
        newestLastSeenTs: newestLastSeen,
        collectionWindow,
      };
    };

    return {
      ingest,
      finalise,
    };
  };

  const createTableAggregators = () => {
    const bySource = new Map();
    const byType = new Map();
    const tags = new Map();

    const ingest = (row) => {
      if (!row || typeof row !== 'object') return;

      const source = normaliseString(row.source);
      const type = normaliseString(row.type);

      // Credit each feed in a comma-separated multi-source value.
      const sourceParts = Array.isArray(row.sourceList)
        ? row.sourceList
        : uniqueStrings(source.split(','));
      sourceParts.forEach((part) => {
        bySource.set(part, (bySource.get(part) || 0) + 1);
      });

      if (type) {
        byType.set(type, (byType.get(type) || 0) + 1);
      }

      const combinedTags = uniqueStrings([
        ...extractTags(row?.tags),
        ...extractTags(row?.labels),
        ...extractTags(row?.label),
        ...extractTags(row?.classifications),
        ...extractTags(row?.malware_family),
      ]);

      combinedTags.forEach((tag) => {
        tags.set(tag, (tags.get(tag) || 0) + 1);
      });
    };

    const toRows = (map, labelKey) => {
      const entries = Array.from(map.entries());
      const total = entries.reduce((sum, [, count]) => sum + count, 0) || 1;

      const max = entries.reduce((m, [, count]) => Math.max(m, count), 0) || 1;
      return entries
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([label, count]) => {
          const pct = (count / total) * 100;
          return [
            {
              title: labelKey,
              value: label,
            },
            {
              title: 'Count',
              value: formatNumber(count),
              numeric: true,
            },
            {
              title: 'Share',
              value: `${pct.toFixed(1)}%`,
              numeric: true,
              // Bar width is relative to the largest row so small feeds stay
              // visible; the label still shows the true share of total.
              bar: (count / max) * 100,
            },
          ];
        });
    };

    const toTagRows = () =>
      toRows(tags, 'Tag');

    return {
      ingest,
      toSourceRows: () => toRows(bySource, 'Source'),
      toTypeRows: () => toRows(byType, 'Type'),
      toTagRows,
    };
  };

  // Convert a {name: count} object (from run.json) into the same row shape
  // the table aggregators produce. Returns null when the object is unusable
  // so callers can fall back to subset-derived rows.
  const countsObjectToRows = (obj, labelKey) => {
    if (!obj || typeof obj !== 'object') return null;
    const entries = Object.entries(obj).filter(
      ([, count]) => typeof count === 'number'
    );
    if (!entries.length) return null;
    const total = entries.reduce((sum, [, count]) => sum + count, 0) || 1;
    const max = entries.reduce((m, [, count]) => Math.max(m, count), 0) || 1;
    return entries
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([label, count]) => {
        const pct = (count / total) * 100;
        return [
          { title: labelKey, value: label },
          { title: 'Count', value: formatNumber(count), numeric: true },
          {
            title: 'Share',
            value: `${pct.toFixed(1)}%`,
            numeric: true,
            bar: (count / max) * 100,
          },
        ];
      });
  };

  /* ==========================================================================
   *  TABLE POPULATION
   * ========================================================================= */

  const getTableTargets = (name) =>
    qsa(`[data-table="${name}"]`, document);

  const populateTable = (name, rows, emptyMessage) => {
    getTableTargets(name).forEach((tbody) => {
      if (!tbody) return;
      tbody.innerHTML = '';

      if (!rows.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td');
        const columnCount =
          tbody.closest('table')?.querySelectorAll('thead th').length ?? 1;
        td.setAttribute('colspan', columnCount);
        td.textContent = emptyMessage;
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      rows.forEach((cells) => {
        const tr = document.createElement('tr');
        cells.forEach((cell, index) => {
          const td = document.createElement(index === 0 ? 'th' : 'td');
          if (index === 0) td.scope = 'row';
          td.dataset.title = cell.title;
          if (cell.numeric) td.classList.add('numeric');
          if (typeof cell.bar === 'number') {
            // Share cell: proportion bar behind a right-aligned value.
            td.classList.add('has-bar');
            const fill = document.createElement('span');
            fill.className = 'cell-bar';
            fill.style.width = `${Math.max(2, Math.min(100, cell.bar))}%`;
            const val = document.createElement('span');
            val.className = 'cell-bar-value';
            val.textContent = cell.value;
            td.append(fill, val);
          } else {
            td.textContent = cell.value;
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    });
  };

  /* ==========================================================================
   *  MOBILE TABLE LIMITER
   * ========================================================================= */

  const TABLE_MOBILE_BREAKPOINT = 760;
  const TABLE_MOBILE_PREVIEW_LIMIT = 6;
  const tableStates = new Map();

  const isMobileTableViewport = () =>
    typeof window !== 'undefined' &&
    window.matchMedia(`(max-width: ${TABLE_MOBILE_BREAKPOINT}px)`).matches;

  const clampTableRows = (name) => {
    const state = tableStates.get(name) || { expanded: false };
    const isMobile = isMobileTableViewport();
    const limit = TABLE_MOBILE_PREVIEW_LIMIT;

    const rows = getTableTargets(name).flatMap((tbody) =>
      Array.from(tbody?.querySelectorAll('tr') || [])
    );

    const shouldHideButton = !isMobile || rows.length <= limit;

    rows.forEach((tr, index) => {
      const hide = isMobile && !state.expanded && index >= limit;
      tr.hidden = hide;
      tr.classList.toggle('is-collapsed', hide);
    });

    qsa(`[data-table-toggle="${name}"]`).forEach((button) => {
      if (shouldHideButton) {
        button.hidden = true;
        return;
      }

      button.hidden = false;
      button.setAttribute('aria-expanded', state.expanded ? 'true' : 'false');

      const remaining = Math.max(rows.length - limit, 0);
      const collapsedLabel =
        remaining > 0
          ? `Show all ${rows.length} entries`
          : 'Show full table';
      const expandedLabel = `Collapse to top ${limit}`;

      button.textContent = state.expanded ? expandedLabel : collapsedLabel;
    });
  };

  const initialiseTableToggles = () => {
    qsa('[data-table-toggle]').forEach((button) => {
      const name = button?.dataset?.tableToggle;
      if (!name) return;

      if (!tableStates.has(name)) {
        tableStates.set(name, { expanded: false });
      }

      button.addEventListener('click', () => {
        const current = tableStates.get(name) || { expanded: false };
        tableStates.set(name, { expanded: !current.expanded });
        clampTableRows(name);
      });
    });

    const mediaQuery = window.matchMedia(
      `(max-width: ${TABLE_MOBILE_BREAKPOINT}px)`
    );
    mediaQuery.addEventListener('change', () => {
      ['sources', 'types', 'tags'].forEach((name) => clampTableRows(name));
    });
  };

  /* ==========================================================================
   *  JSON/JSONL PARSING
   * ========================================================================= */

  const parseJsonSafely = (line) => {
    try {
      return JSON.parse(line);
    } catch (error) {
      console.warn('Unable to parse JSON line', error);
      return null;
    }
  };

  const streamJsonLines = async (url, previewLimit) => {
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/jsonl, application/x-ndjson, application/json, text/plain',
      },
    });

    if (!response.ok) {
      throw new Error(`Failed to load indicators: ${response.status} ${response.statusText}`);
    }

    if (!response.body || typeof response.body.getReader !== 'function') {
      // Fallback: not a stream, just parse as text
      const text = await response.text();
      const lines = text.split(/\r?\n/).filter(Boolean);
      const entries = [];
      for (const line of lines) {
        const parsed = parseJsonSafely(line);
        if (parsed) entries.push(parsed);
      }
      return { entries, previewEntries: entries.slice(0, previewLimit) };
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder('utf-8');

    let buffer = '';
    const entries = [];
    const previewEntries = [];

    const tryPushPreview = (row) => {
      if (previewEntries.length >= previewLimit) return;
      previewEntries.push(row);
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let newlineIndex;
      while ((newlineIndex = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, newlineIndex).trim();
        buffer = buffer.slice(newlineIndex + 1);
        if (!line) continue;

        const parsed = parseJsonSafely(line);
        if (!parsed) continue;

        entries.push(parsed);
        tryPushPreview(parsed);
      }
    }

    buffer = buffer.trim();
    if (buffer) {
      const parsed = parseJsonSafely(buffer);
      if (parsed) {
        entries.push(parsed);
        tryPushPreview(parsed);
      }
    }

    return { entries, previewEntries };
  };

  /* ==========================================================================
   *  NORMALISATION
   * ========================================================================= */

  const normaliseRow = (row) => {
    if (!row || typeof row !== 'object') return null;

    const indicator = coalesceString(
      row.indicator,
      row.value,
      row.ioc,
      row.indicator_value,
      row.observable,
      row.observable_value,
      row.ip,
      row.ipv4,
      row.ipv6,
      row.domain,
      row.hostname,
      row.url,
      row.uri,
      row.hash,
      row.sha256,
      row.sha1,
      row.md5
    );

    if (!indicator) return null;

    const typeRaw = coalesceString(
      row.type,
      row.indicator_type,
      row.indicatorType,
      row.observable_type,
      row.observableType,
      row.pattern_type,
      row.kind,
      row.category
    );
    const sourceRaw = coalesceString(
      row.source,
      row.feed,
      row.provider,
      row.collection,
      row.origin,
      row.dataset,
      row.author,
      row.organization
    );

    const confidenceRaw = coalesceString(
      row.confidence,
      row.confidence_score,
      row.confidenceScore,
      row.confidence_level,
      row.confidenceLevel
    );

    // Numeric 0-100 relevance score emitted by the collector (confidence base
    // + cross-source corroboration bonus, decayed by age). First-class: this
    // is the primary ranking signal when present.
    const parseScore = (value) => {
      if (typeof value === 'number' && Number.isFinite(value)) {
        return clamp(Math.round(value), 0, 100);
      }
      const numeric = Number(normaliseString(value));
      if (Number.isFinite(numeric) && numeric > 0) {
        return clamp(Math.round(numeric), 0, 100);
      }
      return null;
    };
    const score = parseScore(row.score);

    // Keep raw feed names visible, but count known aliases by publisher.
    // Aggregate/context feeds do not create corroboration.
    const sourceList = uniqueStrings((sourceRaw || '').split(','));
    const sourceCount = dashboardCore?.sourceProviders
      ? dashboardCore.sourceProviders({ source: sourceRaw }).filter((provider) => provider.role === 'reporting' || provider.role === 'unmapped').length
      : sourceList.length;

    const tagValues = [
      ...extractTags(row.tags),
      ...extractTags(row.labels),
      ...extractTags(row.label),
      ...extractTags(row.classifications),
      ...extractTags(row.malware_family),
      ...extractTags(row.threat_type),
      ...extractTags(row.threat_types),
    ];

    const tags = uniqueStrings(tagValues);
    const tagsLower = tags.map((tag) => tag.toLowerCase());

    const firstSeen =
      row.first_seen ??
      row.firstSeen ??
      row.first_observed ??
      row.firstSeenAt ??
      row.created_at ??
      row.created;

    const lastSeen =
      row.last_seen ??
      row.lastSeen ??
      row.last_observed ??
      row.lastSeenAt ??
      row.updated_at ??
      row.modified;

    const confidence = confidenceRaw || null;

    const firstSeenParsed = parseTimestamp(firstSeen);
    const lastSeenParsed = parseTimestamp(lastSeen);
    const bestTimestamp = lastSeenParsed?.time ?? firstSeenParsed?.time ?? null;

    const firstSeenDisplay = formatTimestampForDisplay(firstSeen ?? lastSeen);
    const lastSeenDisplay = formatTimestampForDisplay(lastSeen ?? firstSeen);
    const reference = safeHttpUrl(
      row.reference ?? row.reference_url ?? row.ref_url ?? row.source_url
    );
    const context = normaliseString(row.context ?? row.description ?? row.comment);
    const tlp = normaliseString(row.tlp ?? row.marking ?? row.traffic_light_protocol);

    const normalised = {
      indicator,
      type: typeRaw || 'unknown',
      source: sourceRaw || 'unknown',
      sourceList,
      sourceCount,
      score,
      confidence,
      confidenceRank:
        score != null
          ? confidenceRankForValue(score)
          : confidenceRankForValue(confidence),
      tags,
      tagsLower,
      firstSeen,
      lastSeen,
      firstSeenDisplay,
      lastSeenDisplay,
      bestTimestamp,
      sightings:
        typeof row.sightings === 'number' && row.sightings > 0
          ? row.sightings
          : null,
      reference,
      context,
      tlp,
      scoreFactors:
        row.score_factors && typeof row.score_factors === 'object'
          ? row.score_factors
          : null,
      isDuplicate: Boolean(row.is_duplicate || row.duplicate),
      raw: row,
    };

    return normalised;
  };

  /* ==========================================================================
   *  DATASET FETCH + NOTIFICATION
   * ========================================================================= */

  const datasetListeners = new Set();
  const subscribeToDataset = (listener) => {
    if (typeof listener !== 'function') return () => {};
    datasetListeners.add(listener);
    return () => datasetListeners.delete(listener);
  };

  const isCacheOrigin = (origin) =>
    origin === 'cache' || origin === 'cache-stale';

  const notifyDatasetListeners = (dataset) => {
    if (!dataset) return;
    datasetListeners.forEach((listener) => {
      try {
        listener(dataset);
      } catch (error) {
        console.error('Dataset listener failed', error);
      }
    });
  };

  const datasetCache = {
    promise: null,
    refreshing: null,
  };

  const derivePreviewTimestamps = (row) => {
    if (!row || typeof row !== 'object') return { recency: null, lastSeen: null };
    if (row.previewTimestamps) return row.previewTimestamps;

    const lastSeenParsed = parseTimestamp(row.lastSeen);
    const firstSeenParsed = parseTimestamp(row.firstSeen);

    const recency = firstSeenParsed?.time ?? lastSeenParsed?.time ?? null;

    row.previewTimestamps = {
      recency,
      lastSeen: lastSeenParsed?.time ?? null,
    };
    return row.previewTimestamps;
  };

  const selectPreviewRows = (rows, limit) => {
    if (!Array.isArray(rows) || rows.length === 0 || limit <= 0) return [];

    const groups = new Map();
    rows.forEach((row) => {
      const key = normaliseLower(row.source) || 'unknown';
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(row);
    });

    const compareRows = (a, b) => {
      // Primary signal: the collector's 0-100 score (confidence +
      // cross-source corroboration, decayed by age). Falls back to the
      // coarse confidence rank for feeds without scores.
      const scoreA = typeof a.score === 'number' ? a.score : -1;
      const scoreB = typeof b.score === 'number' ? b.score : -1;
      if (scoreA !== scoreB) return scoreB - scoreA;

      const corroborationDiff = (b.sourceCount || 0) - (a.sourceCount || 0);
      if (corroborationDiff !== 0) return corroborationDiff;

      const confidenceDiff = confidenceRankForRow(b) - confidenceRankForRow(a);
      if (confidenceDiff !== 0) return confidenceDiff;

      const timestampsA = derivePreviewTimestamps(a);
      const timestampsB = derivePreviewTimestamps(b);

      const recencyA = timestampsA.recency ?? -Infinity;
      const recencyB = timestampsB.recency ?? -Infinity;
      if (recencyA !== recencyB) return recencyB - recencyA;

      const lastSeenA = timestampsA.lastSeen ?? -Infinity;
      const lastSeenB = timestampsB.lastSeen ?? -Infinity;
      if (lastSeenA !== lastSeenB) return lastSeenB - lastSeenA;

      const duplicateDiff = Number(a.isDuplicate) - Number(b.isDuplicate);
      if (duplicateDiff !== 0) return duplicateDiff;

      return (a.indicator || '').localeCompare(b.indicator || '');
    };

    groups.forEach((list) => list.sort(compareRows));

    const orderedGroups = Array.from(groups.values()).sort((a, b) =>
      compareRows(a[0], b[0])
    );

    const selected = [];
    while (selected.length < limit && orderedGroups.length) {
      for (let i = 0; i < orderedGroups.length && selected.length < limit; i += 1) {
        const group = orderedGroups[i];
        if (!group.length) continue;
        selected.push(group.shift());
        if (!group.length) {
          orderedGroups.splice(i, 1);
          i -= 1;
        }
      }
    }

    return selected;
  };

  const loadFromStorage = () => {
    try {
      const raw = localStorage.getItem(DATASET_STORAGE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object') return null;
      if (parsed.generation !== (window.SwiftIOCSnapshot?.generation || null)) return null;
      const { entries, fetchedAt, stats, diag } = parsed;
      if (!Array.isArray(entries) || typeof fetchedAt !== 'number') {
        return null;
      }
      const age = Date.now() - fetchedAt;
      if (age > DATASET_CACHE_TTL * 4) {
        return null;
      }
      return {
        origin: age > DATASET_CACHE_TTL ? 'cache-stale' : 'cache',
        entries,
        stats,
        diag: diag || null,
        fetchedAt,
      };
    } catch (error) {
      console.warn('Failed to load cache', error);
      return null;
    }
  };

  const saveToStorage = (dataset) => {
    try {
      const { entries, stats, diag, fetchedAt } = dataset;
      if (!Array.isArray(entries)) return;
      localStorage.setItem(
        DATASET_STORAGE_KEY,
        JSON.stringify({
          generation: window.SwiftIOCSnapshot?.generation || null,
          entries,
          stats,
          diag: diag || null,
          fetchedAt: fetchedAt ?? Date.now(),
        })
      );
    } catch (error) {
      console.warn('Failed to persist cache', error);
    }
  };

  const fetchJsonDataset = async (url, previewLimit) => {
    const response = await fetch(url, {
      method: 'GET',
      headers: {
        Accept: 'application/json, text/plain',
      },
    });

    if (!response.ok) {
      throw new Error(`Failed to load indicators: ${response.status} ${response.statusText}`);
    }

    const text = await response.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch (error) {
      console.warn('Failed to parse indicators JSON', error);
      data = [];
    }

    const entries = Array.isArray(data) ? data : data.entries || [];
    const previewEntries = entries.slice(0, previewLimit);
    return { entries, previewEntries };
  };

  const fetchDataset = async (previewLimit) => {
    try {
      // The compact dashboard feed first: ~2% of the full feed's size.
      return await streamJsonLines(DASHBOARD_FEED_URL, previewLimit);
    } catch (error) {
      console.warn('dashboard.jsonl unavailable, falling back to full feed', error);
    }
    try {
      return await streamJsonLines(INDICATORS_JSONL_URL, previewLimit);
    } catch (error) {
      console.warn('JSONL request failed, falling back to JSON', error);
      return fetchJsonDataset(INDICATORS_JSON_FALLBACK_URL, previewLimit);
    }
  };

  // Full-feed aggregates from the collector run: totals, score bands,
  // per-source/type/tag counts. Lets the dashboard show accurate global
  // numbers while only downloading the compact feed. Null when unavailable.
  const fetchRunDiag = async () => {
    try {
      const response = await fetch(RUN_DIAG_URL, {
        headers: { Accept: 'application/json' },
      });
      if (!response.ok) return null;
      const data = await response.json();
      return data && typeof data === 'object' ? data : null;
    } catch (error) {
      console.warn('run.json unavailable', error);
      return null;
    }
  };

  const resolveDataset = async ({ forceRefresh = false } = {}) => {
    const wrapDatasetPromise = (promise) =>
      promise
        .then((dataset) => {
          notifyDatasetListeners(dataset);
          return dataset;
        })
        .catch((error) => {
          datasetCache.promise = null;
          throw error;
        });

    const fetchFreshDataset = async () => {
      const [{ entries }, diag] = await Promise.all([
        fetchDataset(PREVIEW_CACHE_LIMIT),
        fetchRunDiag(),
      ]);

      const statsAccumulator = createStatsAccumulator();
      const tableAggregators = createTableAggregators();

      const normalisedEntries = [];
      for (const row of entries) {
        const normalised = normaliseRow(row);
        if (!normalised) continue;
        statsAccumulator.ingest(normalised);
        tableAggregators.ingest(normalised);
        normalisedEntries.push(normalised);
      }

      const stats = statsAccumulator.finalise();

      // Prefer the collector's full-feed aggregates over numbers derived from
      // the compact feed subset.
      if (diag) {
        if (typeof diag.total === 'number') stats.total = diag.total;
        if (typeof diag.high_confidence_total === 'number') {
          stats.highConfidence = diag.high_confidence_total;
          stats.highScore = diag.high_confidence_total;
        }
        if (typeof diag.corroborated_total === 'number') {
          stats.corroborated = diag.corroborated_total;
        }
        if (typeof diag.score_avg === 'number') {
          stats.avgScore = Math.round(diag.score_avg);
          stats.hasScores = true;
        }
        if (diag.score_bands && typeof diag.score_bands === 'object') {
          stats.scoreBands = diag.score_bands;
        }
        if (diag.review_basis_counts) stats.reviewBasis = diag.review_basis_counts;
        if (typeof diag.duplicates_removed === 'number') {
          stats.duplicatesRemoved = diag.duplicates_removed;
        }
        // Prefer stored_counts (post-dedup/retention contribution to the
        // shipped feed) over counts (raw pre-dedup fetch totals, which can
        // exceed the feed size). Fall back to counts for older run.json.
        const sourceCounts =
          diag.stored_counts && typeof diag.stored_counts === 'object'
            ? diag.stored_counts
            : diag.counts;
        if (sourceCounts && typeof sourceCounts === 'object') {
          stats.activeSources = Object.keys(sourceCounts).length;
        }
        if (diag.type_counts && typeof diag.type_counts === 'object') {
          stats.indicatorTypes = Object.keys(diag.type_counts).length;
        }
      }

      const previewEntriesNormalised = selectPreviewRows(
        normalisedEntries,
        PREVIEW_CACHE_LIMIT
      );

      const dataset = {
        origin: 'network',
        entries: normalisedEntries,
        previewEntries: previewEntriesNormalised,
        stats,
        diag,
        fetchedAt: Date.now(),
        sourcesTable:
          countsObjectToRows(diag?.stored_counts || diag?.counts, 'Source') ||
          tableAggregators.toSourceRows(),
        typesTable:
          countsObjectToRows(diag?.type_counts, 'Type') ||
          tableAggregators.toTypeRows(),
        tagsTable:
          countsObjectToRows(diag?.tag_counts, 'Tag') ||
          tableAggregators.toTagRows(),
      };

      saveToStorage(dataset);
      return dataset;
    };

    if (forceRefresh) {
      if (!datasetCache.refreshing) {
        const refresh = wrapDatasetPromise(fetchFreshDataset())
          .then((fresh) => {
            datasetCache.promise = Promise.resolve(fresh);
            return fresh;
          })
          .finally(() => {
            if (datasetCache.refreshing === refresh) {
              datasetCache.refreshing = null;
            }
          });
        datasetCache.refreshing = refresh;
      }
      return datasetCache.refreshing;
    }

    // If there's a cache hit and we're not forcing a refresh, return cache first
    if (!forceRefresh) {
      const cached = loadFromStorage();
      if (cached && !datasetCache.promise) {
        const statsAccumulator = createStatsAccumulator();
        const tableAggregators = createTableAggregators();

        const normalisedEntries = [];
        for (const row of cached.entries || []) {
          const normalised = normaliseRow(row);
          if (!normalised) continue;
          statsAccumulator.ingest(normalised);
          tableAggregators.ingest(normalised);
          normalisedEntries.push(normalised);
        }

        const stats = cached.stats || statsAccumulator.finalise();
        const diag = cached.diag || null;
        const dataset = {
          origin: cached.origin,
          entries: normalisedEntries,
          previewEntries: selectPreviewRows(
            normalisedEntries,
            PREVIEW_CACHE_LIMIT
          ),
          stats,
          diag,
          fetchedAt: cached.fetchedAt,
          sourcesTable:
            countsObjectToRows(diag?.counts, 'Source') ||
            tableAggregators.toSourceRows(),
          typesTable:
            countsObjectToRows(diag?.type_counts, 'Type') ||
            tableAggregators.toTypeRows(),
          tagsTable:
            countsObjectToRows(diag?.tag_counts, 'Tag') ||
            tableAggregators.toTagRows(),
        };

        datasetCache.promise = Promise.resolve(dataset);

        if (!datasetCache.refreshing) {
          const refresh = wrapDatasetPromise(fetchFreshDataset())
            .then((fresh) => {
              datasetCache.promise = Promise.resolve(fresh);
              return fresh;
            })
            .catch((error) => {
              console.warn('Background refresh from cache failed', error);
              return null;
            })
            .finally(() => {
              if (datasetCache.refreshing === refresh) {
                datasetCache.refreshing = null;
              }
            });

          datasetCache.refreshing = refresh;
        }
        return dataset;
      }
    }

    if (!datasetCache.promise) {
      datasetCache.promise = wrapDatasetPromise(fetchFreshDataset());
    }

    return datasetCache.promise;
  };

  const loadDataset = async ({
    previewLimit = DEFAULT_PREVIEW_LIMIT,
    forceRefresh = false,
  } = {}) => {
    if (window.SwiftIOCSnapshot) await window.SwiftIOCSnapshot.ready;
    const dataset = await resolveDataset({ forceRefresh });

    const previewEntries = dataset.previewEntries || [];
    const previewRows = previewEntries.slice(0, previewLimit);

    return {
      dataset,
      previewRows,
    };
  };

  /* ==========================================================================
   *  GLOBAL STATS + TABLES
   * ========================================================================= */

  const SCORE_BAND_META = [
    { key: 'critical', label: 'High', hint: 'score 80–100' },
    { key: 'high', label: 'Elevated', hint: 'score 60–79' },
    { key: 'medium', label: 'Moderate', hint: 'score 40–59' },
    { key: 'low', label: 'Aging', hint: 'score < 40' },
  ];

  const renderScoreDistribution = (stats) => {
    const root = qs('[data-score-distribution]');
    if (!root) return;

    const bands = stats.reviewBasis || stats.scoreBands;
    const metaRows = stats.reviewBasis ? [
      { key: 'known_exploited', label: 'Known exploited CVEs', hint: 'CISA KEV evidence; verify local applicability' },
      { key: 'multiple_reports', label: 'Multiple reporting groups', hint: 'Distinct publishers; not independent verification' },
      { key: 'single_report', label: 'Single reporting group', hint: 'A research lead, regardless of numeric score' },
      { key: 'vulnerability_metadata', label: 'CVE metadata', hint: 'No KEV exploitation evidence attached' },
      { key: 'context', label: 'Context', hint: 'Aggregate/context membership' },
    ] : SCORE_BAND_META;
    const title = qs('.score-distribution-title', root);
    if (title) title.textContent = stats.reviewBasis ? 'Evidence behind the retained feed' : 'Collector relevance · not severity';
    const total = bands
      ? metaRows.reduce((sum, b) => sum + (bands[b.key] || 0), 0)
      : 0;

    if (!bands || total === 0) {
      root.hidden = true;
      return;
    }
    root.hidden = false;

    const bar = qs('[data-score-bar]', root);
    const legend = qs('[data-score-legend]', root);
    if (bar) bar.innerHTML = '';
    if (legend) legend.innerHTML = '';

    if (bar) {
      bar.setAttribute(
        'aria-label',
        metaRows.map((meta) => {
          const count = bands[meta.key] || 0;
          const percent = total ? ((count / total) * 100).toFixed(1) : '0.0';
          return `${meta.label}: ${formatNumber(count)} (${percent}%)`;
        }).join('; ')
      );
    }

    metaRows.forEach((meta, index) => {
      const count = bands[meta.key] || 0;
      if (!count) return;
      const pct = (count / total) * 100;

      if (bar) {
        const seg = document.createElement('span');
        seg.className = `score-seg score-seg-${meta.key}`;
        seg.style.width = `${pct}%`;
        seg.style.setProperty('--segment-delay', `${index * 90}ms`);
        seg.title = `${meta.label}: ${formatNumber(count)} (${pct.toFixed(1)}%)`;
        bar.appendChild(seg);
      }

      if (legend) {
        const item = document.createElement('span');
        item.className = 'score-legend-item';
        const swatch = document.createElement('span');
        swatch.className = `score-swatch score-seg-${meta.key}`;
        const text = document.createElement('span');
        text.textContent = `${meta.label} ${formatNumber(count)}`;
        item.append(swatch, text);
        item.title = meta.hint;
        legend.appendChild(item);
      }
    });
  };

  const applyStats = (stats, dataset) => {
    if (!stats) return;

    const fetchedLabel =
      dataset?.fetchedAt != null
        ? formatTimestampForDisplay(dataset.fetchedAt / 1000)
        : null;

    const generatedLabel = formatDateTimeLabel(
      stats.newestFirstSeen || stats.newestLastSeen
    );

    const generatedStat =
      generatedLabel !== '—' ? generatedLabel : fetchedLabel || '—';
    setStatText('generated-at', generatedStat);

    setStatText('total-indicators', formatNumber(stats.total));
    setStatText('duplicates-removed', formatNumber(stats.duplicatesRemoved));
    setStatText('active-sources', formatNumber(stats.activeSources));
    setStatText('indicator-types', formatNumber(stats.indicatorTypes));

    // Differentiator metrics: block-ready + cross-source-confirmed volume.
    setStatText('high-confidence', formatNumber(stats.highConfidence ?? 0));
    setStatText('corroborated', formatNumber(stats.corroborated ?? 0));
    setStatText('avg-score', stats.avgScore != null ? String(stats.avgScore) : '—');
    const deltaRoot = qs('[data-delta-root]');
    const delta = dataset?.diag?.delta_counts;
    const hasDeltaBaseline = dataset?.diag?.delta_baseline_available === true;
    if (deltaRoot) deltaRoot.hidden = !hasDeltaBaseline;
    if (hasDeltaBaseline && delta) {
      setStatText('delta-added', formatNumber(delta.added));
      setStatText('delta-updated', formatNumber(delta.updated));
      setStatText('delta-removed', formatNumber(delta.removed));
    }
    const hcPct =
      stats.total > 0 ? ((stats.highConfidence ?? 0) / stats.total) * 100 : 0;
    setStatText('high-confidence-caption', `${hcPct.toFixed(1)}% of the feed`);
    const corrPct =
      stats.total > 0 ? ((stats.corroborated ?? 0) / stats.total) * 100 : 0;
    setStatText('corroborated-caption', `${corrPct.toFixed(1)}% multi-group reporting`);

    renderScoreDistribution(stats);

    const feedsText =
      stats.activeSources != null
        ? `${formatNumber(stats.activeSources)} active source${
            stats.activeSources === 1 ? '' : 's'
          }`
        : '—';
    setStatText('feeds-online', feedsText);

    setStatText('collection-window', stats.collectionWindow ?? '—');

    if (stats.earliestFirstSeen) {
      setStatText(
        'earliest-first-seen-date',
        stats.earliestFirstSeen.date ?? '—'
      );
      setStatText(
        'earliest-first-seen-time',
        stats.earliestFirstSeen.time ?? '—'
      );
      setStatText(
        'earliest-first-seen-relative',
        stats.earliestFirstSeen.relative ?? '—'
      );
    }

    if (stats.newestFirstSeen) {
      setStatText(
        'newest-first-seen-date',
        stats.newestFirstSeen.date ?? '—'
      );
      setStatText(
        'newest-first-seen-time',
        stats.newestFirstSeen.time ?? '—'
      );
      setStatText(
        'newest-first-seen-relative',
        stats.newestFirstSeen.relative ?? '—'
      );
    }

    const sourceRows = stats.sourcesTable || dataset?.sourcesTable || [];
    const typeRows = stats.typesTable || dataset?.typesTable || [];
    const tagRows = stats.tagsTable || dataset?.tagsTable || [];

    if (sourceRows.length) {
      populateTable('sources', sourceRows, 'No active sources in this run.');
      clampTableRows('sources');
    }

    if (typeRows.length) {
      populateTable(
        'types',
        typeRows,
        'No indicator types could be derived.'
      );
      clampTableRows('types');
    }

    if (tagRows.length) {
      populateTable('tags', tagRows, 'No tags were present across indicators.');
      clampTableRows('tags');
    }

    ['sources', 'types', 'tags'].forEach(clampTableRows);
  };

  /* ==========================================================================
   *  STATUS BANNER INITIALISATION
   * ========================================================================= */

  const initialiseStatusBanner = () => {
    const root = qs('[data-site-status-root]');
    if (!root) return;

    const labelEl = qs('[data-site-status-label]', root);
    const generatedEl = qs('[data-site-generated]', root);
    const updatedEl = qs('[data-site-updated]', root);
    const windowEl = qs('[data-site-window]', root);
    const sourcesEl = qs('[data-site-sources]', root);

    const updateFromStats = (stats, dataset) => {
      if (!stats || !dataset) return;

      const diag = dataset.diag || {};
      const sourceCounts = diag.counts && typeof diag.counts === 'object'
        ? Object.entries(diag.counts)
        : [];
      const healthySources = sourceCounts.length
        ? sourceCounts.filter(([, count]) => count > 0).length
        : stats.activeSources || 0;
      const totalSources = sourceCounts.length || stats.activeSources || 0;
      const failureRows = Array.isArray(diag.failures) ? diag.failures : [];
      const coverageRows = diag.source_coverage && typeof diag.source_coverage === 'object'
        ? Object.entries(diag.source_coverage) : [];
      const emptySourceNames = Array.isArray(diag.empty_sources)
        ? diag.empty_sources
        : [];
      const issueSources = new Set(
        emptySourceNames.map(normaliseLower).filter(Boolean)
      );
      failureRows.forEach((failure) => {
        const source = normaliseLower(failure?.source ?? failure?.name);
        if (source) issueSources.add(source);
      });
      coverageRows.forEach(([source, coverage]) => {
        if (['failed', 'truncated', 'empty'].includes(coverage?.state)) issueSources.add(normaliseLower(source));
      });
      const issueCount = issueSources.size || failureRows.length;
      const runTime = parseTimestamp(diag.ts)?.time ?? null;
      const hasDiagnostics = runTime != null;
      const ageHours = runTime ? Math.max(0, Date.now() / 1000 - runTime) / 3600 : null;
      const stale = dataset.origin === 'cache-stale' || (ageHours != null && ageHours > 12);
      const degraded = issueCount > 0 || !hasDiagnostics;
      const state = stale ? 'cache-stale' : degraded ? 'degraded' : 'live';
      root.dataset.state = state;

      const originLabel = stale
        ? 'Feed is stale — cached data shown'
        : !hasDiagnostics
        ? 'Feed loaded — freshness unverified'
        : degraded
        ? 'Feed available with source issues'
        : isCacheOrigin(dataset.origin)
        ? 'Feed healthy — cached data shown'
        : 'Feed healthy — live from collector';

      if (labelEl) {
        labelEl.textContent = originLabel;
      }

      const generatedLabel = runTime
        ? formatTimestampForDisplay(runTime)
        : '—';
      const updatedLabel = formatDateTimeLabel(
        stats.newestLastSeen || stats.newestFirstSeen
      );

      const timestampFallback = formatTimestampForDisplay(
        (dataset.fetchedAt != null ? dataset.fetchedAt : Date.now()) / 1000
      );

      if (generatedEl) {
        generatedEl.textContent = generatedLabel !== '—'
          ? generatedLabel
          : 'Not reported';
      }

      if (updatedEl) {
        updatedEl.textContent = updatedLabel !== '—'
          ? updatedLabel
          : timestampFallback;
      }

      if (windowEl) {
        windowEl.textContent = stats.collectionWindow ?? '—';
      }

      if (sourcesEl) {
        sourcesEl.textContent = totalSources
          ? healthySources + ' of ' + totalSources + ' reporting' +
            (issueCount ? ' · ' + issueCount + ' issue' + (issueCount === 1 ? '' : 's') : '')
          : formatNumber(stats.activeSources || 0) + ' active';
      }
    };

    subscribeToDataset((dataset) => {
      if (!dataset || !dataset.stats) return;
      updateFromStats(dataset.stats, dataset);
    });

    loadDataset({})
      .then(({ dataset }) => updateFromStats(dataset.stats, dataset))
      .catch(() => {
        root.dataset.state = 'error';
        if (labelEl) labelEl.textContent = 'Feed unavailable';
        if (sourcesEl) sourcesEl.textContent = 'Unable to verify';
      });
  };

  const loadStats = async () => {
    try {
      const { dataset } = await loadDataset({
        previewLimit: DEFAULT_PREVIEW_LIMIT,
      });
      applyStats(dataset.stats, dataset);
    } catch (error) {
      console.error('Unable to load initial stats', error);
    }
  };

  /* ==========================================================================
   *  LIVE PREVIEW
   * ========================================================================= */

  const initialisePreview = () => {
    const container = qs('[data-preview-container]');
    if (!container) return;

    const table = qs('[data-preview-table]', container);
    const tbody = qs('[data-preview-body]', container);
    const statusEl = qs('[data-preview-status]', container);
    const viewState = qs('[data-preview-state]', container);
    const viewMessage = qs('[data-preview-state-message]', container);
    const viewActions = qs('[data-preview-state-actions]', container);
    const retryButton = qs('[data-preview-retry]', container);
    const facetMenus = qsa('[data-facet-menu]', container);
    const facetRoots = Object.fromEntries(
      qsa('[data-facet-options]', container).map((root) => [
        root.dataset.facetOptions,
        root,
      ])
    );
    const facetSummaries = Object.fromEntries(
      qsa('[data-facet-summary]', container).map((root) => [
        root.dataset.facetSummary,
        root,
      ])
    );
    const signalSelect = qs('[data-preview-highlight]', container);
    const limitSelect = qs('[data-preview-limit]', container);
    const sortSelect = qs('[data-preview-sort-select]', container);
    const searchInput = qs('[data-preview-search]', container);
    const clearButton = qs('[data-preview-clear]', container);
    const shareButton = qs('[data-preview-share]', container);
    const downloadButton = qs('[data-preview-download]', container);
    const downloadNote = qs('[data-preview-download-note]', container);
    const filterCount = qs('[data-preview-filter-count]', container);
    const refreshButton = qs('[data-preview-refresh]');
    const sortButtons = qsa('[data-preview-sort]', table);

    const summary = {
      root: qs('[data-preview-summary]', container),
      visible: qs('[data-preview-visible]', container),
      total: qs('[data-preview-total]', container),
      high: qs('[data-preview-high]', container),
      highPct: qs('[data-preview-high-percent]', container),
      corroborated: qs('[data-preview-corroborated]', container),
      topTag: qs('[data-preview-top-tag]', container),
      topTagCount: qs('[data-preview-top-tag-count]', container),
      pool: qs('[data-preview-pool]', container),
      meta: qs('[data-preview-meta]', container),
      origin: qs('[data-preview-origin]', container),
      refreshed: qs('[data-preview-refreshed]', container),
      relative: qs('[data-preview-relative]', container),
    };

    const defaultPreviewLimit = window.matchMedia?.('(max-width: 640px)').matches ? 6 : DEFAULT_PREVIEW_LIMIT;
    const state = {
      rows: [],
      types: [],
      sources: [],
      tags: [],
      scoreBands: [],
      ageBands: [],
      type: 'all',
      source: 'all',
      tag: 'all',
      signal: 'all',
      minScore: 0,
      age: 'all',
      search: '',
      limit: defaultPreviewLimit,
      sort: 'score',
      direction: 'desc',
      expanded: new Set(),
      origin: 'network',
      fetchedAt: null,
      stats: null,
      sourcePool: 0,
      loading: false,
      matches: [],
    };

    const urlKeys = ['type', 'source', 'tag', 'signal', 'score', 'age', 'rows', 'sort', 'dir'];
    const readUrl = () => {
      if (dashboardCore) {
        Object.assign(
          state,
          dashboardCore.readViewState(
            window.location.search,
            window.location.hash,
            state.limit
          )
        );
        return;
      }
      const params = new URLSearchParams(window.location.search);
      state.type = params.get('type') || 'all';
      state.source = params.get('source') || 'all';
      state.tag = params.get('tag') || 'all';
      state.signal = params.get('signal') || 'all';
      state.minScore = Number(params.get('score')) || 0;
      state.age = params.get('age') || 'all';
      const limit = Number(params.get('rows'));
      if ([6, 12, 25, 50, 100].includes(limit)) state.limit = limit;
      const sort = params.get('sort');
      if (['indicator', 'type', 'score', 'sources', 'lastSeen'].includes(sort)) {
        state.sort = sort;
      }
      state.direction = params.get('dir') === 'asc' ? 'asc' : 'desc';
      if (window.location.hash.startsWith('#view=')) {
        try {
          const shared = JSON.parse(decodeURIComponent(window.location.hash.slice(6)));
          if (typeof shared?.q === 'string') state.search = shared.q;
        } catch (error) {
          console.warn('Invalid shared dashboard view ignored', error);
        }
      }
    };

    const writeUrl = ({ includeSearch = false } = {}) => {
      if (dashboardCore) {
        const url = dashboardCore.writeViewUrl(
          window.location.href,
          state,
          includeSearch,
          defaultPreviewLimit
        );
        window.history.replaceState(null, '', url);
        return url;
      }
      const url = new URL(window.location.href);
      urlKeys.forEach((key) => url.searchParams.delete(key));
      if (state.type !== 'all') url.searchParams.set('type', state.type);
      if (state.source !== 'all') url.searchParams.set('source', state.source);
      if (state.tag !== 'all') url.searchParams.set('tag', state.tag);
      if (state.signal !== 'all') url.searchParams.set('signal', state.signal);
      if (state.minScore) url.searchParams.set('score', String(state.minScore));
      if (state.age !== 'all') url.searchParams.set('age', state.age);
      if (includeSearch || state.limit !== defaultPreviewLimit) {
        url.searchParams.set('rows', String(state.limit));
      }
      if (state.sort !== 'score') url.searchParams.set('sort', state.sort);
      if (state.direction !== 'desc') url.searchParams.set('dir', state.direction);
      if (includeSearch && state.search) {
        url.hash = 'view=' + encodeURIComponent(JSON.stringify({ q: state.search }));
      } else if (url.hash.startsWith('#view=')) {
        url.hash = '';
      }
      window.history.replaceState(null, '', url);
      return url;
    };

    readUrl();

    const setStatus = (message, mode = 'idle') => {
      if (!statusEl) return;
      statusEl.textContent = message;
      statusEl.dataset.status = mode;
    };

    const setView = (mode, message = '') => {
      if (!viewState) return;
      viewState.hidden = mode === 'ready';
      viewState.dataset.state = mode;
      if (viewMessage) viewMessage.textContent = message;
      if (viewActions) viewActions.hidden = mode !== 'error';
    };

    const effectiveScore = (row) => {
      if (dashboardCore) return dashboardCore.effectiveScore(row);
      if (typeof row?.score === 'number') return row.score;
      return [0, 40, 60, 80][confidenceRankForRow(row)] || 0;
    };

    const rowKey = (row) => {
      if (dashboardCore?.investigationKey) return dashboardCore.investigationKey(row);
      const type = normaliseLower(row.type) || 'unknown';
      const indicator = normaliseString(row.indicator);
      return type + '\u0000' + (type === 'url' ? indicator : indicator.toLowerCase());
    };

    const sourceCount = (rows) => {
      const sources = new Set();
      rows.forEach((row) => {
        const values = row.sourceList?.length ? row.sourceList : [row.source];
        values.forEach((source) => {
          const key = normaliseLower(source);
          if (key) sources.add(key);
        });
      });
      return sources.size;
    };

    const updateMeta = () => {
      if (!summary.meta) return;
      summary.meta.hidden = !state.rows.length;
      if (!state.rows.length) return;
      if (summary.pool) summary.pool.textContent = formatNumber(state.sourcePool);
      if (summary.origin) {
        summary.origin.textContent =
          state.origin === 'cache'
            ? 'Cache (fresh)'
            : state.origin === 'cache-stale'
            ? 'Cache (stale)'
            : 'Network';
      }
      if (summary.refreshed && state.fetchedAt) {
        summary.refreshed.textContent = formatTimestampForDisplay(state.fetchedAt / 1000);
      }
      if (summary.relative && state.fetchedAt) {
        const relative = formatRelativeTimeFromNow(state.fetchedAt / 1000);
        summary.relative.textContent = relative ? ' (' + relative + ')' : '';
      }
      const earliest = state.stats?.earliestFirstSeen;
      const newest = state.stats?.newestFirstSeen;
      setText(qs('[data-preview-oldest]', container), earliest?.date ?? '—');
      setText(qs('[data-preview-newest]', container), newest?.date ?? '—');
      setText(qs('[data-preview-oldest-relative]', container), earliest?.relative ?? '—');
      setText(qs('[data-preview-newest-relative]', container), newest?.relative ?? '—');
    };

    const updateSummary = (matches, displayed) => {
      if (!summary.root) return;
      summary.root.hidden = !matches.length;
      if (!matches.length) return;
      const high = matches.filter((row) => effectiveScore(row) >= 80).length;
      const corroborated = matches.filter((row) => row.sourceCount >= 2).length;
      setText(summary.visible, formatNumber(displayed.length));
      setText(summary.total, formatNumber(matches.length));
      setText(summary.high, formatNumber(high));
      setText(summary.highPct, ((high / matches.length) * 100).toFixed(1) + '%');
      setText(summary.corroborated, formatNumber(corroborated));

      const tags = new Map();
      matches.forEach((row) => {
        (row.tags || []).forEach((tag) => {
          const key = normaliseLower(tag);
          const entry = tags.get(key) || { label: tag, count: 0 };
          entry.count += 1;
          tags.set(key, entry);
        });
      });
      const top = Array.from(tags.values()).sort(
        (a, b) => b.count - a.count || a.label.localeCompare(b.label)
      )[0];
      setText(summary.topTag, top?.label || 'No tags');
      setText(summary.topTagCount, top ? formatNumber(top.count) + ' matches' : '—');
    };

    const detailField = (label, value) => {
      const dl = document.createElement('dl');
      const dt = document.createElement('dt');
      const dd = document.createElement('dd');
      dt.textContent = label;
      dd.textContent = normaliseString(value) || '—';
      dl.append(dt, dd);
      return dl;
    };

    let rowId = 0;
    const createRow = (row) => {
      rowId += 1;
      const key = rowKey(row);
      const detailsId = 'preview-row-details-' + rowId;
      const expanded = state.expanded.has(key);
      const tr = document.createElement('tr');

      const indicatorCell = document.createElement('td');
      indicatorCell.dataset.title = 'Indicator';
      const indicatorMain = document.createElement('div');
      indicatorMain.className = 'preview-indicator-main';
      const code = document.createElement('code');
      code.textContent = row.indicator || '—';
      indicatorMain.appendChild(code);
      if (row.tags?.length) {
        const tags = document.createElement('div');
        tags.className = 'preview-indicator-tags';
        row.tags.slice(0, 3).forEach((tag) => {
          const pill = document.createElement('span');
          pill.textContent = tag;
          tags.appendChild(pill);
        });
        indicatorMain.appendChild(tags);
      }
      indicatorCell.appendChild(indicatorMain);
      tr.appendChild(indicatorCell);

      const typeCell = document.createElement('td');
      typeCell.dataset.title = 'Type';
      typeCell.textContent = row.type || 'unknown';
      tr.appendChild(typeCell);

      const scoreCell = document.createElement('td');
      scoreCell.dataset.title = 'Score';
      scoreCell.className = confidenceClassFor(row.score ?? row.confidence) || 'confidence-low';
      const scoreDisplay = document.createElement('span');
      scoreDisplay.className = 'score-display';
      scoreDisplay.title = explainScore(row);
      const number = document.createElement('span');
      number.className = 'score-number';
      number.textContent =
        typeof row.score === 'number' ? String(row.score) : normaliseString(row.confidence) || '—';
      const band = document.createElement('span');
      band.className = 'score-band';
      band.textContent = row.raw?.review_basis === 'known_exploited' ? 'KEV evidence'
        : row.raw?.review_basis === 'vulnerability_metadata' ? 'CVE metadata'
        : row.type === 'cve' ? 'CVE evidence'
        : row.sourceCount >= 2 ? 'Multiple reports' : row.sourceCount === 1 ? 'Single report' : 'Context';
      scoreDisplay.append(number, band);
      scoreCell.appendChild(scoreDisplay);
      tr.appendChild(scoreCell);

      const sourcesCell = document.createElement('td');
      sourcesCell.dataset.title = 'Sources';
      sourcesCell.textContent = primarySourceLabel(row);
      tr.appendChild(sourcesCell);

      const seenCell = document.createElement('td');
      seenCell.dataset.title = 'Last seen';
      seenCell.textContent = row.lastSeenDisplay || row.firstSeenDisplay || '—';
      tr.appendChild(seenCell);

      const actionsCell = document.createElement('td');
      actionsCell.dataset.title = 'Actions';
      const actions = document.createElement('div');
      actions.className = 'preview-row-actions';
      const menu = document.createElement('details');
      menu.className = 'row-actions-menu';
      menu.dataset.rowActionsMenu = '';
      const menuToggle = document.createElement('summary');
      menuToggle.className = 'button ghost row-action row-actions-toggle';
      menuToggle.setAttribute('aria-label', 'More actions for ' + (row.indicator || 'indicator'));
      menuToggle.title = 'More actions';
      menuToggle.textContent = '•••';
      const menuItems = document.createElement('div');
      menuItems.className = 'row-actions-menu-items';
      const closeMenu = () => { menu.open = false; };
      const copy = document.createElement('button');
      copy.type = 'button';
      copy.className = 'button ghost row-action';
      copy.textContent = 'Copy';
      copy.setAttribute('aria-label', 'Copy indicator ' + (row.indicator || ''));
      copy.addEventListener('click', async () => {
        copy.disabled = true;
        await copyOrPrompt(row.indicator, 'Indicator copied to clipboard.', 'Copy this indicator:');
        copy.disabled = false;
        closeMenu();
      });
      const spl = document.createElement('button');
      spl.type = 'button';
      spl.className = 'button ghost row-action';
      spl.textContent = 'SPL';
      spl.setAttribute('aria-label', 'Copy Splunk query for ' + (row.indicator || ''));
      spl.addEventListener('click', async () => {
        spl.disabled = true;
        await copySplQuery(row);
        spl.disabled = false;
        closeMenu();
      });
      const toggle = document.createElement('button');
      toggle.type = 'button';
      toggle.className = 'button ghost row-action';
      toggle.textContent = expanded ? 'Hide' : 'Details';
      toggle.setAttribute('aria-expanded', String(expanded));
      toggle.setAttribute('aria-controls', detailsId);
      const download = document.createElement('button');
      download.type = 'button';
      download.className = 'button ghost row-action';
      download.textContent = 'JSON';
      download.setAttribute('aria-label', 'Download ' + row.indicator + ' as JSON');
      download.addEventListener('click', () => {
        downloadJson(row);
        showToast('Indicator JSON downloaded.');
        closeMenu();
      });
      const queue = makeInvestigationButton(row);
      menuItems.append(copy, spl, toggle, download);
      menu.append(menuToggle, menuItems);
      menu.addEventListener('toggle', () => {
        if (!menu.open) return;
        qsa('[data-row-actions-menu][open]').forEach((candidate) => {
          if (candidate !== menu) candidate.open = false;
        });
      });
      actions.append(queue, menu);
      syncInvestigationButtons();
      actionsCell.appendChild(actions);
      tr.appendChild(actionsCell);

      const detailRow = document.createElement('tr');
      detailRow.className = 'preview-detail-row';
      detailRow.id = detailsId;
      detailRow.hidden = !expanded;
      const detailCell = document.createElement('td');
      detailCell.colSpan = 6;
      const details = document.createElement('div');
      details.className = 'preview-row-detail';
      details.appendChild(
        detailField(
          'All sources',
          row.sourceList?.length ? row.sourceList.join(', ') : row.source
        )
      );
      details.appendChild(detailField('First seen', row.firstSeenDisplay));
      details.appendChild(detailField('Last seen', row.lastSeenDisplay));
      details.appendChild(
        detailField(
          'Tags / context',
          [row.tags?.join(', '), row.context, row.tlp ? 'TLP:' + row.tlp : '']
            .filter(Boolean)
            .join(' · ')
        )
      );
      const rationale = document.createElement('p');
      rationale.className = 'score-explanation';
      rationale.textContent = explainScore(row);
      details.appendChild(rationale);
      const reportingUrl = safeHttpUrl(row.reference);
      if (reportingUrl) {
        const reference = document.createElement('a');
        reference.className = 'button ghost';
        reference.href = reportingUrl;
        reference.target = '_blank';
        reference.rel = 'noopener noreferrer';
        reference.textContent = 'View reporting source';
        details.appendChild(reference);
      }
      detailCell.appendChild(details);
      detailRow.appendChild(detailCell);
      toggle.addEventListener('click', () => {
        const open = detailRow.hidden;
        detailRow.hidden = !open;
        toggle.textContent = open ? 'Hide' : 'Details';
        toggle.setAttribute('aria-expanded', String(open));
        if (open) state.expanded.add(key);
        else state.expanded.delete(key);
        closeMenu();
      });
      return [tr, detailRow];
    };

    const matchesSignal = (row) => {
      if (state.signal === 'all') return true;
      if (state.signal === 'high') return effectiveScore(row) >= 80;
      if (state.signal === 'corroborated') return row.sourceCount >= 2;
      if (state.signal === 'new') {
        const firstSeen = parseTimestamp(row.firstSeen);
        if (!firstSeen) return false;
        const age = Date.now() / 1000 - firstSeen.time;
        return age >= -300 && age <= 48 * 3600;
      }
      return true;
    };

    const filteredRows = () => {
      if (dashboardCore) {
        return state.rows.filter((row) => dashboardCore.matchesRow(row, state));
      }
      const rawQuery = normaliseLower(state.search);
      const refangedQuery = normaliseLower(refang(state.search));
      const maxAge = state.age === 'all' ? null : Number(state.age);
      return state.rows.filter((row) => {
        if (!matchesSignal(row)) return false;
        if (state.type !== 'all' && normaliseLower(row.type) !== state.type) return false;
        if (
          state.source !== 'all' &&
          !(row.sourceList?.length ? row.sourceList : [row.source]).some(
            (source) => normaliseLower(source) === state.source
          )
        ) return false;
        if (state.tag !== 'all' && !(row.tagsLower || []).includes(state.tag)) return false;
        if (effectiveScore(row) < state.minScore) return false;
        if (maxAge != null) {
          if (typeof row.bestTimestamp !== 'number') return false;
          const age = Date.now() / 1000 - row.bestTimestamp;
          if (age < -300 || age > maxAge * 3600) return false;
        }
        if (rawQuery || refangedQuery) {
          const raw = [
            row.indicator,
            row.type,
            ...(row.sourceList || []),
            ...(row.tags || []),
            row.context,
          ].filter(Boolean).join(' ').toLowerCase();
          if (!raw.includes(rawQuery) && !refang(raw).toLowerCase().includes(refangedQuery)) {
            return false;
          }
        }
        return true;
      });
    };

    const compare = (a, b) => {
      if (dashboardCore) return dashboardCore.compareRows(a, b, state);
      let left;
      let right;
      if (state.sort === 'indicator') {
        left = normaliseLower(a.indicator);
        right = normaliseLower(b.indicator);
      } else if (state.sort === 'type') {
        left = normaliseLower(a.type);
        right = normaliseLower(b.type);
      } else if (state.sort === 'sources') {
        left = a.sourceCount || 0;
        right = b.sourceCount || 0;
      } else if (state.sort === 'lastSeen') {
        left = a.bestTimestamp ?? -Infinity;
        right = b.bestTimestamp ?? -Infinity;
      } else {
        left = effectiveScore(a);
        right = effectiveScore(b);
      }
      let result = typeof left === 'string'
        ? left.localeCompare(String(right))
        : left - right;
      if (state.direction === 'desc') result *= -1;
      return result ||
        (b.sourceCount || 0) - (a.sourceCount || 0) ||
        normaliseLower(a.indicator).localeCompare(normaliseLower(b.indicator));
    };

    const updateSort = () => {
      sortButtons.forEach((button) => {
        const active = button.dataset.previewSort === state.sort;
        const th = button.closest('th');
        if (th) {
          th.setAttribute(
            'aria-sort',
            active ? (state.direction === 'asc' ? 'ascending' : 'descending') : 'none'
          );
        }
        const icon = button.querySelector('[aria-hidden="true"]');
        if (icon) icon.textContent = active ? (state.direction === 'asc' ? '↑' : '↓') : '↕';
      });
      if (sortSelect) sortSelect.value = state.sort + ':' + state.direction;
    };

    const render = (rows) => {
      if (!tbody || !table) return;
      tbody.innerHTML = '';
      rowId = 0;
      if (!rows.length) {
        table.hidden = true;
        return;
      }
      const fragment = document.createDocumentFragment();
      rows.forEach((row, index) => {
        const [main, detail] = createRow(row);
        main.classList.add('preview-row-enter');
        main.style.setProperty('--row-delay', `${Math.min(index * 28, 280)}ms`);
        fragment.append(main, detail);
      });
      tbody.appendChild(fragment);
      table.hidden = false;
    };

    const activeFilterCount = () => [
      ...(state.types || []),
      ...(state.sources || []),
      ...(state.tags || []),
      ...(state.scoreBands || []),
      ...(state.ageBands || []),
      state.signal !== 'all',
      Boolean(state.search.trim()),
    ].filter(Boolean).length;

    const updateActions = () => {
      const count = activeFilterCount();
      if (clearButton) clearButton.disabled = !state.rows.length || !count;
      if (filterCount) {
        filterCount.hidden = !count;
        filterCount.textContent = String(count);
      }
      if (shareButton) shareButton.disabled = !state.rows.length;
      if (downloadButton) {
        downloadButton.disabled = !state.rows.length || !state.matches.length;
        downloadButton.setAttribute(
          'aria-label',
          state.matches.length
            ? 'Download ' + formatNumber(state.matches.length) + ' matching indicators as CSV'
            : 'Download matching indicators as CSV'
        );
      }
      if (downloadNote) {
        downloadNote.hidden = !state.rows.length;
        downloadNote.textContent = state.matches.length
          ? formatNumber(state.matches.length) + ' matching indicator' +
            (state.matches.length === 1 ? '' : 's') +
            ' currently loaded in the preview.'
          : 'No matching indicators currently loaded in the preview.';
      }
    };

    const apply = ({ sync = true } = {}) => {
      const matches = filteredRows().sort(compare);
      state.matches = matches;
      window.dispatchEvent(new CustomEvent('swiftioc:preview-filtered', {
        detail: { rows: matches, origin: state.origin },
      }));
      const displayed = matches.slice(0, state.limit);
      render(displayed);
      updateSummary(matches, displayed);
      updateMeta();
      updateSort();
      updateActions();
      if (!matches.length) {
        setView('empty', 'No indicators match this view. Clear a filter or broaden the search.');
        setStatus('No indicators match the current filters.', 'empty');
      } else {
        setView('ready');
        const cacheNote = isCacheOrigin(state.origin) ? ' Cached data is shown.' : '';
        setStatus(
          'Showing ' + formatNumber(displayed.length) + ' of ' +
            formatNumber(matches.length) + ' matching indicators.' + cacheNote,
          isCacheOrigin(state.origin) ? 'stale' : 'ready'
        );
      }
      if (sync) writeUrl();
    };

    const facetEmptyLabels = {
      types: 'All types',
      sources: 'All sources',
      tags: 'All tags',
      scoreBands: 'Any score',
      ageBands: 'Any time',
    };

    const updateFacetSummary = (key) => {
      const output = facetSummaries[key];
      if (!output) return;
      const selected = state[key] || [];
      if (!selected.length) {
        output.textContent = facetEmptyLabels[key];
        return;
      }
      if (selected.length === 1) {
        const input = facetRoots[key]?.querySelector(
          `input[value="${CSS.escape(selected[0])}"]`
        );
        output.textContent = input?.closest('label')?.textContent.trim() || selected[0];
        return;
      }
      output.textContent = `${selected.length} selected`;
    };

    const populateFacet = (root, values, key) => {
      if (!root) return;
      const counts = new Map();
      state.rows.forEach((row) => {
        values(row).forEach((entry) => {
          const value = normaliseLower(entry);
          if (!value) return;
          const current = counts.get(value) || { label: entry, count: 0 };
          current.count += 1;
          counts.set(value, current);
        });
      });
      qsa('label', root).forEach((label) => label.remove());
      Array.from(counts.entries())
        .sort((a, b) => b[1].count - a[1].count || a[1].label.localeCompare(b[1].label))
        .forEach(([value, entry]) => {
          const label = document.createElement('label');
          const input = document.createElement('input');
          const text = document.createElement('span');
          input.type = 'checkbox';
          input.value = value;
          input.checked = (state[key] || []).includes(value);
          text.textContent = `${entry.label} (${formatNumber(entry.count)})`;
          label.append(input, text);
          root.appendChild(label);
        });
      const valid = new Set(counts.keys());
      state[key] = (state[key] || []).filter((value) => valid.has(value));
      root.disabled = !state.rows.length || counts.size === 0;
      updateFacetSummary(key);
    };

    const populateFacets = () => {
      populateFacet(facetRoots.types, (row) => [row.type], 'types');
      populateFacet(
        facetRoots.sources,
        (row) => row.sourceList?.length ? row.sourceList : [row.source],
        'sources'
      );
      populateFacet(facetRoots.tags, (row) => row.tags || [], 'tags');
    };

    const syncControls = () => {
      if (!['all', 'high', 'corroborated', 'new'].includes(state.signal)) {
        state.signal = 'all';
      }
      Object.entries(facetRoots).forEach(([key, root]) => {
        qsa('input[type="checkbox"]', root).forEach((input) => {
          input.checked = (state[key] || []).includes(input.value);
        });
        updateFacetSummary(key);
      });
      if (signalSelect) signalSelect.value = state.signal;
      if (limitSelect) limitSelect.value = String(state.limit);
      if (searchInput) searchInput.value = state.search;
      updateSort();
    };

    const setControlsDisabled = (disabled) => {
      Object.values(facetRoots).forEach((root) => {
        root.disabled = disabled;
      });
      [
        signalSelect,
        limitSelect,
        sortSelect,
        searchInput,
        refreshButton,
        clearButton,
        shareButton,
        downloadButton,
      ].forEach((control) => {
        if (control) control.disabled = disabled;
      });
    };

    const useDataset = (dataset) => {
      state.rows = selectPreviewRows(dataset?.entries || [], PREVIEW_CACHE_LIMIT);
      state.origin = dataset?.origin || 'network';
      state.fetchedAt = typeof dataset?.fetchedAt === 'number' ? dataset.fetchedAt : null;
      state.stats = dataset?.stats || null;
      state.sourcePool = sourceCount(state.rows);
      populateFacets();
      syncControls();
      apply({ sync: false });
      if (dataset?.stats) applyStats(dataset.stats, dataset);
    };

    const load = async ({ forceRefresh = false } = {}) => {
      state.loading = true;
      container.dataset.loading = 'true';
      container.setAttribute('aria-busy', 'true');
      setControlsDisabled(true);
      setView('loading', forceRefresh ? 'Refreshing indicators…' : 'Loading the latest indicators…');
      setStatus(forceRefresh ? 'Refreshing the feed…' : 'Loading the feed…', 'loading');
      try {
        const { dataset } = await loadDataset({
          previewLimit: PREVIEW_CACHE_LIMIT,
          forceRefresh,
        });
        useDataset(dataset);
      } catch (error) {
        console.error('Unable to load live preview', error);
        state.rows = [];
        state.matches = [];
        window.dispatchEvent(new CustomEvent('swiftioc:preview-filtered', {
          detail: { rows: [], error: true },
        }));
        render([]);
        updateSummary([], []);
        if (summary.meta) summary.meta.hidden = true;
        setView('error', 'The live feed could not be loaded. Retry or use the CSV export.');
        setStatus('Feed unavailable. Export links remain available.', 'error');
      } finally {
        state.loading = false;
        delete container.dataset.loading;
        container.setAttribute('aria-busy', 'false');
        const hasRows = state.rows.length > 0;
        Object.values(facetRoots).forEach((root) => {
          root.disabled = !hasRows;
        });
        [signalSelect, sortSelect, searchInput, shareButton, downloadButton]
          .forEach((control) => {
            if (control) control.disabled = !hasRows;
          });
        if (limitSelect) limitSelect.disabled = false;
        if (refreshButton) refreshButton.disabled = false;
        updateActions();
      }
    };

    const bind = (control, key, transform = (value) => value) => {
      control?.addEventListener('change', () => {
        state[key] = transform(control.value);
        apply();
      });
    };
    bind(signalSelect, 'signal');

    Object.entries(facetRoots).forEach(([key, root]) => {
      root.addEventListener('change', () => {
        state[key] = qsa('input[type="checkbox"]:checked', root).map(
          (input) => input.value
        );
        updateFacetSummary(key);
        apply();
      });
    });

    facetMenus.forEach((menu) => {
      menu.addEventListener('toggle', () => {
        if (!menu.open) return;
        facetMenus.forEach((other) => {
          if (other !== menu) other.open = false;
        });
      });
    });

    document.addEventListener('click', (event) => {
      if (facetMenus.some((menu) => menu.contains(event.target))) return;
      facetMenus.forEach((menu) => {
        menu.open = false;
      });
    });

    limitSelect?.addEventListener('change', () => {
      const limit = Number(limitSelect.value);
      if ([6, 12, 25, 50, 100].includes(limit)) {
        state.limit = limit;
        apply();
      }
    });
    sortSelect?.addEventListener('change', () => {
      const [sort, direction] = sortSelect.value.split(':');
      state.sort = sort;
      state.direction = direction === 'asc' ? 'asc' : 'desc';
      apply();
    });
    sortButtons.forEach((button) => {
      button.addEventListener('click', () => {
        const sort = button.dataset.previewSort;
        if (state.sort === sort) {
          state.direction = state.direction === 'asc' ? 'desc' : 'asc';
        } else {
          state.sort = sort;
          state.direction = ['indicator', 'type'].includes(sort) ? 'asc' : 'desc';
        }
        apply();
      });
    });

    let debounce;
    searchInput?.addEventListener('input', (event) => {
      window.clearTimeout(debounce);
      debounce = window.setTimeout(() => {
        state.search = event.target.value;
        apply();
      }, 180);
    });
    searchInput?.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        state.search = '';
        searchInput.value = '';
        apply();
      }
    });
    document.addEventListener('keydown', (event) => {
      const target = event.target;
      const isTyping = target instanceof HTMLElement && (
        target.matches('input, select, textarea, [contenteditable="true"]')
      );
      if (event.key === '/' && !isTyping && !event.metaKey && !event.ctrlKey && !event.altKey) {
        event.preventDefault();
        searchInput?.focus();
      }
      if (event.key === 'Escape' && !isTyping) {
        facetMenus.forEach((menu) => { menu.open = false; });
      }
    });
    clearButton?.addEventListener('click', () => {
      Object.assign(state, {
        types: [],
        sources: [],
        tags: [],
        scoreBands: [],
        ageBands: [],
        type: 'all',
        source: 'all',
        tag: 'all',
        signal: 'all',
        minScore: 0,
        age: 'all',
        search: '',
      });
      state.expanded.clear();
      syncControls();
      apply();
      searchInput?.focus();
    });
    shareButton?.addEventListener('click', async () => {
      const url = writeUrl({ includeSearch: true });
      await copyOrPrompt(url.toString(), 'Shareable dashboard view copied.', 'Copy this shareable link:');
    });
    downloadButton?.addEventListener('click', () => {
      if (downloadCsv(state.matches)) {
        showToast(
          'Downloaded ' + formatNumber(state.matches.length) +
            ' matching indicator' + (state.matches.length === 1 ? '' : 's') + '.'
        );
      }
    });
    refreshButton?.addEventListener('click', () => load({ forceRefresh: true }));
    retryButton?.addEventListener('click', () => load({ forceRefresh: true }));

    subscribeToDataset((dataset) => {
      if (!state.loading && dataset?.entries?.length) useDataset(dataset);
    });
    investigationWorkspace.subscribe(() => {
      if (state.rows.length) syncInvestigationButtons();
    });
    window.addEventListener('popstate', () => {
      readUrl();
      populateFacets();
      syncControls();
      apply({ sync: false });
    });

    load();
  };

  /* ==========================================================================
   *  TOP THREATS SHOWCASE
   * ========================================================================= */

  const TOP_THREATS_LIMIT = 6;

  const scoreBandClass = (score) => {
    if (typeof score !== 'number') return 'threat-medium';
    if (score >= 80) return 'threat-critical';
    if (score >= 60) return 'threat-high';
    if (score >= 40) return 'threat-medium';
    return 'threat-low';
  };

  const makeThreatPill = (cls, text) => {
    const span = document.createElement('span');
    span.className = `threat-pill ${cls}`;
    span.textContent = text;
    return span;
  };

  const initialiseVulnerabilities = () => {
    const root = qs('[data-vulnerability-root]');
    if (!root || !dashboardCore?.filterVulnerabilities || !dashboardCore?.vulnerabilityFacts || !dashboardCore?.buildBriefing) return;
    const cards = qs('[data-vulnerability-cards]', root);
    const status = qs('[data-vulnerability-status]', root);
    const search = qs('[data-vulnerability-search]', root);
    const filter = qs('[data-vulnerability-status-filter]', root);
    const refresh = qs('[data-vulnerability-refresh]', root);
    const views = qsa('[data-vulnerability-view]', root);
    const includeRejected = qs('[data-vulnerability-include-rejected]', root);
    const extraView = qs('[data-vulnerability-extra-view]', root);
    const help = qs('[data-vulnerability-view-help]', root);
    const freshness = qs('[data-vulnerability-freshness]', root);
    const groupFilter = qs('[data-vulnerability-group-filter]', root);
    const groupOnly = qs('[data-vulnerability-group-only]', root);
    const groupExport = qs('[data-vulnerability-group-export]', root);
    const groupStatus = qs('[data-vulnerability-group-status]', root);
    const groupCount = qs('[data-group-linked-count]', root);
    const layoutButtons = qsa('[data-vulnerability-layout]', root);
    const saveViewButton = qs('[data-vulnerability-save-view]', root);
    const savedViewsSelect = qs('[data-vulnerability-saved-views]', root);
    const deleteViewButton = qs('[data-vulnerability-delete-view]', root);
    const exportFormat = qs('[data-vulnerability-export-format]', root);
    const exportPack = qs('[data-vulnerability-export-pack]', root);
    const filterChips = qs('[data-vulnerability-filter-chips]', root);
    const insights = qs('[data-vulnerability-insights]', root);
    const compareA = qs('[data-vulnerability-compare-a]', root);
    const compareB = qs('[data-vulnerability-compare-b]', root);
    const compareC = qs('[data-vulnerability-compare-c]', root);
    const severityFilter = qs('[data-vulnerability-severity]', root);
    const changeFilter = qs('[data-vulnerability-change]', root);
    const tierStrip = qs('[data-vulnerability-tiers]', root);
    const storageNote = qs('[data-vulnerability-storage-note]', root);
    const compareButton = qs('[data-vulnerability-compare]', root);
    const compareResult = qs('[data-vulnerability-compare-result]', root);
    const bulkBar = qs('[data-vulnerability-bulk]', root);
    const selectedCount = qs('[data-vulnerability-selected-count]', root);
    const drawer = qs('[data-vulnerability-drawer]', root);
    const drawerTitle = qs('[data-vulnerability-drawer-title]', root);
    const drawerBody = qs('[data-vulnerability-drawer-body]', root);
    const drawerPosition = qs('[data-vulnerability-drawer-position]', root);
    const drawerPrevious = qs('[data-vulnerability-drawer-prev]', root);
    const drawerNext = qs('[data-vulnerability-drawer-next]', root);
    // Old HTML may remain in an intermediary cache during a deployment.
    if (!extraView || !includeRejected || !help || !freshness || !groupFilter || !groupOnly || !groupExport
      || !groupStatus || !views.length || !qs('[data-briefing-form]', root) || layoutButtons.length !== 2
      || !savedViewsSelect || !exportPack || !filterChips || !insights || !drawer || !bulkBar) return;
    const viewHelp = {
      briefing: 'Your watched products, with material evidence changes first. Rejected records remain visible for review. Routine timestamp updates do not create alerts.',
      exploited: 'Confirmed KEV records only, newest catalog additions first. An empty result means this collection has no matching KEV evidence; other CVEs are available in All CVEs.',
      'group-linked': 'CVEs reported by ransomware.live as associated with one or more tracked groups. Associations do not prove current exploitation or local exposure.',
      ransomware: 'CISA KEV records explicitly marked Known for ransomware campaign use. Unknown and unreported values do not qualify.',
      priority: 'Known exploited first (newest KEV additions), then exploitation reports, then other CVEs. Publication dates order each remaining group.',
      kev30: 'Added to CISA KEV in the past 30 days, newest first. Catalog addition is not the date an attack occurred.',
      published7: 'NVD publication dates in the past 7 days, newest first. A newly published CVE is not necessarily exploited.',
      updated7: 'NVD record modifications in the past 7 days, newest first. An edit does not establish a new vulnerability or new exploitation.',
    };
    let view = 'exploited';
    let snapshotTime = null;
    const previous = qs('[data-vulnerability-prev]', root);
    const next = qs('[data-vulnerability-next]', root);
    const pageLabel = qs('[data-vulnerability-page]', root);
    const download = qs('[data-vulnerability-download]', root);
    download.href = resolveIocUrl('collections/vulnerabilities.json');
    qs('[data-observables-download]', root).href = resolveIocUrl('collections/observables.jsonl');
    const labels = {
      known_exploited: 'CISA KEV · known exploited',
      reported_exploitation: 'Exploitation reported · KEV evidence unavailable',
      not_established: 'Exploitation not established by this feed',
    };
    let items = [];
    let generatedAt = '';
    let page = 0;
    let loading = false;
    let failed = false;
    let groupModel = null;
    let groupFailed = false;
    let groupEvidence = new Map();
    let lastGroupResults = [];
    let currentMatches = [];
    let currentPageItems = [];
    let keyboardIndex = -1;
    let comparisonIds = null;
    let comparisonLabel = '';
    let comparisonGroups = [];
    let comparisonMode = 'shared';
    let tierFilter = 'all';
    let vendorFilter = '';
    let productFilter = '';
    let allCurrentItems = [];
    let publicCveSignals = null;
    const signalFor = (id) => publicCveSignals?.items?.[id] || null;
    let drawerItems = [];
    let baseline = null;
    let acknowledged = {};
    let acknowledgedSnapshot = 0;
    let acknowledgedGroupSnapshot = 0;
    let visitStored = false;
    const baselineKey = 'swiftioc-cve-evidence-baseline-v2';
    const acknowledgementKey = 'swiftioc-cve-acknowledged-v2';
    const selectedCves = new Set();
    const workspaceKey = 'swiftioc-cve-workspace-v1';
    let layout = 'cards';
    let savedViews = [];
    try {
      const workspace = JSON.parse(window.localStorage.getItem(workspaceKey) || '{}');
      if (['cards', 'table'].includes(workspace.layout)) layout = workspace.layout;
      if (Array.isArray(workspace.views)) savedViews = workspace.views.filter((entry) => entry && typeof entry.name === 'string' && entry.name.length <= 60 && dashboardCore.normaliseVulnerabilityView(entry.state)).slice(0, 12)
        .map((entry) => ({ name: entry.name, state: dashboardCore.normaliseVulnerabilityView(entry.state) }));
    } catch { /* Browser storage is optional. */ }
    const validEvidenceState = (value) => value?.version === 2 && Number.isFinite(value.snapshotAt)
      && Number.isFinite(value.groupAt) && value.records && typeof value.records === 'object' && !Array.isArray(value.records)
      && Object.keys(value.records).length <= 10000
      && Object.entries(value.records).every(([id, evidence]) => /^CVE-\d{4}-\d{4,19}$/.test(id) && evidence && Array.isArray(evidence.groups));
    try {
      const saved = JSON.parse(localStorage.getItem(baselineKey) || 'null');
      if (validEvidenceState(saved)) baseline = saved;
      const reviewed = JSON.parse(localStorage.getItem(acknowledgementKey) || 'null');
      if (validEvidenceState(reviewed)) {
        acknowledged = reviewed.records;
        acknowledgedSnapshot = reviewed.snapshotAt;
        acknowledgedGroupSnapshot = reviewed.groupAt;
      }
    } catch { storageNote.textContent = 'Saved review data could not be read. A new baseline will be established.'; }
    const pageSize = () => layout === 'table' ? 20 : 6;
    const addText = (parent, tag, value, className = '') => {
      const element = document.createElement(tag);
      element.textContent = value;
      element.className = className;
      parent.appendChild(element);
      return element;
    };
    const addReport = (card, title, report, fields) => {
      if (!report || typeof report !== 'object' || Array.isArray(report)) return;
      const details = document.createElement('details');
      addText(details, 'summary', title);
      fields.forEach(([key, label]) => {
        if (report[key] != null && report[key] !== '') addText(details, 'p', `${label}: ${report[key]}`);
      });
      const reference = safeHttpUrl(report.reference);
      if (reference) {
        const link = addText(details, 'a', 'Open provider record ↗');
        link.href = reference;
        link.target = '_blank';
        link.rel = 'noopener noreferrer';
      }
      card.appendChild(details);
    };
    const day = (time) => time == null ? 'Unknown / invalid' : new Date(time * 1000).toISOString().slice(0, 10);
    const storeWorkspace = () => {
      try { window.localStorage.setItem(workspaceKey, JSON.stringify({ version: 1, layout, views: savedViews })); }
      catch { storageNote.textContent = 'Storage unavailable or full. Changes last for this tab; back up saved views before leaving.'; }
    };
    const observationsFor = (record) => record && groupModel ? record.groups.map((group) => ({ group,
      receipt: window.SwiftIOCGroupIntel.receipt(groupModel, record, group),
    })).filter((entry) => entry.receipt) : [];
    const priorityFor = (item, now = Date.now() / 1000) => dashboardCore.vulnerabilityPriority(item,
      groupEvidence.get(item.cve_id.toLowerCase()) || null, now);
    const isNewSinceVisit = (item) => {
      if (!baseline || !evidenceReady() || snapshotTime < baseline.snapshotAt || Date.parse(groupModel.generatedAt) < baseline.groupAt) return false;
      return dashboardCore.vulnerabilityChanges(baseline.records[item.cve_id], evidenceFor(item)).length > 0;
    };
    const evidenceFor = (item) => dashboardCore.vulnerabilityEvidence(item, groupEvidence.get(item.cve_id.toLowerCase()));
    const evidenceReady = () => !loading && !failed && groupModel && !groupFailed && snapshotTime != null && snapshotTime <= Date.now() / 1000
      && Number.isFinite(Date.parse(groupModel.generatedAt)) && Date.parse(groupModel.generatedAt) <= Date.now();
    const isReviewed = (item) => Boolean(acknowledged[item.cve_id]) && dashboardCore.vulnerabilityChanges(acknowledged[item.cve_id], evidenceFor(item)).length === 0;
    const markReviewed = (rows, reviewed = true) => {
      if (!evidenceReady()) { showToast('Review state is paused until both evidence snapshots are available.'); return; }
      if (snapshotTime < acknowledgedSnapshot || Date.parse(groupModel.generatedAt) < acknowledgedGroupSnapshot) {
        showToast('This snapshot is older than your last review. Refresh before changing review status.'); return;
      }
      rows.forEach((item) => { if (reviewed) acknowledged[item.cve_id] = evidenceFor(item); else delete acknowledged[item.cve_id]; });
      acknowledged = Object.fromEntries(Object.entries(acknowledged).slice(-10000));
      acknowledgedSnapshot = snapshotTime;
      acknowledgedGroupSnapshot = Date.parse(groupModel.generatedAt);
      try { localStorage.setItem(acknowledgementKey, JSON.stringify({ version: 2, snapshotAt: snapshotTime, groupAt: Date.parse(groupModel.generatedAt), records: acknowledged })); }
      catch { storageNote.textContent = 'Review state is available for this tab only; browser storage is unavailable or full.'; }
      window.dispatchEvent(new CustomEvent('swiftioc:review-change', { detail: { version: 2, snapshotAt: acknowledgedSnapshot, groupAt: acknowledgedGroupSnapshot, records: acknowledged } }));
      render();
    };
    const addPriority = (parent, item, now) => {
      const priority = priorityFor(item, now);
      const row = document.createElement('div');
      row.className = 'vulnerability-priority';
      row.dataset.tier = priority.key;
      addText(row, 'strong', priority.label);
      addText(row, 'p', priority.why);
      parent.appendChild(row);
      return priority;
    };
    const updateSavedViews = () => {
      const selected = savedViewsSelect.value;
      savedViewsSelect.replaceChildren(...[['', 'Saved views…'], ...savedViews.map((entry, index) => [String(index), entry.name])]
        .map(([value, label]) => { const option = document.createElement('option'); option.value = value; option.textContent = label; return option; }));
      if ([...savedViewsSelect.options].some((option) => option.value === selected)) savedViewsSelect.value = selected;
      deleteViewButton.disabled = savedViewsSelect.value === '';
    };
    const captureView = () => ({ view, search: search.value, exploitation: filter.value, group: groupFilter.value,
      groupOnly: groupOnly.checked, includeRejected: includeRejected.checked, layout, tier: tierFilter,
      severity: severityFilter.value, change: changeFilter.value, vendor: vendorFilter, product: productFilter,
      comparison: comparisonGroups, comparisonMode, briefingTriage: briefingTriage.value });
    const applyView = (state) => {
      state = dashboardCore.normaliseVulnerabilityView(state);
      if (!state) return;
      if (Object.hasOwn(viewHelp, state.view)) view = state.view;
      search.value = typeof state.search === 'string' ? state.search.slice(0, 200) : '';
      filter.value = [...filter.options].some((option) => option.value === state.exploitation) ? state.exploitation : 'all';
      groupFilter.value = [...groupFilter.options].some((option) => option.value === state.group) ? state.group : '';
      groupOnly.checked = state.groupOnly === true;
      includeRejected.checked = state.includeRejected === true;
      if (['cards', 'table'].includes(state.layout)) layout = state.layout;
      tierFilter = state.tier; severityFilter.value = state.severity; changeFilter.value = state.change;
      vendorFilter = state.vendor; productFilter = state.product; briefingTriage.value = state.briefingTriage;
      comparisonGroups = state.comparison; comparisonMode = state.comparisonMode;
      comparisonIds = null; comparisonLabel = ''; page = 0; storeWorkspace(); render();
    };
    const renderFilterChips = () => {
      const chips = [];
      if (view !== 'priority') chips.push(['view', `View: ${views.find((button) => button.dataset.vulnerabilityView === view)?.textContent.trim() || view}`]);
      if (search.value.trim()) chips.push(['search', `Search: ${search.value.trim()}`]);
      if (filter.value !== 'all') chips.push(['exploitation', `Evidence: ${filter.options[filter.selectedIndex].textContent}`]);
      if (groupFilter.value) chips.push(['group', `Group: ${groupFilter.value}`]);
      if (groupOnly.checked && view !== 'group-linked') chips.push(['groupOnly', 'Group-linked only']);
      if (includeRejected.checked) chips.push(['rejected', 'Including rejected records']);
      if (comparisonIds) chips.push(['comparison', comparisonLabel]);
      if (tierFilter !== 'all') chips.push(['tier', `Priority: ${tierFilter}`]);
      if (severityFilter.value !== 'all') chips.push(['severity', `Severity: ${severityFilter.value}`]);
      if (changeFilter.value !== 'all') chips.push(['change', `Review: ${changeFilter.options[changeFilter.selectedIndex].textContent}`]);
      if (vendorFilter) chips.push(['vendor', `Vendor: ${vendorFilter}`]);
      if (productFilter) chips.push(['product', `Product: ${productFilter}`]);
      filterChips.hidden = !chips.length;
      filterChips.replaceChildren(...chips.map(([key, label]) => {
        const button = addText(document.createDocumentFragment(), 'button', label, 'vulnerability-filter-chip');
        button.type = 'button'; button.dataset.filterKey = key; button.title = `Remove ${label}`;
        button.addEventListener('click', () => {
          if (key === 'view') view = 'priority';
          if (key === 'search') search.value = '';
          if (key === 'exploitation') filter.value = 'all';
          if (key === 'group') groupFilter.value = '';
          if (key === 'groupOnly') groupOnly.checked = false;
          if (key === 'rejected') includeRejected.checked = false;
          if (key === 'comparison') { comparisonGroups = []; comparisonIds = null; comparisonLabel = ''; }
          if (key === 'tier') tierFilter = 'all';
          if (key === 'severity') severityFilter.value = 'all';
          if (key === 'change') changeFilter.value = 'all';
          if (key === 'vendor') vendorFilter = '';
          if (key === 'product') productFilter = '';
          page = 0; render();
        });
        return button;
      }));
      if (chips.length) {
        const clear = addText(filterChips, 'button', 'Clear all', 'button ghost'); clear.type = 'button';
        clear.addEventListener('click', () => applyView({ view: 'priority', layout }));
      }
    };
    const renderInsights = (matches) => {
      const aggregate = dashboardCore.vulnerabilityAggregation(matches);
      const panel = (title, entries, kind) => {
        const section = document.createElement('section'); section.className = 'vulnerability-insight';
        addText(section, 'h4', title);
        const list = document.createElement('div'); list.className = 'vulnerability-insight-list';
        entries.slice(0, 6).forEach((entry) => {
          const button = addText(list, 'button', `${entry.name} · ${entry.total}`);
          button.type = 'button'; button.title = `Filter results for ${entry.name}`;
          button.addEventListener('click', () => { if (kind === 'vendor') vendorFilter = entry.name; else productFilter = entry.name; page = 0; render(); });
        });
        if (!entries.length) addText(list, 'span', 'No structured values in this view.', 'vulnerability-meta');
        section.appendChild(list); return section;
      };
      insights.replaceChildren(panel('Vendors in these results', aggregate.vendors, 'vendor'), panel('Products in these results', aggregate.products, 'product'));
    };
    const spreadsheetCell = (value) => {
      let text = String(value ?? '');
      if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
      return `"${text.replaceAll('"', '""')}"`;
    };
    const exportRows = (rows, formatName) => {
      if (!rows.length || loading || failed) return false;
      const enriched = rows.map((item) => {
        const record = groupEvidence.get(item.cve_id.toLowerCase()) || null;
        const priority = priorityFor(item);
        return { cve_id: item.cve_id, title: item.title || '', vendor: item.reports?.cisa_kev?.vendor || '',
          product: item.reports?.cisa_kev?.product || '', severity: item.reports?.nvd?.severity || '',
          exploitation_status: item.exploitation_status, priority: priority.label, why: priority.why,
          groups: record?.groups || [], sources: item.sources || [], reports: item.reports || {}, description: item.description || '',
          public_signals: signalFor(item.cve_id),
          vulnerability_snapshot: snapshotTime == null ? '' : new Date(snapshotTime * 1000).toISOString(), group_snapshot: groupModel?.generatedAt || '',
          observations: observationsFor(record), timeline: dashboardCore.vulnerabilityTimeline(item, record, observationsFor(record)),
          reviewed: isReviewed(item), changes: isNewSinceVisit(item) ? dashboardCore.vulnerabilityChanges(baseline.records[item.cve_id], evidenceFor(item)) : [],
        };
      });
      const stamp = new Date().toISOString();
      if (formatName === 'json') return downloadDetection(JSON.stringify({ schema_version: 1, generated_at: stamp,
        source_snapshot_at: snapshotTime == null ? null : new Date(snapshotTime * 1000).toISOString(),
        filters: captureView(), limitations: ['Priority tiers guide review; they do not prove local exposure.',
          'Ransomware group associations are reported evidence, not proof of current exploitation or attribution.'], items: enriched,
      }, null, 2), 'swiftioc-cve-analyst-pack.json', 'application/json');
      if (formatName === 'markdown') {
        const md = (value) => String(value ?? '').replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replace(/[\r\n]+/g, ' ').replaceAll('|', '\\|');
        const lines = ['# SwiftIOC vulnerability brief', '', `Generated: ${stamp}`, `Records: ${enriched.length}`, '',
          '| CVE | Priority | Product | Severity | Groups | Why |', '|---|---|---|---|---|---|',
          ...enriched.map((row) => `| ${[row.cve_id, row.priority, row.product, row.severity, row.groups.join(', '), row.why].map(md).join(' | ')} |`),
          '', `Vulnerability snapshot: ${enriched[0]?.vulnerability_snapshot || 'Unavailable'}`, `Group snapshot: ${enriched[0]?.group_snapshot || 'Unavailable'}`,
          ...enriched.flatMap((row) => ['', `## ${row.cve_id}`, md(row.title), md(row.description), `Action: ${md(row.reports.cisa_kev?.required_action || 'Verify remediation with the provider.')}`,
            ...row.observations.map((entry) => `- ${md(entry.group)}: first observed ${md(entry.receipt.first_observed)}; last observed ${md(entry.receipt.last_observed)}`)]),
          '', '> Priority guides review and does not establish local exposure. Group associations are reported evidence.'];
        return downloadDetection(lines.join('\n'), 'swiftioc-cve-brief.md', 'text/markdown');
      }
      const headers = formatName === 'splunk'
        ? ['cve_id', 'vendor', 'product', 'severity', 'priority', 'exploitation_status', 'groups', 'why', 'vulnerability_snapshot', 'group_snapshot']
        : ['cve_id', 'title', 'vendor', 'product', 'severity', 'priority', 'exploitation_status', 'groups', 'sources', 'why', 'vulnerability_snapshot', 'group_snapshot'];
      const csv = [headers.map(spreadsheetCell).join(','), ...enriched.map((row) => headers.map((key) =>
        spreadsheetCell(Array.isArray(row[key]) ? row[key].join(';') : row[key])).join(','))].join('\r\n');
      return downloadDetection(csv, formatName === 'splunk' ? 'swiftioc-cve-splunk-lookup.csv' : 'swiftioc-cves.csv', 'text/csv');
    };
    const updateBulkBar = () => {
      bulkBar.hidden = selectedCves.size === 0;
      const visible = currentMatches.filter((item) => selectedCves.has(item.cve_id)).length;
      selectedCount.textContent = `${selectedCves.size.toLocaleString()} selected${visible < selectedCves.size ? ` · ${selectedCves.size - visible} outside this view` : ''}`;
      qsa('button', bulkBar).forEach((button) => { button.disabled = loading || failed; });
    };
    const toggleSelected = (id) => {
      if (selectedCves.has(id)) selectedCves.delete(id); else selectedCves.add(id);
      updateBulkBar(); render();
      const row = cards.querySelector(`[data-cve-id="${CSS.escape(id)}"]`); row?.querySelector('input[type="checkbox"]')?.focus({ preventScroll: true });
    };
    const buildDrawer = (item) => {
      const facts = dashboardCore.vulnerabilityFacts(item);
      const record = groupEvidence.get(item.cve_id.toLowerCase()) || null;
      const publicSignal = signalFor(item.cve_id);
      const observations = observationsFor(record);
      drawerTitle.textContent = item.cve_id;
      drawerBody.replaceChildren();
      addText(drawerBody, 'p', item.title && item.title !== item.cve_id ? item.title : 'Title not supplied.', 'vulnerability-title');
      addPriority(drawerBody, item, Date.now() / 1000);
      const grid = document.createElement('div'); grid.className = 'vulnerability-drawer-grid';
      [['Severity', item.reports?.nvd?.severity || 'Not supplied'], ['Vendor', item.reports?.cisa_kev?.vendor || 'Not supplied'],
        ['Product', item.reports?.cisa_kev?.product || 'Not supplied'], ['Exploitation', labels[item.exploitation_status]],
        ['Reported groups', record?.groups?.length || 0], ['Review state', isReviewed(item) ? 'Current evidence reviewed' : 'Needs review']]
        .forEach(([label, value]) => { const fact = document.createElement('div'); fact.className = 'vulnerability-drawer-fact'; addText(fact, 'span', label); addText(fact, 'strong', value); grid.appendChild(fact); });
      drawerBody.appendChild(grid);
      const actions = document.createElement('div'); actions.className = 'vulnerability-drawer-actions';
      const review = addText(actions, 'button', isReviewed(item) ? 'Mark unreviewed' : 'Mark reviewed', 'button ghost'); review.type = 'button'; review.disabled = !evidenceReady();
      review.addEventListener('click', () => { markReviewed([item], !isReviewed(item)); buildDrawer(item); });
      const copy = addText(actions, 'button', 'Copy CVE', 'button ghost'); copy.type = 'button'; copy.addEventListener('click', () => copyOrPrompt(item.cve_id, 'CVE copied.', 'Copy CVE:'));
      drawerBody.appendChild(actions);
      if (isNewSinceVisit(item)) addText(drawerBody, 'p', `Since last visit: ${dashboardCore.vulnerabilityChanges(baseline.records[item.cve_id], evidenceFor(item)).join(' · ')}`, 'vulnerability-caution');
      if (facts.rejected) addText(drawerBody, 'p', 'Rejected NVD record: review the provider record before acting.', 'vulnerability-caution');
      addText(drawerBody, 'h4', 'Description'); addText(drawerBody, 'p', item.description || 'No description supplied.');
      if (item.reports?.cisa_kev?.required_action) { addText(drawerBody, 'h4', 'CISA required action'); addText(drawerBody, 'p', item.reports.cisa_kev.required_action); }
      if (publicSignal) {
        const external = document.createElement('section'); external.className = 'today-evidence-profile';
        addText(external, 'h4', 'Additional public CVE signals');
        if (publicSignal.epss) addText(external, 'p', `FIRST EPSS: ${(publicSignal.epss.probability * 100).toFixed(1)}% estimated chance of observed exploitation activity in the next 30 days (${(publicSignal.epss.percentile * 100).toFixed(1)} percentile). Forecast only—not current exploitation, severity or local risk.`);
        const official = publicSignal.official_cve;
        if (official) {
          addText(external, 'p', `Official CVE record: ${official.status || 'status unavailable'}${official.updated_at ? ` · updated ${official.updated_at}` : ''}. ${(official.affected || []).slice(0, 5).map((part) => [part.vendor, part.product].filter(Boolean).join(' / ')).filter(Boolean).join('; ') || 'Affected-product details not supplied.'}`);
          const versions = (official.affected || []).slice(0, 5).flatMap((part) => (part.versions || []).slice(0, 4).map((version) => `${[part.vendor, part.product].filter(Boolean).join(' / ')}: ${version.status || 'status unknown'} ${version.version || ''}${version.lessThan ? ` to <${version.lessThan}` : ''}${version.lessThanOrEqual ? ` to ≤${version.lessThanOrEqual}` : ''}`));
          if (versions.length) addText(external, 'p', `Reported version statements (verify conditions with vendor): ${versions.join('; ')}`);
          if (official.cisa_ssvc?.options) addText(external, 'p', `CISA SSVC: ${Object.entries(official.cisa_ssvc.options).map(([key, value]) => `${key} ${value}`).join(' · ')}. This is a separate CISA assessment, not confirmation of the named-group report.`);
          const officialLink = addText(external, 'a', 'Open official CVE record ↗'); officialLink.href = safeHttpUrl(official.source_url) || `https://www.cve.org/CVERecord?id=${encodeURIComponent(item.cve_id)}`; officialLink.target = '_blank'; officialLink.rel = 'noopener noreferrer';
        }
        drawerBody.appendChild(external);
      }
      addText(drawerBody, 'h4', 'Evidence timeline');
      const timeline = document.createElement('ol'); timeline.className = 'vulnerability-timeline';
      dashboardCore.vulnerabilityTimeline(item, record, observations).forEach((event) => {
        const li = document.createElement('li'); const time = addText(li, 'time', new Date(event.time * 1000).toLocaleString());
        time.dateTime = new Date(event.time * 1000).toISOString(); addText(li, 'strong', event.label); addText(li, 'span', ` · ${event.source}`); timeline.appendChild(li);
      });
      if (!timeline.childElementCount) addText(timeline, 'li', 'No valid provider timeline dates are available.');
      drawerBody.appendChild(timeline);
      if (record?.groups?.length) {
        addText(drawerBody, 'h4', 'Reported ransomware group associations');
        const chips = document.createElement('div'); chips.className = 'vulnerability-group-chips';
        record.groups.forEach((group) => { const link = addText(chips, 'a', group); link.href = window.SwiftIOCGroupIntel.url(group, 'cves'); });
        drawerBody.appendChild(chips);
        addText(drawerBody, 'p', 'Reported association only; this does not establish active exploitation, attribution, or exposure in your environment.');
      }
      addReport(drawerBody, 'CISA KEV evidence & action', item.reports?.cisa_kev, [
        ['vendor', 'Vendor'], ['product', 'Product'], ['description', 'CISA description'], ['date_added', 'Added to catalog'],
        ['catalog_checked_at', 'Catalog checked'], ['required_action', 'Required action'], ['due_date', 'Federal directive due date'], ['ransomware_use', 'Known ransomware campaign use'], ['notes', 'Notes'],
      ]);
      addReport(drawerBody, 'NVD publication & severity', item.reports?.nvd, [
        ['published_at', 'Published'], ['modified_at', 'Modified'], ['status', 'Status'], ['severity', 'Severity'], ['description', 'NVD description'],
      ]);
      if (window.SwiftIOCToday) {
        const profile = window.SwiftIOCToday.evidenceProfile(item, groupModel, snapshotTime == null ? null : new Date(snapshotTime * 1000).toISOString());
        const quality = document.createElement('section'); quality.className = 'today-evidence-profile';
        addText(quality, 'h4', 'Evidence quality & limitations');
        addText(quality, 'p', `Vulnerability snapshot: ${profile.vulnerabilityFreshness} · Group snapshot: ${profile.groupFreshness}. Freshness windows: 48h / 72h; not attack dates.`);
        profile.claims.forEach((claim) => { addText(quality, 'h5', claim.source); addText(quality, 'p', `${claim.finding} ${claim.boundary}`); });
        addText(quality, 'p', profile.corroboration);
        const gaps = document.createElement('ul'); profile.gaps.forEach((gap) => addText(gaps, 'li', gap)); quality.appendChild(gaps);
        drawerBody.appendChild(quality);
      }
      if (!item.reports?.cisa_kev && !item.reports?.nvd && safeHttpUrl(item.reference)) {
        const link = addText(drawerBody, 'a', 'Open authoritative CVE record ↗'); link.href = safeHttpUrl(item.reference); link.target = '_blank'; link.rel = 'noopener noreferrer';
      }
      if (record) {
        const link = addText(drawerBody, 'a', 'Open group evidence map ↗'); link.href = `groups.html#${new URLSearchParams({ view: 'cves', q: item.cve_id })}`;
      }
      addText(drawerBody, 'p', `Sources: ${(item.sources || []).join(', ') || 'Not supplied'}`, 'vulnerability-meta');
    };
    const openDrawer = (item) => {
      if (!item) return;
      if (!drawer.open) drawerItems = [...currentMatches];
      const index = drawerItems.findIndex((entry) => entry.cve_id === item.cve_id);
      if (index < 0) return;
      keyboardIndex = currentPageItems.findIndex((entry) => entry.cve_id === item.cve_id);
      buildDrawer(item);
      drawerPosition.textContent = `${index + 1} of ${drawerItems.length}`;
      drawerPrevious.disabled = index === 0; drawerNext.disabled = index + 1 >= drawerItems.length;
      drawer.dataset.index = String(index);
      drawer.dataset.cveId = item.cve_id;
      if (!drawer.open) drawer.showModal();
      drawerBody.scrollTop = 0;
    };
    const briefingKey = 'swiftioc-cve-briefing-v1';
    let briefing = dashboardCore.emptyBriefing();
    let briefingNotice = '';
    let lastBriefingResults = [];
    try {
      const saved = window.localStorage.getItem(briefingKey);
      if (saved) {
        const valid = dashboardCore.normaliseBriefing(JSON.parse(saved));
        if (valid) briefing = valid;
        else briefingNotice = 'Saved briefing was incompatible. Set up a fresh watchlist; no change alerts were inferred.';
      }
    } catch {
      briefingNotice = 'Saved briefing could not be read. A fresh baseline is required; preferences may only last for this tab.';
    }
    if (briefing.watches.length) view = 'briefing';
    const briefingSettings = qs('[data-briefing-settings]', root);
    const briefingForm = qs('[data-briefing-form]', root);
    const briefingVendor = qs('[data-briefing-vendor]', root);
    const briefingProduct = qs('[data-briefing-product]', root);
    const briefingWatches = qs('[data-briefing-watches]', root);
    const briefingNote = qs('[data-briefing-note]', root);
    const briefingTools = qs('[data-briefing-tools]', root);
    const briefingTriage = qs('[data-briefing-triage]', root);
    const briefingExport = qs('[data-briefing-export]', root);
    const canAcknowledge = () => !loading && !failed && snapshotTime !== null
      && snapshotTime <= Date.now() / 1000 && (briefing.snapshotAt === null || snapshotTime >= briefing.snapshotAt);
    const saveBriefing = (next) => {
      const valid = dashboardCore.normaliseBriefing(next);
      if (!valid) {
        briefingNotice = 'This watchlist exceeds the 5,000-record baseline limit. Narrow the vendors or products you follow.';
        return false;
      }
      briefing = valid;
      try {
        window.localStorage.setItem(briefingKey, JSON.stringify(briefing));
        briefingNotice = '';
      } catch {
        briefingNotice = 'Browser storage is unavailable or full. Changes are kept for this tab only; export your briefing before leaving.';
      }
      window.dispatchEvent(new CustomEvent('swiftioc:briefing-change', { detail: briefing }));
      return true;
    };
    const updateBriefingControls = () => {
      const ready = canAcknowledge();
      briefingTools.hidden = view !== 'briefing';
      briefingExport.disabled = !ready || !lastBriefingResults.length;
      briefingTriage.disabled = loading || failed;
      briefingForm.querySelector('button').disabled = !ready || briefing.watches.length >= 20;
      briefingVendor.disabled = briefingProduct.disabled = !ready;
      const note = briefingNotice || (loading ? 'Loading evidence before establishing a baseline…' : failed
        ? 'Collection unavailable. Your saved watches and review baseline are unchanged.'
        : !ready ? 'This snapshot is older than your baseline or dated in the future. Review and export are paused.'
        : !briefing.watches.length ? 'Follow a vendor or product to start. The first valid snapshot establishes a baseline without historical change alerts.'
        : briefing.snapshotAt === null ? 'No matching structured records yet. The first matching snapshot will establish a baseline without historical alerts.'
        : `Latest baseline/review snapshot ${new Date(briefing.snapshotAt * 1000).toLocaleString()}. Each CVE keeps its last acknowledged evidence. Product matches indicate potential relevance, not confirmed exposure.`);
      briefingNote.textContent = note;
      briefingWatches.replaceChildren(...briefing.watches.map((watch) => {
        const li = document.createElement('li');
        const label = document.createElement('span');
        label.textContent = watch.vendor + (watch.product ? ` / ${watch.product}` : ' / all products');
        const remove = document.createElement('button');
        remove.type = 'button'; remove.className = 'button ghost';
        remove.textContent = 'Remove'; remove.setAttribute('aria-label', `Remove watch: ${label.textContent}`);
        remove.disabled = !ready;
        remove.addEventListener('click', () => {
          const watches = briefing.watches.filter((entry) => dashboardCore.watchKey(entry) !== dashboardCore.watchKey(watch));
          saveBriefing(dashboardCore.seedBriefing(items, { ...briefing, watches }, snapshotTime));
          page = 0; render();
        });
        li.append(label, remove); return li;
      }));
      const vendors = [...new Set(items.map((item) => item.reports?.cisa_kev?.vendor).filter((value) => typeof value === 'string'))].sort();
      qs('[data-briefing-vendors]', root).replaceChildren(...vendors.map((vendor) => {
        const option = document.createElement('option'); option.value = vendor; return option;
      }));
    };
    const render = () => {
      const now = Date.now() / 1000;
      const briefingEntries = dashboardCore.buildBriefing(items, briefing, snapshotTime);
      const briefById = new Map(briefingEntries.map((entry) => [entry.item.cve_id, entry]));
      const existingIds = new Set(items.map((item) => item.cve_id.toLowerCase()));
      const includeGroupOnlyRecords = view === 'group-linked' || groupOnly.checked || groupFilter.value || comparisonGroups.length;
      root.dataset.vulnerabilityActiveView = view;
      root.dataset.vulnerabilityGroupMode = String(Boolean(includeGroupOnlyRecords));
      const groupSupplement = [...groupEvidence.values()]
        .filter((record) => !existingIds.has(record.value.toLowerCase()))
        .map((record) => ({ cve_id: record.value, title: signalFor(record.value)?.official_cve?.description?.slice(0, 110) || record.value,
          description: signalFor(record.value)?.official_cve?.description || 'Reported by ransomware.live, but detailed CISA/NVD evidence is not present in the current retained SwiftIOC vulnerability collection. Verify affected products, versions, severity, and remediation with an authoritative vulnerability record.',
          exploitation_status: 'not_established', sources: ['ransomware.live'], reports: {},
          reference: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(record.value)}`,
        }));
      allCurrentItems = [...items, ...groupSupplement];
      if (comparisonGroups.length && groupModel) {
        comparisonIds = new Set([...groupEvidence.values()].filter((record) => {
          const count = comparisonGroups.filter((group) => record.groups.includes(group)).length;
          return comparisonMode === 'shared' ? count === comparisonGroups.length : comparisonMode === 'unique' ? count === 1 : count > 0;
        }).map((record) => record.value));
        comparisonLabel = `${comparisonMode}: ${comparisonGroups.join(' + ')}`;
      }
      const filterItems = includeGroupOnlyRecords ? allCurrentItems : items;
      const eligible = dashboardCore.filterVulnerabilities(filterItems, search.value, filter.value, {
        view, includeRejected: view === 'briefing' || includeRejected.checked, now,
        groupEvidence, group: groupFilter.value, groupOnly: groupOnly.checked,
      });
      const eligibleIds = new Set(eligible.map((item) => item.cve_id));
      lastBriefingResults = !loading && !failed ? briefingEntries.filter((entry) => eligibleIds.has(entry.item.cve_id) && (briefingTriage.value === 'all' || (briefingTriage.value === 'new' ? entry.changes.length > 0 : briefingTriage.value === 'unreviewed' ? ['unreviewed', 'new'].includes(entry.triage) : entry.triage === briefingTriage.value))) : [];
      let matches = view === 'briefing' ? lastBriefingResults.map((entry) => entry.item) : eligible;
      if (comparisonIds) matches = matches.filter((item) => comparisonIds.has(item.cve_id));
      matches = matches.filter((item) => (!vendorFilter || item.reports?.cisa_kev?.vendor === vendorFilter)
        && (!productFilter || item.reports?.cisa_kev?.product === productFilter)
        && (severityFilter.value === 'all' || (item.reports?.nvd?.severity || 'unknown').toLowerCase() === severityFilter.value)
        && (changeFilter.value === 'all' || (changeFilter.value === 'changed' ? isNewSinceVisit(item) : changeFilter.value === 'reviewed' ? isReviewed(item) : !isReviewed(item))));
      tierStrip.replaceChildren();
      [['all', 'All priorities'], ['act', 'Act now'], ['investigate', 'Investigate'], ['monitor', 'Monitor'], ['context', 'Context only']].forEach(([key, label]) => {
        const count = key === 'all' ? matches.length : matches.filter((item) => priorityFor(item, now).key === key).length;
        const button = addText(tierStrip, 'button', `${label} · ${count}`, 'button ghost'); button.type = 'button';
        button.setAttribute('aria-pressed', String(tierFilter === key)); button.disabled = loading || failed;
        button.addEventListener('click', () => { tierFilter = key; page = 0; render(); });
      });
      if (tierFilter !== 'all') matches = matches.filter((item) => priorityFor(item, now).key === tierFilter);
      currentMatches = matches;
      lastGroupResults = matches.filter((item) => groupEvidence.has(item.cve_id.toLowerCase()));
      updateBriefingControls();
      updateSavedViews();
      layoutButtons.forEach((button) => button.setAttribute('aria-pressed', String(button.dataset.vulnerabilityLayout === layout)));
      exportPack.disabled = loading || failed || !matches.length;
      saveViewButton.disabled = loading || failed || !groupModel;
      savedViewsSelect.disabled = loading || failed || !groupModel;
      qs('[data-vulnerability-select-page]', root).disabled = loading || failed || !matches.length;
      renderFilterChips();
      renderInsights(matches);
      updateBulkBar();
      const rejectedCount = filterItems.filter((item) => dashboardCore.vulnerabilityFacts(item, now).rejected).length;
      views.forEach((button) => {
        button.setAttribute('aria-pressed', String(button.dataset.vulnerabilityView === view));
        button.disabled = loading || (button.dataset.vulnerabilityView === 'group-linked' && (!groupModel || groupFailed));
      });
      help.textContent = viewHelp[view];
      extraView.value = ['ransomware', 'kev30', 'published7', 'updated7'].includes(view) ? view : '';
      extraView.disabled = loading;
      const linkedInCollection = items.filter((item) => groupEvidence.has(item.cve_id.toLowerCase())).length;
      const linkedTotal = groupEvidence.size;
      if (groupCount) groupCount.textContent = groupModel ? linkedTotal.toLocaleString() : '';
      groupFilter.disabled = loading || !groupModel || groupFailed;
      groupOnly.disabled = loading || !groupModel || groupFailed || view === 'group-linked';
      groupOnly.closest('label').hidden = view === 'group-linked';
      groupExport.disabled = loading || failed || !lastGroupResults.length;
      groupStatus.textContent = groupFailed
        ? 'Group evidence is temporarily unavailable. CISA and NVD vulnerability views still work normally.'
        : !groupModel ? 'Loading the published ransomware.live evidence snapshot…'
        : `${linkedTotal.toLocaleString()} reported CVEs · ${linkedInCollection.toLocaleString()} enriched in SwiftIOC · ${Math.max(0, linkedTotal - linkedInCollection).toLocaleString()} need provider details · Snapshot ${new Date(groupModel.generatedAt).toLocaleString()} · Local filtering uses 0 API calls.`;
      includeRejected.closest('label').hidden = view === 'briefing';
      includeRejected.disabled = loading;
      freshness.hidden = loading || failed || snapshotTime == null || (now - snapshotTime >= 0 && now - snapshotTime <= 86400);
      freshness.textContent = snapshotTime > now ? 'Snapshot timestamp is in the future. Check the collector clock before treating this data as current.'
        : 'Snapshot is over 24 hours old. Recent views may be incomplete; refresh and check run diagnostics. Provider dates below describe their own records.';
      const pages = Math.ceil(matches.length / pageSize());
      page = Math.min(page, Math.max(0, pages - 1));
      cards.replaceChildren();
      cards.classList.toggle('is-table', layout === 'table');
      previous.disabled = loading || page === 0;
      next.disabled = loading || page + 1 >= pages;
      pageLabel.textContent = `Page ${pages ? page + 1 : 0} of ${pages}`;
      refresh.disabled = loading;
      search.disabled = filter.disabled = loading;
      status.textContent = loading ? 'Loading the vulnerability collection…' : failed
        ? 'Collection unavailable. Refresh to retry; no previous results are displayed.'
        : `${matches.length} of ${items.length} CVEs · ${matches.filter((item) => item.exploitation_status === 'known_exploited').length} matching with CISA KEV evidence${!includeRejected.checked && rejectedCount ? ` · ${rejectedCount} rejected records hidden` : ''} · Snapshot ${generatedAt}${!matches.length ? ' · No matching vulnerabilities.' : ''}`;
      if (view === 'briefing' && !loading && !failed) status.textContent = `${matches.length} watched CVEs in this view · ${lastBriefingResults.filter((entry) => entry.changes.length).length} with new evidence · Snapshot ${generatedAt}${!matches.length ? ' · No matches. Check your watches and filters.' : ''}`;
      if ((view === 'group-linked' || groupOnly.checked || groupFilter.value) && !loading && !failed && groupModel) {
        const withoutDetails = matches.filter((item) => !existingIds.has(item.cve_id.toLowerCase())).length;
        status.textContent = `${matches.length} group-linked CVEs in this view · ${matches.filter((item) => item.exploitation_status === 'known_exploited').length} with CISA KEV evidence · ${withoutDetails} need additional provider details · Group snapshot ${new Date(groupModel.generatedAt).toLocaleString()}${!matches.length ? ' · No matches. Try another group or filter.' : ''}`;
      }
      if (loading || failed) { currentPageItems = []; if (drawer.open) drawer.close(); return; }
      if (!visitStored && evidenceReady()) {
        const groupAt = Date.parse(groupModel.generatedAt);
        if (!baseline || (snapshotTime >= baseline.snapshotAt && groupAt >= baseline.groupAt)) {
          const nextBaseline = { version: 2, snapshotAt: snapshotTime, groupAt, records: Object.fromEntries(allCurrentItems.slice(0, 10000).map((item) => [item.cve_id, evidenceFor(item)])) };
          if (!baseline) baseline = nextBaseline;
          try { localStorage.setItem(baselineKey, JSON.stringify(nextBaseline)); visitStored = true; }
          catch { storageNote.textContent = 'Changes can be compared for this tab only; browser storage is unavailable or full.'; }
        }
      }
      currentPageItems = matches.slice(page * pageSize(), (page + 1) * pageSize());
      keyboardIndex = Math.min(keyboardIndex, currentPageItems.length - 1);
      if (layout === 'table') {
        const wrap = document.createElement('div'); wrap.className = 'vulnerability-table-wrap';
        const table = document.createElement('table'); table.className = 'vulnerability-table';
        const caption = addText(table, 'caption', 'Filtered vulnerability results', 'sr-only');
        caption.textContent = `${matches.length} filtered vulnerability results`;
        const head = document.createElement('thead'); const headRow = document.createElement('tr');
        ['Select', 'CVE / title', 'Priority', 'Severity', 'Product', 'Evidence', 'Groups', 'Key date', 'Review'].forEach((label) => { const th = addText(headRow, 'th', label); th.scope = 'col'; });
        head.appendChild(headRow); table.appendChild(head);
        const body = document.createElement('tbody');
        currentPageItems.forEach((item, index) => {
          const facts = dashboardCore.vulnerabilityFacts(item, now);
          const record = groupEvidence.get(item.cve_id.toLowerCase()) || null;
          const row = document.createElement('tr'); row.dataset.cveId = item.cve_id;
          row.tabIndex = 0;
          if (index === keyboardIndex) row.classList.add('is-keyboard-active');
          const selectCell = document.createElement('td'); const checkbox = document.createElement('input');
          checkbox.type = 'checkbox'; checkbox.checked = selectedCves.has(item.cve_id); checkbox.setAttribute('aria-label', `Select ${item.cve_id}`);
          checkbox.addEventListener('click', (event) => event.stopPropagation());
          checkbox.addEventListener('change', () => toggleSelected(item.cve_id)); selectCell.appendChild(checkbox); row.appendChild(selectCell);
          const identity = document.createElement('td'); addText(identity, 'strong', item.cve_id);
          addText(identity, 'span', item.title && item.title !== item.cve_id ? item.title : 'Title not supplied', 'vulnerability-table-title'); row.appendChild(identity);
          if (isNewSinceVisit(item)) addText(identity, 'span', 'Changed since last visit', 'vulnerability-signal vulnerability-new-badge');
          if (isReviewed(item)) addText(identity, 'span', 'Reviewed', 'vulnerability-signal');
          const priorityCell = document.createElement('td'); addPriority(priorityCell, item, now); row.appendChild(priorityCell);
          addText(row, 'td', item.reports?.nvd?.severity || 'Not supplied');
          addText(row, 'td', item.reports?.cisa_kev?.product || 'Not supplied');
          addText(row, 'td', item.exploitation_status === 'known_exploited' ? 'CISA KEV' : labels[item.exploitation_status]);
          addText(row, 'td', record?.groups?.join(', ') || '—', 'vulnerability-table-groups');
          addText(row, 'td', day(facts.added ?? facts.published));
          const actionCell = document.createElement('td'); const open = addText(actionCell, 'button', 'Review', 'button ghost');
          open.type = 'button'; open.addEventListener('click', (event) => { event.stopPropagation(); openDrawer(item); }); row.appendChild(actionCell);
          row.addEventListener('click', () => openDrawer(item)); body.appendChild(row);
        });
        table.appendChild(body); wrap.appendChild(table); cards.appendChild(wrap);
        return;
      }
      currentPageItems.forEach((item, index) => {
        const card = document.createElement('article');
        card.className = 'discovery-card vulnerability-card';
        card.dataset.cveId = item.cve_id;
        card.dataset.exploitation = item.exploitation_status;
        card.dataset.reviewed = String(isReviewed(item));
        card.tabIndex = 0;
        if (index === keyboardIndex) card.classList.add('is-keyboard-active');
        const selectLabel = document.createElement('label'); selectLabel.className = 'vulnerability-card-select';
        const select = document.createElement('input'); select.type = 'checkbox'; select.checked = selectedCves.has(item.cve_id);
        select.setAttribute('aria-label', `Select ${item.cve_id}`); select.addEventListener('change', () => toggleSelected(item.cve_id));
        selectLabel.append(select, document.createTextNode('Select')); card.appendChild(selectLabel);
        addText(card, 'p', labels[item.exploitation_status], 'vulnerability-evidence');
        addText(card, 'h3', item.cve_id);
        if (view === 'briefing') {
          const entry = briefById.get(item.cve_id);
          addText(card, 'p', 'Potentially relevant to your watchlist', 'briefing-match');
          addText(card, 'p', entry.changes.length ? entry.changes.join(' · ') : 'No material changes since your baseline or last review.', entry.changes.length ? 'vulnerability-caution' : 'vulnerability-meta');
          const triageLabel = document.createElement('label');
          triageLabel.className = 'briefing-triage-label'; triageLabel.textContent = 'Review status';
          const triageSelect = document.createElement('select');
          triageSelect.setAttribute('aria-label', `Review status for ${item.cve_id}`);
          for (const [value, label] of [['unreviewed', 'Not reviewed'], ['investigating', 'Investigating'], ['reviewed', 'Reviewed']]) {
            const option = document.createElement('option'); option.value = value; option.textContent = label; triageSelect.appendChild(option);
          }
          triageSelect.value = entry.triage === 'new' ? 'unreviewed' : entry.triage;
          triageSelect.disabled = !canAcknowledge();
          triageSelect.addEventListener('change', () => {
            if (!canAcknowledge()) return;
            const prior = briefing.records[item.cve_id];
            saveBriefing({ ...briefing, snapshotAt: snapshotTime, records: { ...briefing.records,
              [item.cve_id]: { evidence: triageSelect.value === 'reviewed' ? dashboardCore.briefingEvidence(item) : prior?.evidence || null, triage: triageSelect.value },
            } });
            render();
          });
          triageLabel.appendChild(triageSelect); card.appendChild(triageLabel);
        }
        if (item.title && item.title !== item.cve_id) addText(card, 'p', item.title, 'vulnerability-title');
        const kev = item.reports?.cisa_kev;
        const nvd = item.reports?.nvd;
        const facts = dashboardCore.vulnerabilityFacts(item, now);
        const groupRecord = groupEvidence.get(item.cve_id.toLowerCase()) || null;
        const showGroupDetails = groupRecord && (view === 'group-linked' || groupOnly.checked || groupFilter.value);
        addPriority(card, item, now);
        const timeline = document.createElement('div');
        timeline.className = 'vulnerability-dates';
        if (kev) addText(timeline, 'p', `Added to KEV: ${day(facts.added)}`);
        addText(timeline, 'p', `NVD published: ${day(facts.published)}`);
        if (facts.modified != null) addText(timeline, 'p', `NVD updated: ${day(facts.modified)}`);
        card.appendChild(timeline);
        const signals = document.createElement('div');
        signals.className = 'vulnerability-signal-row';
        if (isNewSinceVisit(item)) addText(signals, 'span', 'Changed since last visit', 'vulnerability-signal vulnerability-new-badge');
        if (isReviewed(item)) addText(signals, 'span', 'Reviewed locally', 'vulnerability-signal');
        if (groupRecord) addText(card, 'p', `Groups: ${groupRecord.groups.slice(0, 3).join(', ')}${groupRecord.groups.length > 3 ? ` +${groupRecord.groups.length - 3}` : ''}`, 'vulnerability-group-preview');
        if (showGroupDetails && !groupRecord.matched) addText(signals, 'span', 'Group-only record · provider details needed', 'vulnerability-signal');
        if (showGroupDetails && groupRecord.recentChange) addText(signals, 'span', groupRecord.recentChange.action === 'returned'
          ? 'Returned association' : groupRecord.recentChange.action === 'added' ? 'New association' : 'New SwiftIOC match', 'vulnerability-signal');
        if (signals.childElementCount) card.appendChild(signals);
        if (showGroupDetails) {
          const evidence = document.createElement('details');
          evidence.className = 'vulnerability-group-evidence';
          const previewGroups = groupRecord.groups.slice(0, 2).join(', ');
          const remainingGroups = Math.max(0, groupRecord.groups.length - 2);
          addText(evidence, 'summary', `Group evidence · ${previewGroups}${remainingGroups ? ` +${remainingGroups}` : ''}`);
          const evidenceBody = document.createElement('div');
          evidenceBody.className = 'vulnerability-group-evidence-body';
          addText(evidence, 'p', `${groupRecord.groups.length} reported ${groupRecord.groups.length === 1 ? 'group association' : 'group associations'} · ${groupRecord.matched ? 'Exact CVE also exists in SwiftIOC' : 'No exact CVE match in the current SwiftIOC collection'}.`);
          const chips = document.createElement('div');
          chips.className = 'vulnerability-group-chips';
          groupRecord.groups.forEach((group) => {
            const link = addText(chips, 'a', group);
            link.href = window.SwiftIOCGroupIntel.url(group, 'cves');
            link.title = `Open reported evidence for ${group}`;
          });
          evidence.appendChild(chips);
          const receipts = groupRecord.groups.map((group) => ({ group,
            receipt: window.SwiftIOCGroupIntel.receipt(groupModel, groupRecord, group),
          })).filter((entry) => entry.receipt);
          const first = receipts.map((entry) => Date.parse(entry.receipt.first_observed)).filter(Number.isFinite);
          const last = receipts.map((entry) => Date.parse(entry.receipt.last_observed)).filter(Number.isFinite);
          if (first.length || last.length) addText(evidence, 'p', `First observed locally: ${first.length ? new Date(Math.min(...first)).toLocaleString() : 'Unknown'} · Last confirmed in snapshot: ${last.length ? new Date(Math.max(...last)).toLocaleString() : 'Unknown'}.`);
          if (groupRecord.recentChange) addText(evidence, 'p', `${groupRecord.recentChange.action === 'returned' ? 'Association returned' : groupRecord.recentChange.action === 'added' ? 'Association added' : 'Now matches SwiftIOC'}: ${new Date(groupRecord.recentChange.at).toLocaleString()} (${groupRecord.recentChange.group}).`);
          addText(evidence, 'p', 'Reported association only; this does not establish active exploitation or exposure in your environment.');
          const mapLink = addText(evidence, 'a', 'Open CVE in group evidence map ↗');
          mapLink.href = `groups.html#${new URLSearchParams({ view: 'cves', q: item.cve_id })}`;
          [...evidence.children].filter((child) => child !== evidence.firstElementChild).forEach((child) => evidenceBody.appendChild(child));
          evidence.appendChild(evidenceBody);
          card.appendChild(evidence);
        }
        if (facts.rejected) addText(card, 'p', 'Rejected by NVD · review the provider record before acting.', 'vulnerability-caution');
        if (item.exploitation_status === 'known_exploited' && (facts.checked == null || now - facts.checked > 86400)) {
          addText(card, 'p', `Historical KEV evidence · catalog check ${facts.checked == null ? 'unknown' : day(facts.checked)}. Refresh to verify current coverage.`, 'vulnerability-caution');
        }
        if (kev?.required_action && !showGroupDetails) addText(card, 'p', `CISA action: ${kev.required_action}`, 'vulnerability-action');
        addText(card, 'p', `Severity: ${nvd?.severity || 'Not supplied'} · ${kev?.product || 'Product not supplied'}${nvd?.status ? ` · NVD: ${nvd.status}` : ''}`, 'vulnerability-meta');
        // Keep long provider descriptions available without making cards unbounded.
        const summary = document.createElement('details');
        addText(summary, 'summary', 'Read description');
        addText(summary, 'p', item.description || 'No description supplied.');
        card.appendChild(summary);
        addReport(card, 'CISA KEV evidence & action', kev, [
          ['vendor', 'Vendor'], ['product', 'Product'], ['description', 'CISA description'],
          ['date_added', 'Added to catalog'], ['catalog_checked_at', 'Catalog checked'],
          ['required_action', 'Required action'], ['due_date', 'CISA due date (federal directive)'],
          ['ransomware_use', 'Known ransomware campaign use'], ['notes', 'Notes'],
        ]);
        addReport(card, 'NVD publication & severity', nvd, [
          ['published_at', 'Published'], ['modified_at', 'Modified'], ['status', 'NVD status'],
          ['severity', 'Severity'], ['description', 'NVD description'],
        ]);
        const footer = document.createElement('footer');
        footer.className = 'vulnerability-card-footer';
        addText(footer, 'p', `Sources: ${item.sources.join(', ') || 'Not supplied'}`, 'vulnerability-meta');
        if (!kev && !nvd) {
          const reference = safeHttpUrl(item.reference);
          if (reference) {
            const link = addText(footer, 'a', 'Open source ↗', 'vulnerability-meta');
            link.href = reference;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
          }
        }
        const copy = addText(card, 'button', 'Copy CVE', 'button ghost');
        copy.type = 'button';
        copy.addEventListener('click', () => copyOrPrompt(item.cve_id, 'CVE copied.', 'Copy this CVE:'));
        const open = addText(footer, 'button', 'Review details', 'button ghost vulnerability-open');
        open.type = 'button'; open.addEventListener('click', () => openDrawer(item));
        footer.appendChild(copy);
        card.appendChild(footer);
        // Complete provider and group evidence is available in the shared drawer.
        cards.appendChild(card);
      });
    };
    const load = async () => {
      loading = true;
      failed = false;
      items = [];
      snapshotTime = null;
      window.dispatchEvent(new CustomEvent('swiftioc:vulnerability-snapshot', { detail: null }));
      page = 0;
      render();
      const controller = new AbortController();
      const timer = window.setTimeout(() => controller.abort(), 20000);
      try {
        const response = await fetch(resolveIocUrl('collections/vulnerabilities.json'), { cache: 'no-cache', signal: controller.signal });
        if (!response.ok) throw new Error('Collection unavailable');
        const data = await response.json();
        if (data.schema_version !== 1 || !Array.isArray(data.items) || typeof data.generated_at !== 'string' || !Number.isFinite(Date.parse(data.generated_at))) throw new Error('Invalid collection');
        const seen = new Set();
        for (const item of data.items) {
          if (!item || typeof item.cve_id !== 'string' || !/^CVE-[0-9]{4}-[0-9]{4,19}$/.test(item.cve_id) || seen.has(item.cve_id)
            || !Object.hasOwn(labels, item.exploitation_status) || !Array.isArray(item.sources)
            || !item.sources.every((source) => typeof source === 'string')
            || !item.reports || typeof item.reports !== 'object' || Array.isArray(item.reports)) throw new Error('Invalid CVE record');
          seen.add(item.cve_id);
        }
        items = data.items;
        snapshotTime = Date.parse(data.generated_at) / 1000;
        generatedAt = new Date(data.generated_at).toLocaleString();
        if (briefing.watches.some((watch) => !watch.ready) && snapshotTime <= Date.now() / 1000 && (briefing.snapshotAt === null || snapshotTime >= briefing.snapshotAt)) saveBriefing(dashboardCore.seedBriefing(items, briefing, snapshotTime));
      } catch (error) {
        items = [];
        failed = true;
      } finally {
        window.clearTimeout(timer);
        loading = false;
        window.dispatchEvent(new CustomEvent('swiftioc:vulnerability-snapshot', {
          detail: !failed && snapshotTime <= Date.now() / 1000 ? { items, generated_at: new Date(snapshotTime * 1000).toISOString() } : null,
        }));
        render();
        reviewLinkedCve();
      }
    };
    briefingForm.addEventListener('submit', (event) => {
      event.preventDefault();
      if (!canAcknowledge() || briefing.watches.length >= 20) return;
      const watch = { vendor: briefingVendor.value.trim(), product: briefingProduct.value.trim() };
      if (!watch.vendor) return;
      if (briefing.watches.some((entry) => dashboardCore.watchKey(entry) === dashboardCore.watchKey(watch))) {
        briefingNotice = 'That vendor/product is already followed.'; updateBriefingControls(); return;
      }
      const next = dashboardCore.seedBriefing(items, { ...briefing, watches: [...briefing.watches, watch] }, snapshotTime);
      if (saveBriefing(next)) { view = 'briefing'; page = 0; briefingProduct.value = ''; }
      render();
    });
    qs('[data-briefing-clear]', root).addEventListener('click', () => {
      saveBriefing(dashboardCore.emptyBriefing()); page = 0; render();
    });
    briefingTriage.addEventListener('change', () => { page = 0; render(); });
    briefingVendor.addEventListener('input', () => {
      const products = [...new Set(items.filter((item) =>
        dashboardCore.matchesWatch(item, { vendor: briefingVendor.value.trim(), product: '' }))
        .map((item) => item.reports.cisa_kev.product).filter((value) => typeof value === 'string'))].sort();
      qs('[data-briefing-products]', root).replaceChildren(...products.map((product) => {
        const option = document.createElement('option'); option.value = product; return option;
      }));
    });
    briefingExport.addEventListener('click', () => {
      if (!canAcknowledge() || !lastBriefingResults.length) return;
      downloadDetection(JSON.stringify({ schema_version: 1, snapshot_at: new Date(snapshotTime * 1000).toISOString(),
        baseline_at: briefing.snapshotAt, scope: 'Current filtered watchlist; potential relevance, not confirmed exposure.',
        watches: briefing.watches, items: lastBriefingResults.map(({ item, changes, triage }) => ({
          cve_id: item.cve_id, title: item.title, exploitation_status: item.exploitation_status,
          changes, triage, reports: item.reports,
        })),
      }, null, 2), 'swiftioc-personal-cve-briefing.json', 'application/json');
    });
    groupExport.addEventListener('click', () => {
      if (!lastGroupResults.length || !groupModel) return;
      const exported = lastGroupResults.map((item) => {
        const record = groupEvidence.get(item.cve_id.toLowerCase());
        return { ...item, ransomware_live: {
          groups: record.groups, in_swiftioc: record.matched,
          evidence_label: 'Reported association; current use and local exposure are not established.',
          recent_change: record.recentChange || null, observations: record.groups.map((group) => ({ group,
            receipt: window.SwiftIOCGroupIntel.receipt(groupModel, record, group),
          })),
        } };
      });
      downloadDetection(JSON.stringify({ schema_version: 1, generated_at: new Date().toISOString(),
        source_snapshot_at: groupModel.generatedAt, filters: { view, group: groupFilter.value || null,
          only_group_linked: view === 'group-linked' || groupOnly.checked, search: search.value, exploitation: filter.value },
        limitations: ['Reported group associations do not establish current exploitation or local exposure.',
          'A SwiftIOC match is an exact collection match, not independent corroboration.'], items: exported,
      }, null, 2), 'swiftioc-group-linked-cves.json', 'application/json');
    });
    layoutButtons.forEach((button) => button.addEventListener('click', () => {
      layout = button.dataset.vulnerabilityLayout;
      page = 0; keyboardIndex = -1; storeWorkspace(); render();
    }));
    saveViewButton.addEventListener('click', () => {
      const suggested = `${view === 'group-linked' ? 'Group-linked' : view === 'exploited' ? 'Known exploited' : 'CVE'}${groupFilter.value ? ` · ${groupFilter.value}` : ''}${search.value.trim() ? ` · ${search.value.trim()}` : ''}`;
      const name = window.prompt('Name this saved vulnerability view:', suggested)?.trim();
      if (!name) return;
      const clean = name.slice(0, 60);
      const existing = savedViews.findIndex((entry) => entry.name.toLowerCase() === clean.toLowerCase());
      const entry = { name: clean, state: captureView() };
      if (existing >= 0) savedViews[existing] = entry; else savedViews = [...savedViews, entry].slice(-12);
      storeWorkspace(); updateSavedViews(); savedViewsSelect.value = String(existing >= 0 ? existing : savedViews.length - 1);
      deleteViewButton.disabled = false; showToast(`Saved view: ${clean}`);
    });
    savedViewsSelect.addEventListener('change', () => {
      deleteViewButton.disabled = savedViewsSelect.value === '';
      if (savedViewsSelect.value !== '') applyView(savedViews[Number(savedViewsSelect.value)]?.state);
    });
    deleteViewButton.addEventListener('click', () => {
      const index = Number(savedViewsSelect.value);
      if (!Number.isInteger(index) || !savedViews[index]) return;
      const name = savedViews[index].name; savedViews.splice(index, 1); storeWorkspace(); savedViewsSelect.value = ''; updateSavedViews();
      showToast(`Deleted saved view: ${name}`);
    });
    exportPack.addEventListener('click', () => {
      const scoped = currentMatches;
      if (loading || failed || !scoped.length) return;
      if (exportRows(scoped, exportFormat.value)) showToast(`Exported ${scoped.length.toLocaleString()} CVEs.`);
    });
    qs('[data-vulnerability-copy-selected]', root).addEventListener('click', () => {
      copyOrPrompt([...selectedCves].sort().join('\n'), 'Selected CVE IDs copied.', 'Copy these CVE IDs:');
    });
    qs('[data-vulnerability-clear-selected]', root).addEventListener('click', () => { selectedCves.clear(); render(); });
    qs('[data-vulnerability-review-selected]', root).addEventListener('click', () => {
      markReviewed(allCurrentItems.filter((item) => selectedCves.has(item.cve_id)));
    });
    qs('[data-vulnerability-unreview-selected]', root).addEventListener('click', () => markReviewed(allCurrentItems.filter((item) => selectedCves.has(item.cve_id)), false));
    qs('[data-vulnerability-export-selected]', root).addEventListener('click', () => { if (!loading && !failed) exportRows(allCurrentItems.filter((item) => selectedCves.has(item.cve_id)), exportFormat.value); });
    qs('[data-vulnerability-select-page]', root).addEventListener('click', () => { currentPageItems.forEach((item) => selectedCves.add(item.cve_id)); render(); });
    [severityFilter, changeFilter].forEach((control) => control.addEventListener('change', () => { page = 0; render(); }));
    qs('[data-vulnerability-views-export]', root).addEventListener('click', () => downloadDetection(JSON.stringify({ schema_version: 1, views: savedViews }, null, 2), 'swiftioc-saved-cve-views.json', 'application/json'));
    qs('[data-vulnerability-views-import]', root).addEventListener('change', async (event) => {
      const file = event.target.files?.[0];
      try {
        if (!file || file.size > 100000) throw new Error('Choose a saved-views JSON file under 100 KB.');
        const data = JSON.parse(await file.text());
        if (data.schema_version !== 1 || !Array.isArray(data.views) || data.views.length > 12
          || !data.views.every((entry) => typeof entry?.name === 'string' && entry.name.trim() && entry.name.length <= 60 && dashboardCore.normaliseVulnerabilityView(entry.state))) throw new Error('Invalid saved-views file. Nothing was imported.');
        const merged = new Map(savedViews.map((entry) => [entry.name.toLowerCase(), entry]));
        data.views.forEach((entry) => merged.set(entry.name.toLowerCase(), { name: entry.name, state: dashboardCore.normaliseVulnerabilityView(entry.state) }));
        if (merged.size > 12) throw new Error('Import would exceed 12 saved views. Remove unused views first.');
        savedViews = [...merged.values()]; storeWorkspace(); updateSavedViews(); showToast(`Imported ${data.views.length} saved views.`);
      } catch (error) { showToast(error.message || 'Unable to import saved views.'); }
      event.target.value = '';
    });
    qs('[data-vulnerability-follow-selected]', root).addEventListener('click', () => {
      if (!canAcknowledge()) { showToast('Wait for a valid vulnerability snapshot before following products.'); return; }
      const additions = items.filter((item) => selectedCves.has(item.cve_id)).map((item) => ({
        vendor: item.reports?.cisa_kev?.vendor, product: item.reports?.cisa_kev?.product || '',
      })).filter((watch) => typeof watch.vendor === 'string' && watch.vendor.trim())
        .filter((watch, index, list) => list.findIndex((entry) => dashboardCore.watchKey(entry) === dashboardCore.watchKey(watch)) === index)
        .filter((watch) => !briefing.watches.some((entry) => dashboardCore.watchKey(entry) === dashboardCore.watchKey(watch)));
      const room = Math.max(0, 20 - briefing.watches.length);
      const accepted = additions.slice(0, room);
      if (!accepted.length) { showToast(additions.length && !room ? 'Your briefing already follows 20 products. Remove a watch before adding another.' : 'Selected CVEs have no new structured products to follow.'); return; }
      if (saveBriefing(dashboardCore.seedBriefing(items, { ...briefing, watches: [...briefing.watches, ...accepted] }, snapshotTime))) {
        showToast(`Following ${accepted.length} additional product${accepted.length === 1 ? '' : 's'}.${additions.length > room ? ' Watch limit reached; some products were not added.' : ''}`); render();
      }
    });
    const compareGroups = () => {
      const left = compareA.value; const right = compareB.value;
      compareResult.replaceChildren();
      const names = [...new Set([left, right, compareC.value].filter(Boolean))];
      if (!groupModel || !left || !right || left === right || names.length < 2) { addText(compareResult, 'p', 'Choose at least two different groups to compare.'); return; }
      const records = (name, kind) => new Set((groupModel.byGroup.get(name) || []).filter((record) => record.kind === kind).map((record) => record.value));
      const cveSets = names.map((name) => records(name, 'cves'));
      const ttpSets = names.map((name) => records(name, 'ttps'));
      const sharedCves = [...cveSets[0]].filter((id) => cveSets.every((set) => set.has(id))).sort();
      const sharedTtps = [...ttpSets[0]].filter((id) => ttpSets.every((set) => set.has(id))).sort();
      const productSets = cveSets.map((set) => new Set(items.filter((item) => set.has(item.cve_id))
        .map((item) => item.reports?.cisa_kev).filter((report) => report?.vendor && report?.product)
        .map((report) => `${report.vendor} — ${report.product}`)));
      const sharedProducts = [...productSets[0]].filter((product) => productSets.every((set) => set.has(product))).sort();
      const headline = document.createElement('p');
      addText(headline, 'strong', names.join(' ↔ '));
      headline.appendChild(document.createTextNode(` · ${sharedCves.length} shared CVEs · ${sharedTtps.length} shared TTPs`));
      compareResult.appendChild(headline);
      addText(compareResult, 'p', sharedCves.length ? `Shared CVEs: ${sharedCves.slice(0, 12).join(', ')}${sharedCves.length > 12 ? ` +${sharedCves.length - 12}` : ''}` : 'No shared reported CVEs.');
      addText(compareResult, 'p', sharedTtps.length ? `Shared TTPs: ${sharedTtps.slice(0, 12).join(', ')}${sharedTtps.length > 12 ? ` +${sharedTtps.length - 12}` : ''}` : 'No shared reported TTPs.');
      if (sharedProducts.length) addText(compareResult, 'p', `Products common to the groups’ reported CVEs: ${sharedProducts.slice(0, 8).join(', ')}. The CVEs may differ; this does not establish current targeting.`);
      names.forEach((name) => {
        const unique = [...records(name, 'cves')].filter((id) => names.filter((other) => other !== name).every((other) => !records(other, 'cves').has(id)));
        const details = document.createElement('details'); addText(details, 'summary', `${name}: ${unique.length} unique reported CVEs`);
        addText(details, 'p', unique.join(', ') || 'None in this snapshot.'); compareResult.appendChild(details);
      });
      [['shared', 'Show shared CVEs'], ['union', 'Show all compared CVEs'], ['unique', 'Show unique CVEs']].forEach(([mode, label]) => {
        const apply = addText(compareResult, 'button', label, 'button ghost'); apply.type = 'button';
        apply.addEventListener('click', () => { applyView({ view: 'group-linked', layout, comparison: names, comparisonMode: mode }); });
      });
    };
    compareButton.addEventListener('click', compareGroups);
    window.addEventListener('swiftioc:review-cve', (event) => {
      if (typeof event.detail !== 'string' || !/^CVE-\d{4}-\d{4,19}$/.test(event.detail) || loading || failed) return;
      const item = allCurrentItems.find((entry) => entry.cve_id === event.detail);
      if (!item) return;
      if (drawer.open) drawer.close();
      applyView({ view: groupEvidence.has(item.cve_id.toLowerCase()) ? 'group-linked' : 'priority', search: item.cve_id, layout, includeRejected: true });
      openDrawer(item);
    });
    const reviewLinkedCve = () => {
      const match = /^#cve=(CVE-\d{4}-\d{4,19})$/i.exec(window.location.hash);
      if (match && !loading && !failed && (!drawer.open || drawer.dataset.cveId !== match[1].toUpperCase())) {
        window.dispatchEvent(new CustomEvent('swiftioc:review-cve', { detail: match[1].toUpperCase() }));
      }
    };
    window.addEventListener('hashchange', reviewLinkedCve);
    qs('[data-vulnerability-drawer-close]', root).addEventListener('click', () => drawer.close());
    drawerPrevious.addEventListener('click', () => { const index = Number(drawer.dataset.index); if (index > 0) openDrawer(drawerItems[index - 1]); });
    drawerNext.addEventListener('click', () => { const index = Number(drawer.dataset.index); if (index + 1 < drawerItems.length) openDrawer(drawerItems[index + 1]); });
    document.addEventListener('keydown', (event) => {
      if (!root.contains(document.activeElement)) return;
      if (drawer.open && event.key === 'Escape') { event.preventDefault(); drawer.close(); return; }
      if (drawer.open || event.target.isContentEditable || event.target.closest('input,select,textarea,button,a,summary') || event.metaKey || event.ctrlKey || event.altKey) return;
      const activeRow = event.target.closest('[data-cve-id]');
      if (!activeRow) return;
      keyboardIndex = currentPageItems.findIndex((item) => item.cve_id === activeRow.dataset.cveId);
      const key = event.key.toLowerCase();
      if (!['j', 'k', 'enter', 'x'].includes(key) || !currentPageItems.length) return;
      event.preventDefault();
      if (key === 'j') keyboardIndex = Math.min(currentPageItems.length - 1, keyboardIndex + 1);
      if (key === 'k') keyboardIndex = Math.max(0, keyboardIndex < 0 ? 0 : keyboardIndex - 1);
      if (key === 'enter') { openDrawer(currentPageItems[Math.max(0, keyboardIndex)]); return; }
      if (key === 'x') { toggleSelected(currentPageItems[Math.max(0, keyboardIndex)].cve_id); return; }
      render();
      const focused = root.querySelector('.is-keyboard-active'); focused?.focus(); focused?.scrollIntoView({ block: 'nearest' });
    });
    views.forEach((button) => button.addEventListener('click', () => {
      view = button.dataset.vulnerabilityView;
      if (view === 'briefing' && !briefing.watches.length) briefingSettings.open = true;
      page = 0;
      render();
    }));
    window.addEventListener('swiftioc:review-cve', (event) => {
      const id = event.detail?.id;
      if (typeof id !== 'string' || !/^CVE-\d{4}-\d{4,}$/i.test(id)) return;
      applyView({ view: 'priority', layout, search: id.toUpperCase(), includeRejected: true });
      search.value = id.toUpperCase();
      filter.value = 'all';
      view = 'priority';
      includeRejected.checked = true;
      page = 0;
      render();
      root.scrollIntoView({ block: 'start', behavior: reducedMotion?.matches ? 'instant' : 'smooth' });
      search.focus({ preventScroll: true });
    });
    extraView.addEventListener('change', () => { if (extraView.value) { view = extraView.value; page = 0; render(); } });
    groupFilter.addEventListener('change', () => { page = 0; render(); });
    groupOnly.addEventListener('change', () => { page = 0; render(); });
    includeRejected.addEventListener('change', () => { page = 0; render(); });
    // Re-evaluate rolling windows and freshness when an analyst returns to an
    // open tab, without resetting focus or collapsing evidence every minute.
    document.addEventListener('visibilitychange', () => { if (!document.hidden && !loading && !drawer.open) render(); });
    [search, filter].forEach((control) => control.addEventListener(control === search ? 'input' : 'change', () => { page = 0; render(); }));
    previous.addEventListener('click', () => { page -= 1; render(); });
    next.addEventListener('click', () => { page += 1; render(); });
    refresh.addEventListener('click', load);
    window.SwiftIOCGroupIntel?.ready.then((model) => {
      groupModel = model;
      const events = Array.isArray(model.history?.events) ? model.history.events : [];
      groupEvidence = new Map(model.records.filter((record) => record.kind === 'cves').map((record) => {
        const recentChange = events.filter((event) => event.kind === 'cves' && event.value === record.value
          && record.groups.includes(event.group) && ['added', 'returned', 'matched'].includes(event.action))
          .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0] || null;
        return [record.value.toLowerCase(), { ...record, recentChange }];
      }));
      const groups = [...new Set([...groupEvidence.values()].flatMap((record) => record.groups))]
        .sort((a, b) => a.localeCompare(b));
      groupFilter.replaceChildren(...[['', 'All reported groups'], ...groups.map((group) => [group, group])].map(([value, label]) => {
        const option = document.createElement('option'); option.value = value; option.textContent = label; return option;
      }));
      [compareA, compareB, compareC].forEach((select, index) => {
        select.replaceChildren(...[['', `Choose group ${['A', 'B', 'C'][index]}`], ...[...model.groups.keys()].sort().map((group) => [group, group])]
          .map(([value, label]) => { const option = document.createElement('option'); option.value = value; option.textContent = label; return option; }));
        select.disabled = false;
      });
      compareButton.disabled = false;
      render();
      reviewLinkedCve();
    }).catch(() => { groupFailed = true; render(); });
    fetch(resolveIocUrl('cve_signals.json'), { cache: 'no-cache' }).then((response) => response.ok ? response.json() : null).then((data) => {
      const age = Date.now() - Date.parse(data?.generated_at);
      if (data?.schema_version === 1 && data.items && typeof data.items === 'object' && Number.isFinite(age) && age >= 0 && age <= 72 * 3600000) {
        publicCveSignals = data; render();
      }
    }).catch(() => { /* Public enrichment is optional. */ });
    load();
  };

  const initialiseDiscovery = () => {
    const root = qs('[data-discovery-root]');
    if (!root || !dashboardCore?.buildDiscovery) return;
    const cards = qs('[data-discovery-cards]', root);
    const status = qs('[data-discovery-status]', root);
    const empty = qs('[data-discovery-empty]', root);
    const exportButton = qs('[data-discovery-export]', root);
    const lenses = qsa('[data-discovery-mode]', root);
    let rows = [];
    let mode = 'corroborated';
    let snapshot = null;
    let feedFailed = false;
    let origin = '';
    const render = () => {
      snapshot = dashboardCore.buildDiscovery(rows, mode);
      cards.replaceChildren();
      lenses.forEach((button) => button.setAttribute('aria-pressed', String(button.dataset.discoveryMode === mode)));
      exportButton.disabled = !snapshot.findings.length;
      empty.hidden = snapshot.findings.length > 0;
      empty.textContent = feedFailed
        ? 'The feed is unavailable. Retry from the live preview below to restore your discovery results.'
        : 'No leads match this lens. Try another lens or broaden the preview filters below.';
      status.textContent = feedFailed ? 'Feed unavailable · evidence export paused' :
        `${snapshot.findings.length} of ${snapshot.total} matching leads · ${snapshot.sampleSize} indicators in the filtered sample${isCacheOrigin(origin) ? ' · cached snapshot' : ''}`;
      snapshot.findings.forEach((finding, index) => {
        const row = finding.row;
        const card = document.createElement('article');
        card.className = 'discovery-card';
        const top = document.createElement('div');
        top.className = 'discovery-card-top';
        const number = document.createElement('span');
        number.textContent = String(index + 1).padStart(2, '0');
        const type = document.createElement('span');
        type.textContent = row.type || 'Indicator';
        const score = document.createElement('span');
        score.className = 'discovery-score';
        score.textContent = `Score ${dashboardCore.effectiveScore(row)}`;
        top.append(number, type, score);
        const title = document.createElement('h3');
        title.textContent = row.indicator;
        const label = document.createElement('p');
        label.className = 'discovery-reason-label';
        label.textContent = finding.label;
        const reason = document.createElement('p');
        reason.className = 'discovery-reason';
        reason.textContent = finding.reason;
        const details = document.createElement('details');
        const summary = document.createElement('summary');
        summary.textContent = 'Inspect the evidence';
        const context = document.createElement('p');
        context.textContent = row.context || 'No additional context supplied by this source.';
        const seen = document.createElement('p');
        seen.textContent = `Last seen: ${row.lastSeenDisplay || row.lastSeen || 'Unknown'} · TLP: ${row.tlp || 'Unmarked'}`;
        details.append(summary, seen, context);
        if (mode === 'corroborated') {
          const feeds = document.createElement('p');
          feeds.textContent = `Feed names in this snapshot: ${row.sourceList?.join(', ') || row.source || 'Unknown'}. ` +
            'Aggregate and context feeds do not add a reporting group.';
          details.appendChild(feeds);
        }
        const report = safeHttpUrl(row.reference);
        if (report) {
          const link = document.createElement('a');
          link.href = report;
          link.target = '_blank';
          link.rel = 'noopener noreferrer';
          link.textContent = 'Open reporting source ↗';
          details.appendChild(link);
        }
        const actions = document.createElement('div');
        actions.className = 'discovery-card-actions';
        const copy = document.createElement('button');
        copy.type = 'button';
        copy.className = 'button ghost';
        copy.textContent = 'Copy IOC';
        copy.addEventListener('click', () => copyOrPrompt(row.indicator, 'Indicator copied.', 'Copy this indicator:'));
        actions.append(makeInvestigationButton(row), copy);
        card.append(top, title, label, reason, details, actions);
        cards.appendChild(card);
      });
    };
    lenses.forEach((button) => button.addEventListener('click', () => {
      mode = button.dataset.discoveryMode;
      render();
    }));
    exportButton.addEventListener('click', () => {
      if (!snapshot?.findings.length) return;
      downloadDetection(JSON.stringify({
        schema_version: 1,
        generated_at: new Date().toISOString(),
        lens: mode,
        sample_size: snapshot.sampleSize,
        matching_leads: snapshot.total,
        scope: 'Six highlighted leads at most, derived from the filtered compact preview. No global rarity or attribution implied.',
        findings: snapshot.findings.map(({ row, label, reason }) => ({
          indicator: row.indicator, type: row.type, score: dashboardCore.effectiveScore(row),
          sources: row.sourceList, last_seen: row.lastSeen, tags: row.tags,
          reference: row.reference, label, reason,
        })),
      }, null, 2), 'swiftioc-evidence-brief.json', 'application/json');
    });
    window.addEventListener('swiftioc:preview-filtered', (event) => {
      if (!Array.isArray(event.detail?.rows)) return;
      rows = event.detail.rows;
      feedFailed = Boolean(event.detail.error);
      origin = event.detail.origin || '';
      render();
    });
  };

  const initialiseCampaignGraph = () => {
    const root = qs('[data-campaign-root]');
    const svg = qs('[data-campaign-graph]', root);
    if (!root || !svg || !dashboardCore?.buildCampaignGraph || !dashboardCore?.layoutCampaignGraph || !dashboardCore?.campaignGraphNeighborhood || !dashboardCore?.sourceProviders) return;
    const mode = qs('[data-campaign-mode]', root);
    const density = qs('[data-campaign-density]', root);
    const style = qs('[data-campaign-style]', root);
    const remix = qs('[data-campaign-layout]', root);
    const zoomIn = qs('[data-campaign-zoom-in]', root);
    const zoomOut = qs('[data-campaign-zoom-out]', root);
    const fit = qs('[data-campaign-fit]', root);
    const zoomLabel = qs('[data-campaign-zoom-label]', root);
    const search = qs('[data-campaign-search]', root);
    const searchResults = qs('[data-campaign-search-results]', root);
    const searchStatus = qs('[data-campaign-search-status]', root);
    const reset = qs('[data-campaign-reset]', root);
    const focusButton = qs('[data-campaign-focus]', root);
    const exportGraph = qs('[data-campaign-export]', root);
    const shortcuts = qs('[data-campaign-shortcuts]', root);
    const shortcutList = qs('[data-campaign-shortcut-list]', root);
    const viewStatus = qs('[data-campaign-view-status]', root);
    const empty = qs('[data-campaign-empty]', root);
    const title = qs('[data-campaign-title]', root);
    const description = qs('[data-campaign-description]', root);
    const meta = qs('[data-campaign-meta]', root);
    const kind = qs('[data-campaign-kind]', root);
    const connections = qs('[data-campaign-connections]', root);
    const score = qs('[data-campaign-score]', root);
    const sources = qs('[data-campaign-sources]', root);
    const lastSeen = qs('[data-campaign-last-seen]', root);
    const tlp = qs('[data-campaign-tlp]', root);
    const stats = qs('[data-campaign-stats]', root);
    const high = qs('[data-campaign-high]', root);
    const corroborated = qs('[data-campaign-corroborated]', root);
    const average = qs('[data-campaign-average]', root);
    const visible = qs('[data-campaign-visible]', root);
    const tagBlock = qs('[data-campaign-tags]', root);
    const tagList = qs('[data-campaign-tag-list]', root);
    const relatedBlock = qs('[data-campaign-related]', root);
    const relatedHeading = qs('[data-campaign-related-heading]', root);
    const relatedList = qs('[data-campaign-related-list]', root);
    const reference = qs('[data-campaign-reference]', root);
    const queue = qs('[data-campaign-queue]', root);
    const summary = qs('[data-campaign-summary]', root);
    const svgNamespace = 'http://www.w3.org/2000/svg';
    let entries = [];
    let graph = null;
    let selected = null;
    let hovered = null;
    let focusMode = false;
    let rotation = 0;
    let baseView = { width: 1000, height: 760 };
    let layoutPositions = new Map();
    let zoom = 1, viewX = 0, viewY = 0;
    let drag = null, ignoreNextClick = false;
    if (density && window.matchMedia?.('(max-width: 540px)').matches) {
      density.value = '24';
    }

    const compactText = (value, limit = 220) => {
      const text = normaliseString(value);
      return text.length > limit ? text.slice(0, limit - 1).trimEnd() + '…' : text;
    };

    const createSvg = (name, attributes = {}) => {
      const element = document.createElementNS(svgNamespace, name);
      Object.entries(attributes).forEach(([key, value]) => element.setAttribute(key, String(value)));
      return element;
    };

    const applyViewport = () => {
      const width = baseView.width / zoom, height = baseView.height / zoom;
      viewX = Math.max(0, Math.min(viewX, baseView.width - width));
      viewY = Math.max(0, Math.min(viewY, baseView.height - height));
      svg.setAttribute('viewBox', `${viewX} ${viewY} ${width} ${height}`);
      svg.classList.toggle('is-zoomed', zoom > 1);
      if (zoomLabel) zoomLabel.textContent = `${Math.round(zoom * 100)}%`;
      if (zoomOut) zoomOut.disabled = !graph?.edges.length || zoom <= 1;
      if (zoomIn) zoomIn.disabled = !graph?.edges.length || zoom >= 3;
      if (fit) fit.disabled = !graph?.edges.length || zoom === 1;
    };

    const zoomBy = (factor) => {
      const centerX = viewX + baseView.width / zoom / 2;
      const centerY = viewY + baseView.height / zoom / 2;
      zoom = Math.max(1, Math.min(3, Math.round(zoom * factor * 100) / 100));
      viewX = centerX - baseView.width / zoom / 2;
      viewY = centerY - baseView.height / zoom / 2;
      applyViewport();
    };

    const paintHighlight = () => {
      if (!graph) return;
      const focus = hovered || selected;
      const connected = new Set();
      const neighborhood = focusMode && selected
        ? dashboardCore.campaignGraphNeighborhood(graph, selected.id)
        : null;
      root.dataset.campaignLens = neighborhood ? 'focused' : 'all';
      if (focus) graph.edges.forEach((edge) => {
        if (edge.source === focus.id) connected.add(edge.target);
        if (edge.target === focus.id) connected.add(edge.source);
      });
      qsa('[data-graph-node]', svg).forEach((element) => {
        const active = element.dataset.graphNode === focus?.id;
        const outside = Boolean(neighborhood) && !neighborhood.nodes.has(element.dataset.graphNode);
        element.classList.toggle('is-outside-focus', outside);
        element.setAttribute('tabindex', outside ? '-1' : '0');
        element.setAttribute('aria-hidden', String(outside));
        element.classList.toggle('is-selected', element.dataset.graphNode === selected?.id);
        element.classList.toggle('is-previewed', active && focus !== selected);
        element.setAttribute('aria-pressed', String(element.dataset.graphNode === selected?.id));
        element.classList.toggle('is-connected', connected.has(element.dataset.graphNode));
        element.classList.toggle('is-dimmed', Boolean(focus) && !active && !connected.has(element.dataset.graphNode));
      });
      qsa('[data-graph-edge]', svg).forEach((element) => {
        const outside = Boolean(neighborhood) && element.dataset.source !== selected.id && element.dataset.target !== selected.id;
        element.classList.toggle('is-outside-focus', outside);
        const related = element.dataset.source === focus?.id || element.dataset.target === focus?.id;
        element.classList.toggle('is-connected', Boolean(focus) && related);
        element.classList.toggle('is-dimmed', Boolean(focus) && !related);
      });
      if (focusButton) {
        focusButton.disabled = !selected;
        focusButton.setAttribute('aria-pressed', String(Boolean(neighborhood)));
        focusButton.textContent = neighborhood ? 'Show all links' : 'Focus links';
      }
      const shown = graph.nodes.filter((node) => node.kind === 'indicator' && (!neighborhood || neighborhood.nodes.has(node.id)));
      setText(high, formatNumber(shown.filter((node) => node.score >= 80).length));
      setText(corroborated, formatNumber(shown.filter((node) => node.sourceCount >= 2).length));
      setText(average, formatNumber(shown.length ? Math.round(shown.reduce((total, node) => total + node.score, 0) / shown.length) : 0));
      setText(visible, formatNumber(shown.length));
      const status = neighborhood
        ? `Focused on ${selected.label}: ${shown.length} of ${graph.stats.indicators} indicators and ${neighborhood.edges.size} of ${graph.edges.length} links shown. Other links are hidden, not removed from the data.`
        : `${graph.stats.indicators} indicators and ${graph.edges.length} links shown. ${selected ? `Use Focus links to isolate ${selected.label}'s direct connections.` : 'Select a node to focus its direct connections.'}`;
      if (viewStatus?.textContent !== status) setText(viewStatus, status);
    };

    const centerNeighborhood = () => {
      if (!selected || !focusMode) return;
      const neighborhood = dashboardCore.campaignGraphNeighborhood(graph, selected.id);
      const points = [...neighborhood.nodes].map((id) => layoutPositions.get(id)).filter(Boolean);
      if (!points.length) return;
      const xs = points.map((point) => point.x), ys = points.map((point) => point.y);
      const left = Math.min(...xs), right = Math.max(...xs);
      const top = Math.min(...ys), bottom = Math.max(...ys);
      zoom = Math.max(1, Math.min(2.2, baseView.width / (right - left + 230), baseView.height / (bottom - top + 190)));
      viewX = (left + right) / 2 - baseView.width / zoom / 2;
      viewY = (top + bottom) / 2 - baseView.height / zoom / 2;
      applyViewport();
    };

    const selectNode = (node) => {
      selected = node;
      if (reset) reset.disabled = false;
      if (exportGraph) exportGraph.textContent = 'Export selected relationships';
      const connected = new Set();
      graph.edges.forEach((edge) => {
        if (edge.source === node.id) connected.add(edge.target);
        if (edge.target === node.id) connected.add(edge.source);
      });
      hovered = null;
      paintHighlight();
      centerNeighborhood();

      const degree = graph.edges.filter((edge) => edge.source === node.id || edge.target === node.id).length;
      const relatedNodes = graph.nodes.filter((candidate) => connected.has(candidate.id));
      setText(title, node.label);
      setText(kind, node.kind === 'pivot' ? (node.pivotKind === 'source' ? `${node.role === 'aggregate' ? 'Aggregate' : node.role === 'unmapped' ? 'Unmapped feed' : 'Provider'} pivot` : 'Behavior tag') : node.row?.type || 'indicator');
      setText(connections, formatNumber(degree));
      setText(score, node.kind === 'indicator' ? String(node.score) : String(node.averageScore));
      setText(
        sources,
        node.kind === 'indicator'
          ? formatNumber(node.sourceCount)
          : formatNumber(new Set(relatedNodes.flatMap((candidate) =>
            dashboardCore.sourceProviders(candidate.row).filter((provider) => provider.role === 'reporting').map((provider) => provider.id)
          )).size)
      );
      setText(lastSeen, node.kind === 'indicator' ? node.row?.lastSeenDisplay || 'Unknown' : 'Multiple');
      setText(tlp, node.kind === 'indicator' ? node.row?.tlp || 'Unmarked' : 'Multiple');
      if (meta) meta.hidden = false;
      if (description) {
        description.textContent = node.kind === 'pivot'
          ? `${formatNumber(node.totalCount)} indicators in the filtered sample share this ${node.pivotKind}; ${formatNumber(node.count)} are displayed. Average collector score across all ${formatNumber(node.totalCount)} matching indicators: ${node.averageScore}.`
          : `${node.row?.confidence ? `${node.row.confidence} confidence · ` : ''}Reported by ${node.providers.map((provider) => provider.label).join(', ') || 'unspecified sources'}${node.row?.context ? ` · ${compactText(node.row.context)}` : ''}.`;
      }
      const feedEvidence = qs('[data-campaign-feed-evidence]', root);
      if (feedEvidence) {
        const providers = node.kind === 'indicator' ? node.providers : node.pivotKind === 'source' ? [{ label: node.label, role: node.role, feeds: node.feeds }] : [];
        feedEvidence.textContent = providers.map((provider) => `${provider.label}: ${provider.feeds.join(', ')}${provider.role === 'aggregate' ? ' — republished blocklists; not additional independent verification' : provider.role === 'context' ? ' — directory context, not a malicious-activity report' : provider.role === 'unmapped' ? ' — custom feed; publisher not mapped' : ''}`).join('\n');
        feedEvidence.parentElement.hidden = !providers.length;
      }
      const tags = node.kind === 'indicator' && Array.isArray(node.row?.tags)
        ? node.row.tags.slice(0, 8)
        : [];
      if (tagList) {
        tagList.replaceChildren(...tags.map((value) => {
          const chip = document.createElement('span');
          chip.textContent = value;
          return chip;
        }));
      }
      if (tagBlock) tagBlock.hidden = !tags.length;
      if (relatedList) {
        relatedList.replaceChildren(...relatedNodes.map((candidate) => {
          const button = document.createElement('button');
          button.type = 'button';
          button.className = 'campaign-related-node';
          button.textContent = candidate.label;
          button.title = candidate.label;
          button.addEventListener('click', () => selectNode(candidate));
          return button;
        }));
      }
      if (relatedHeading) relatedHeading.textContent = `${node.kind === 'pivot' ? 'Connected indicators' : 'Relationship pivots'} (${relatedNodes.length})`;
      if (relatedBlock) relatedBlock.hidden = !relatedNodes.length;
      const reportUrl = node.kind === 'indicator' ? safeHttpUrl(node.row?.reference) : null;
      if (reference) {
        reference.hidden = !reportUrl;
        if (reportUrl) reference.href = reportUrl;
        else reference.removeAttribute('href');
      }
      if (queue) {
        queue.disabled = node.kind !== 'indicator';
        queue.textContent = node.kind === 'indicator' && investigationWorkspace.has(node.row)
          ? 'Remove from queue'
          : 'Add indicator to queue';
      }
    };

    const updateSearch = () => {
      if (!searchResults || !search) return;
      const query = normaliseLower(search.value);
      const matches = query ? (graph?.nodes || []).filter((node) => dashboardCore.graphNodeMatches(node, query)) : [];
      searchResults.hidden = !matches.length;
      searchResults.replaceChildren(...matches.map((node) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'campaign-related-node';
        button.textContent = `${node.label} · ${node.kind === 'pivot' ? `${node.count} displayed IOCs` : `${node.row?.type || 'indicator'} · score ${node.score}`}`;
        button.addEventListener('click', () => {
          selectNode(node);
          const element = qsa('[data-graph-node]', svg).find((item) => item.dataset.graphNode === node.id);
          element?.focus({ preventScroll: true });
          element?.scrollIntoView({ block: 'nearest', inline: 'center', behavior: 'instant' });
        });
        return button;
      }));
      setText(searchStatus, query
        ? `${matches.length} matching nodes in the displayed graph. Main filters control the sample; this search does not expand it.`
        : 'Search the displayed sample. Use the main filters to change its coverage.');
    };

    const render = () => {
      const selectedId = selected?.id;
      graph = dashboardCore.buildCampaignGraph(entries, {
        mode: mode?.value || 'all',
        maxPivots: 8,
        maxIndicators: Number(density?.value) || 36,
      });
      svg.replaceChildren();
      selected = null;
      hovered = null;
      root.dataset.campaignView = style?.value === 'lanes' ? 'lanes' : 'orbit';
      if (remix) remix.textContent = root.dataset.campaignView === 'orbit' ? 'Rotate map' : 'Reverse rows';
      const nextSelected = graph.nodes.find((node) => node.id === selectedId) || null;
      if (!nextSelected) focusMode = false;
      const hasGraph = graph.nodes.length > 0 && graph.edges.length > 0;
      if (empty) empty.hidden = hasGraph;
      svg.hidden = !hasGraph;
      root.hidden = !entries.length;
      if (stats) stats.hidden = !hasGraph;
      if (reset) reset.disabled = true;
      if (exportGraph) {
        exportGraph.disabled = !hasGraph;
        exportGraph.textContent = 'Export graph JSON';
      }
      if (shortcuts && shortcutList) {
        const leading = graph.nodes.filter((node) => node.kind === 'pivot')
          .sort((a, b) => Number(b.role === 'reporting') - Number(a.role === 'reporting')
            || Number(b.pivotKind === 'tag') - Number(a.pivotKind === 'tag')
            || b.count - a.count || a.label.localeCompare(b.label)).slice(0, 3);
        shortcutList.replaceChildren(...leading.map((node) => {
          const button = document.createElement('button');
          button.type = 'button';
          button.className = 'campaign-shortcut';
          button.textContent = `${node.label} · ${node.count} IOCs`;
          button.title = `Explore ${node.label}: ${node.count} indicators in this displayed graph`;
          button.addEventListener('click', () => selectNode(node));
          return button;
        }));
        shortcuts.hidden = !leading.length;
      }
      updateSearch();
      setText(high, formatNumber(graph.stats.highScore));
      setText(corroborated, formatNumber(graph.stats.corroborated));
      setText(average, formatNumber(graph.stats.averageScore));
      setText(visible, formatNumber(graph.stats.indicators));
      if (summary) {
        summary.textContent = hasGraph
          ? `${formatNumber(graph.stats.relationships)} displayed links · ${formatNumber(graph.stats.tagPivots)} tag pivots · ${formatNumber(graph.stats.sourcePivots)} source pivots (${graph.stats.mappedProviders} mapped publisher${graph.stats.mappedProviders === 1 ? '' : 's'}, ${graph.stats.aggregates} aggregate feed${graph.stats.aggregates === 1 ? '' : 's'}, ${graph.stats.unmappedFeeds} unmapped feed${graph.stats.unmappedFeeds === 1 ? '' : 's'}). Indicator rings mark 2+ mapped publishers; color reflects the collector score. These links describe shared reporting or tags, not independent verification or campaign attribution.`
          : 'No repeated tags or sources were found in the current preview.';
      }
      const evidenceBlock = qs('[data-campaign-feed-evidence]', root);
      if (evidenceBlock) evidenceBlock.parentElement.hidden = true;
      if (title) title.textContent = 'Select a node';
      if (description) description.textContent = 'Choose a pivot to understand its reach, or choose an indicator to add it to your investigation queue.';
      if (meta) meta.hidden = true;
      if (tagBlock) tagBlock.hidden = true;
      if (relatedBlock) relatedBlock.hidden = true;
      if (reference) {
        reference.hidden = true;
        reference.removeAttribute('href');
      }
      if (queue) {
        queue.disabled = true;
        queue.textContent = 'Add indicator to queue';
      }
      if (!hasGraph) {
        zoom = 1; viewX = 0; viewY = 0;
        applyViewport();
        if (focusButton) { focusButton.disabled = true; focusButton.setAttribute('aria-pressed', 'false'); focusButton.textContent = 'Focus links'; }
        setText(viewStatus, 'No connections in the displayed sample.');
        return;
      }

      const layout = dashboardCore.layoutCampaignGraph(graph, root.dataset.campaignView, rotation);
      const positions = layout.positions;
      layoutPositions = positions;
      baseView = { width: layout.width, height: layout.height };
      svg.style.aspectRatio = `${layout.width} / ${layout.height}`;
      applyViewport();
      if (layout.style === 'orbit') {
        const guide = createSvg('g', { class: 'campaign-orbit-guide', 'aria-hidden': 'true' });
        guide.append(
          createSvg('circle', { cx: 500, cy: 380, r: 198 }),
          createSvg('circle', { cx: 500, cy: 380, r: 310 }),
        );
        svg.appendChild(guide);
      }
      const edgeLayer = createSvg('g', { class: 'campaign-edges' });
      const pivotRoles = new Map(graph.nodes.filter((node) => node.kind === 'pivot').map((node) => [node.id, node.role || '']));
      const orbitControl = (point, radius) => {
        const dx = point.x - 500, dy = point.y - 380;
        const distance = Math.hypot(dx, dy) || 1;
        return { x: 500 + dx * radius / distance, y: 380 + dy * radius / distance };
      };
      graph.edges.forEach((edge, index) => {
        const start = positions.get(edge.source);
        const end = positions.get(edge.target);
        if (!start || !end) return;
        const first = layout.style === 'orbit' ? orbitControl(start, 237) : null;
        const last = layout.style === 'orbit' ? orbitControl(end, 256) : null;
        const line = createSvg('path', {
          d: layout.style === 'orbit'
            ? `M ${start.x} ${start.y} C ${first.x} ${first.y}, ${last.x} ${last.y}, ${end.x} ${end.y}`
            : `M ${start.x + 120} ${start.y} C ${start.x + 175} ${start.y}, ${end.x - 55} ${end.y}, ${end.x - 17} ${end.y}`,
          fill: 'none',
          class: `campaign-edge ${edge.kind} ${pivotRoles.get(edge.source) || ''}`,
          'data-graph-edge': '',
          'data-source': edge.source,
          'data-target': edge.target,
        });
        line.style.setProperty('--edge-delay', `${Math.min(index * 24, 420)}ms`);
        edgeLayer.appendChild(line);
      });
      svg.appendChild(edgeLayer);

      const nodeLayer = createSvg('g', { class: 'campaign-nodes' });
      graph.nodes.forEach((node, index) => {
        const position = positions.get(node.id);
        const riskBand = node.kind === 'indicator'
          ? node.score >= 80 ? 'critical' : node.score >= 60 ? 'elevated' : node.score >= 40 ? 'moderate' : 'aging'
          : '';
        const group = createSvg('g', {
          class: `campaign-node ${node.kind} ${node.pivotKind || ''} ${node.role || ''} ${riskBand}`,
          transform: `translate(${position.x} ${position.y})`,
          role: 'button',
          tabindex: '0',
          'aria-label': node.kind === 'pivot'
            ? `${node.pivotKind} pivot ${node.label}, ${node.totalCount} indicators`
            : `${node.row?.type || 'indicator'} ${node.label}, score ${node.score}`,
          'data-graph-node': node.id,
          'aria-pressed': 'false',
        });
        group.style.setProperty('--node-delay', `${Math.min(index * 30, 480)}ms`);
        if (node.kind === 'indicator' && node.sourceCount >= 2) {
          group.appendChild(createSvg('circle', {
            r: 16 + Math.min(node.sourceCount, 5),
            class: 'campaign-corroboration-ring',
          }));
        }
        const circle = node.kind === 'pivot'
          ? createSvg('rect', layout.style === 'orbit'
            ? { x: -72, y: -22, width: 144, height: 44, rx: 15, class: 'campaign-node-core' }
            : { x: -120, y: -27, width: 240, height: 54, rx: 6, class: 'campaign-node-core' })
          : createSvg('circle', { r: 14 + Math.min(Math.max(node.sourceCount - 1, 0), 4) * 0.8, class: 'campaign-node-core' });
        const label = createSvg('text', {
          y: node.kind === 'pivot' ? (layout.style === 'orbit' ? -2 : -3) : 3,
          'text-anchor': 'middle',
        });
        label.textContent = node.kind === 'pivot'
          ? (node.label.length > (layout.style === 'orbit' ? 17 : 32)
            ? node.label.slice(0, layout.style === 'orbit' ? 16 : 31) + '…' : node.label)
          : String(node.score);
        const subtitle = createSvg('text', {
          y: node.kind === 'pivot' ? (layout.style === 'orbit' ? 13 : 17) : 31,
          'text-anchor': 'middle',
          class: 'campaign-node-subtitle',
        });
        subtitle.textContent = node.kind === 'pivot'
          ? `${node.count}/${node.totalCount} IOCs`
          : (node.label.length > 20 ? node.label.slice(0, 19) + '…' : node.label);
        const tooltip = createSvg('title');
        tooltip.textContent = node.kind === 'pivot'
          ? `${node.label} · ${node.totalCount} indicators · average score ${node.averageScore}`
          : `${node.label} · ${node.row?.type || 'indicator'} · score ${node.score} · ${node.sourceCount} mapped provider${node.sourceCount === 1 ? '' : 's'}${node.row?.lastSeenDisplay ? ` · last seen ${node.row.lastSeenDisplay}` : ''}`;
        group.append(circle, label, subtitle, tooltip);
        group.addEventListener('click', () => selectNode(node));
        group.addEventListener('pointerenter', () => { hovered = node; paintHighlight(); });
        group.addEventListener('pointerleave', () => { if (hovered?.id === node.id) { hovered = null; paintHighlight(); } });
        group.addEventListener('focus', () => { hovered = node; paintHighlight(); });
        group.addEventListener('blur', () => { if (hovered?.id === node.id) { hovered = null; paintHighlight(); } });
        group.addEventListener('keydown', (event) => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            selectNode(node);
            return;
          }
          const navigation = {
            ArrowRight: 1,
            ArrowDown: 1,
            ArrowLeft: -1,
            ArrowUp: -1,
          };
          if (event.key in navigation || event.key === 'Home' || event.key === 'End') {
            event.preventDefault();
            const elements = qsa('[data-graph-node]', svg);
            const current = elements.indexOf(group);
            const target = event.key === 'Home'
              ? 0
              : event.key === 'End'
              ? elements.length - 1
              : (current + navigation[event.key] + elements.length) % elements.length;
            elements[target]?.focus();
          }
        });
        nodeLayer.appendChild(group);
      });
      svg.appendChild(nodeLayer);
      if (nextSelected) selectNode(nextSelected);
      else paintHighlight();
    };

    svg.addEventListener('click', (event) => {
      if (ignoreNextClick) { ignoreNextClick = false; return; }
      if (!selected || event.target.closest('[data-graph-node]')) return;
      selected = null;
      render();
    });
    svg.addEventListener('pointerdown', (event) => {
      if (event.pointerType !== 'mouse' || event.button !== 0 || zoom <= 1 || event.target.closest('[data-graph-node]') || !graph?.edges.length) return;
      drag = { x: event.clientX, y: event.clientY, viewX, viewY, moved: false };
      svg.setPointerCapture(event.pointerId);
    });
    svg.addEventListener('pointermove', (event) => {
      if (!drag) return;
      const dx = event.clientX - drag.x, dy = event.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 4) drag.moved = true;
      if (!drag.moved) return;
      svg.classList.add('is-panning');
      const bounds = svg.getBoundingClientRect();
      viewX = drag.viewX - dx * baseView.width / zoom / bounds.width;
      viewY = drag.viewY - dy * baseView.height / zoom / bounds.height;
      applyViewport();
    });
    const endDrag = (event) => {
      if (!drag) return;
      ignoreNextClick = drag.moved;
      drag = null;
      svg.classList.remove('is-panning');
      if (svg.hasPointerCapture(event.pointerId)) svg.releasePointerCapture(event.pointerId);
    };
    svg.addEventListener('pointerup', endDrag);
    svg.addEventListener('pointercancel', endDrag);
    zoomIn?.addEventListener('click', () => zoomBy(1.3));
    zoomOut?.addEventListener('click', () => zoomBy(1 / 1.3));
    fit?.addEventListener('click', () => { zoom = 1; viewX = 0; viewY = 0; applyViewport(); });
    search?.addEventListener('input', updateSearch);
    reset?.addEventListener('click', () => {
      selected = null;
      focusMode = false;
      if (search) search.value = '';
      render();
    });
    root.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && selected) {
        selected = null;
        focusMode = false;
        render();
        search?.focus();
      }
    });
    focusButton?.addEventListener('click', () => {
      if (!selected) return;
      focusMode = !focusMode;
      hovered = null;
      paintHighlight();
      if (focusMode) centerNeighborhood();
      else { zoom = 1; viewX = 0; viewY = 0; applyViewport(); }
    });
    exportGraph?.addEventListener('click', () => {
      if (!graph?.edges.length) return;
      const edges = selected ? graph.edges.filter((edge) => edge.source === selected.id || edge.target === selected.id) : graph.edges;
      const ids = new Set(edges.flatMap((edge) => [edge.source, edge.target]));
      const nodes = graph.nodes.filter((node) => ids.has(node.id));
      downloadDetection(JSON.stringify({
        schema_version: 1,
        exported_at: new Date().toISOString(),
        scope: selected ? 'selected-neighborhood' : 'displayed-graph',
        selected_node: selected?.id || null,
        mode: graph.mode,
        sample_indicator_count: entries.filter((row) => normaliseLower(row.type) !== 'cve').length,
        limits: { indicators: Number(density?.value) || 36, pivots: 8 },
        counts: { nodes: nodes.length, indicators: nodes.filter((node) => node.kind === 'indicator').length, relationships: edges.length },
        caveat: 'Relationships describe shared reporting or tags in a bounded sample, not campaign attribution or independent verification. Pivot totals describe the filtered sample; edges describe this export.',
        nodes, edges,
      }, null, 2) + '\n', 'swiftioc-graph-evidence.json', 'application/json');
    });
    mode?.addEventListener('change', () => { zoom = 1; viewX = 0; viewY = 0; render(); });
    density?.addEventListener('change', () => { zoom = 1; viewX = 0; viewY = 0; render(); });
    style?.addEventListener('change', () => { zoom = 1; viewX = 0; viewY = 0; rotation = 0; render(); });
    remix?.addEventListener('click', () => {
      rotation += 1;
      render();
    });
    queue?.addEventListener('click', () => {
      if (!selected?.row) return;
      const wasSelected = investigationWorkspace.has(selected.row);
      if (investigationWorkspace.toggle(selected.row)) {
        showToast(wasSelected ? 'Removed from the investigation queue.' : 'Added graph finding to the investigation queue.');
      }
      selectNode(selected);
      syncInvestigationButtons();
    });
    investigationWorkspace.subscribe(() => {
      if (selected?.row) selectNode(selected);
    });
    window.addEventListener('swiftioc:preview-filtered', (event) => {
      if (!Array.isArray(event.detail?.rows)) return;
      entries = event.detail.rows;
      zoom = 1; viewX = 0; viewY = 0;
      render();
    });

  };

  const makeThreatCard = (row) => {
    const card = document.createElement('article');
    card.className = `threat-card ${scoreBandClass(row.score)}`;

    const scoreBox = document.createElement('div');
    scoreBox.className = 'threat-score';
    const num = document.createElement('span');
    num.className = 'threat-score-num';
    num.textContent =
      typeof row.score === 'number'
        ? String(row.score)
        : (row.confidence ? row.confidence[0].toUpperCase() : '—');
    const lbl = document.createElement('span');
    lbl.className = 'threat-score-label';
    lbl.textContent = 'score';
    scoreBox.append(num, lbl);

    const body = document.createElement('div');
    body.className = 'threat-body';

    const ind = document.createElement('div');
    ind.className = 'threat-indicator';
    ind.textContent = row.indicator || '—';
    if (row.indicator) ind.title = row.indicator;
    body.appendChild(ind);

    const pills = document.createElement('div');
    pills.className = 'threat-pills';
    pills.appendChild(makeThreatPill('type', row.type || 'unknown'));
    if ((row.sourceCount || 0) >= 2) {
      const p = makeThreatPill('confirmed', `${row.sourceCount} reporting groups`);
      if (Array.isArray(row.sourceList)) p.title = row.sourceList.join(', ');
      pills.appendChild(p);
    }
    const rel = formatRelativeTimeFromNow(row.bestTimestamp);
    if (rel) pills.appendChild(makeThreatPill('time', rel));
    body.appendChild(pills);

    if (row.tags && row.tags.length) {
      const tags = document.createElement('div');
      tags.className = 'threat-tags';
      row.tags.slice(0, 3).forEach((t) => {
        const s = document.createElement('span');
        s.textContent = t;
        tags.appendChild(s);
      });
      body.appendChild(tags);
    }

    card.append(scoreBox, body);
    return card;
  };

  const initialiseTopThreats = () => {
    const section = qs('[data-top-threats-section]');
    const grid = qs('[data-top-threats]');
    if (!section || !grid) return;

    const render = (dataset) => {
      const entries = (dataset && dataset.entries) || [];
      // Only a scored feed makes a meaningful "top threats" ranking; hide the
      // showcase for legacy pre-scoring data instead of showing blank boxes.
      if (!entries.length || !entries.some((e) => typeof e.score === 'number')) {
        section.hidden = true;
        return;
      }
      const ranked = entries
        .slice()
        .sort((a, b) => {
          const sa = typeof a.score === 'number' ? a.score : -1;
          const sb = typeof b.score === 'number' ? b.score : -1;
          if (sa !== sb) return sb - sa;
          const ca = a.sourceCount || 0;
          const cb = b.sourceCount || 0;
          if (ca !== cb) return cb - ca;
          return (b.bestTimestamp || 0) - (a.bestTimestamp || 0);
        })
        .slice(0, TOP_THREATS_LIMIT);

      grid.innerHTML = '';
      ranked.forEach((row) => grid.appendChild(makeThreatCard(row)));
      section.hidden = false;
    };

    subscribeToDataset((dataset) => {
      if (dataset && !isCacheOrigin(dataset.origin)) render(dataset);
    });
    loadDataset({})
      .then(({ dataset }) => render(dataset))
      .catch((error) => console.warn('Top threats failed to load', error));
  };

  /* ==========================================================================
   *  IOC LOOKUP
   * ========================================================================= */

  // "Time machine" summary keyed by "type:indicator" ({first_seen_run,
  // last_seen_run, run_count, max_score}), built from git history by
  // build_history_index.py. Fetched at most once; resolves to {} when the
  // index hasn't been published.
  let historySummaryPromise = null;
  const loadHistorySummary = () => {
    if (!historySummaryPromise) {
      historySummaryPromise = fetch(HISTORY_SUMMARY_URL, {
        headers: { Accept: 'application/json' },
      })
        .then((r) => (r.ok ? r.json() : {}))
        .then((data) => (data && typeof data === 'object' ? data : {}))
        .catch(() => ({}));
    }
    return historySummaryPromise;
  };

  const enrichWithHistory = (row, details, appendDetail) => {
    loadHistorySummary()
      .then((summary) => {
        const type = row.type || '';
        const entry =
          summary[`${type}:${row.indicator}`] ||
          summary[`${type}:${refang(row.indicator)}`] ||
          summary[`${type}:${normaliseString(row.indicator)}`];
        if (!entry) return;
        if (typeof entry.first_seen_run === 'number') {
          appendDetail(
            'First seen in feed',
            formatTimestampForDisplay(entry.first_seen_run)
          );
        }
        if (typeof entry.run_count === 'number') {
          appendDetail('Known across', `${formatNumber(entry.run_count)} feed snapshots`);
        }
        if (typeof entry.max_score === 'number' && entry.max_score > 0) {
          appendDetail('Peak score', String(entry.max_score));
        }
      })
      .catch(() => {});
  };

  // Two-stage search: first check the already-loaded compact dataset
  // (instant), then — only if the user asks and it's not found — stream the
  // full feed looking for an exact match, aborting the reader as soon as it
  // hits. Keeps the common case free and the full download opt-in.
  const initialiseIocLookup = () => {
    const form = qs('[data-lookup-form]');
    if (!form) return;

    const input = qs('[data-lookup-input]', form);
    const button = qs('[data-lookup-submit]', form);
    const resultBox = qs('[data-lookup-result]');
    let lookupRequest = 0;
    let lookupController = null;

    const normaliseQuery = (value) => {
      const text = refang(normaliseString(value));
      return /^https?:\/\//i.test(text) ? text.replace(/^(https?:\/\/)([^/?#]*)(.*)$/i, (_, scheme, authority, tail) => {
        const at = authority.lastIndexOf('@');
        return scheme.toLowerCase() + authority.slice(0, at + 1) + authority.slice(at + 1).toLowerCase() + tail;
      }) : text.toLowerCase();
    };

    const renderResult = (state, row, checkedFull) => {
      if (!resultBox) return;
      resultBox.hidden = false;
      resultBox.dataset.state = state;
      delete resultBox.dataset.iocType;
      delete resultBox.dataset.iocValue;

      if (state === 'found' && row) {
        resultBox.innerHTML = '';
        resultBox.dataset.iocType = row.type;
        resultBox.dataset.iocValue = row.indicator;
        const scoreClass = confidenceClassFor(row.score ?? row.confidence);
        const head = document.createElement('div');
        head.className = 'lookup-hit-header';
        const badge = document.createElement('span');
        badge.className = 'lookup-hit-badge';
        badge.textContent = 'Found in SwiftIOC';
        const score = document.createElement('span');
        score.className = `lookup-hit-score ${scoreClass || ''}`;
        score.textContent =
          `${typeof row.score === 'number' ? row.score : row.confidence || 'Unscored'} · ${scoreBandLabel(row)}`;
        head.append(badge, score);
        resultBox.appendChild(head);

        const indicator = document.createElement('code');
        indicator.className = 'lookup-indicator';
        indicator.textContent = row.indicator;
        resultBox.appendChild(indicator);

        const details = document.createElement('dl');
        details.className = 'lookup-detail-grid';
        const appendDetail = (label, value) => {
          const wrapper = document.createElement('div');
          const term = document.createElement('dt');
          const description = document.createElement('dd');
          term.textContent = label;
          description.textContent = normaliseString(value) || '—';
          wrapper.append(term, description);
          details.appendChild(wrapper);
        };
        appendDetail('Type', row.type || 'unknown');
        appendDetail(
          'Sources',
          row.sourceList?.length ? row.sourceList.join(', ') : row.source
        );
        appendDetail('First seen', row.firstSeenDisplay);
        appendDetail('Last seen', row.lastSeenDisplay);
        if (typeof row.sightings === 'number' && row.sightings > 0) {
          appendDetail(
            'Sightings',
            `${formatNumber(row.sightings)} collection run${row.sightings === 1 ? '' : 's'}`
          );
        }
        resultBox.appendChild(details);

        // Optional "time machine" enrichment: how long this indicator has been
        // in the published feed's git history. Appended async so it never
        // blocks the main result; silently absent if the index isn't built.
        enrichWithHistory(row, details, appendDetail);

        const rationale = document.createElement('p');
        rationale.className = 'score-explanation';
        rationale.textContent = explainScore(row);
        resultBox.appendChild(rationale);

        const actions = document.createElement('div');
        actions.className = 'lookup-actions';
        const makeAction = (label, handler) => {
          const action = document.createElement('button');
          action.type = 'button';
          action.className = 'button ghost';
          action.textContent = label;
          action.addEventListener('click', handler);
          return action;
        };
        actions.appendChild(
          makeAction('Copy indicator', async () => {
            await copyOrPrompt(row.indicator, 'Indicator copied to clipboard.', 'Copy this indicator:');
          })
        );
        actions.appendChild(makeInvestigationButton(row));
        syncInvestigationButtons();
        actions.appendChild(
          makeAction('Copy smart SPL', () => copySplQuery(row))
        );
        actions.appendChild(
          makeAction('Download JSON', () => downloadJson(row))
        );
        actions.appendChild(
          makeAction('Share result', async () => {
            const url = new URL(window.location.href);
            url.hash = `ioc=${encodeURIComponent(row.indicator)}`;
            window.history.replaceState(null, '', url);
            await copyOrPrompt(url.toString(), 'Shareable IOC lookup copied.', 'Copy this shareable link:');
          })
        );
        const sourceUrl = safeHttpUrl(row.reference);
        if (sourceUrl) {
          const reference = document.createElement('a');
          reference.className = 'button ghost';
          reference.href = sourceUrl;
          reference.target = '_blank';
          reference.rel = 'noopener noreferrer';
          reference.textContent = 'View source';
          actions.appendChild(reference);
        }
        resultBox.appendChild(actions);
        window.SwiftIOCGroupIntel?.decorate(row.type, row.indicator, resultBox);
        return;
      }

      if (state === 'loading') {
        resultBox.textContent = 'Checking the top feed…';
        return;
      }
      if (state === 'loading-full') {
        resultBox.textContent =
          'Checking the full retained feed and collected-but-not-retained archive…';
        return;
      }
      if (state === 'not-found') {
        resultBox.textContent = checkedFull
          ? 'No exact match in the retained feed or eligible archive for this publication. Source windows and filtering limit coverage; this does not mean safe.'
          : 'Not present in the compact dashboard feed.';
        return;
      }
      if (state === 'error') {
        resultBox.textContent =
          'Could not complete the lookup. No clean result has been inferred; please retry.';
      }
    };

    const searchFullFeed = async (needle, signal) => {
      const response = await fetch(INDICATORS_JSONL_URL, {
        headers: { Accept: 'application/jsonl, text/plain' },
        signal,
      });
      if (!response.ok) {
        throw new Error(
          `Full feed request failed: ${response.status} ${response.statusText}`
        );
      }
      if (!response.body || typeof response.body.getReader !== 'function') {
        const text = await response.text();
        for (const line of text.split(/\r?\n/)) {
          const parsed = parseJsonSafely(line);
          const normalised = parsed && normaliseRow(parsed);
          if (normalised && normaliseQuery(normalised.indicator) === needle) return normalised;
        }
        return null;
      }
      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let idx;
          while ((idx = buffer.indexOf('\n')) >= 0) {
            const line = buffer.slice(0, idx).trim();
            buffer = buffer.slice(idx + 1);
            if (!line) continue;
            const parsed = parseJsonSafely(line);
            const normalised = parsed && normaliseRow(parsed);
            if (normalised && normaliseQuery(normalised.indicator) === needle) {
              reader.cancel().catch(() => {});
              return normalised;
            }
          }
        }
      } finally {
        try {
          reader.releaseLock();
        } catch (e) {
          // already released via cancel()
        }
      }
      return null;
    };

    const runLookup = async () => {
      const needle = normaliseQuery(input?.value);
      const valid = needle.length >= 3 && needle.length <= 2048;
      if (input) input.setAttribute('aria-invalid', String(!valid));
      if (!valid) {
        if (resultBox) {
          resultBox.hidden = false;
          resultBox.dataset.state = 'error';
          resultBox.textContent =
            'Enter a complete indicator between 3 and 2,048 characters.';
        }
        input?.focus();
        return;
      }

      lookupRequest += 1;
      const currentRequest = lookupRequest;
      lookupController?.abort();
      lookupController = new AbortController();

      if (button) {
        button.disabled = true;
        button.setAttribute('aria-busy', 'true');
      }
      renderResult('loading');

      try {
        const { dataset } = await loadDataset({});
        if (currentRequest !== lookupRequest) return;
        const hit = (dataset.entries || []).find(
          (row) => normaliseQuery(row.indicator) === needle
        );
        if (hit) {
          renderResult('found', hit, false);
          return;
        }

        renderResult('loading-full');
        const fullHit = await searchFullFeed(
          needle,
          lookupController.signal
        );
        if (currentRequest !== lookupRequest) return;
        if (fullHit) {
          renderResult('found', fullHit, true);
        } else {
          const archive = window.SwiftIOCArchive ? await window.SwiftIOCArchive.lookup(needle) : null;
          if (currentRequest !== lookupRequest) return;
          if (!archive) throw new Error('Archive coverage unavailable');
          if (archive.matches.length) {
            const match = archive.matches[0];
            resultBox.dataset.state = 'archived';
            resultBox.textContent = `Collected but not retained in the top feed: ${match.indicator} · ${match.type} · Sources: ${match.source} · Last listed: ${match.last_seen}. This is research evidence; it was not promoted into the review feed.`;
          } else renderResult('not-found', null, true);
        }
      } catch (error) {
        if (error?.name !== 'AbortError') {
          console.error('IOC lookup failed', error);
          renderResult('error');
        }
      } finally {
        if (button && currentRequest === lookupRequest) {
          button.disabled = false;
          button.removeAttribute('aria-busy');
        }
      }
    };

    form.addEventListener('submit', (event) => {
      event.preventDefault();
      runLookup();
    });

    if (window.location.hash.startsWith('#ioc=')) {
      try {
        input.value = decodeURIComponent(window.location.hash.slice(5));
        runLookup();
      } catch (error) {
        console.warn('Invalid IOC lookup link ignored', error);
      }
    }
  };

  /* ==========================================================================
   *  TREND SPARKLINE
   * ========================================================================= */

  const initialiseTrendSparkline = () => {
    const container = qs('[data-trend-sparkline]');
    if (!container) return;

    fetch(HISTORY_URL, { headers: { Accept: 'application/json' } })
      .then((r) => (r.ok ? r.json() : null))
      .then((history) => {
        if (!Array.isArray(history) || history.length < 2) {
          container.hidden = true;
          return;
        }

        const totals = history.map((h) => (typeof h.total === 'number' ? h.total : 0));
        const min = Math.min(...totals);
        const max = Math.max(...totals);
        const range = max - min || 1;
        const w = 280;
        const h = 48;
        const pad = 3;

        const points = totals.map((value, i) => {
          const x = totals.length > 1 ? (i / (totals.length - 1)) * (w - pad * 2) + pad : pad;
          const y = h - pad - ((value - min) / range) * (h - pad * 2);
          return `${x.toFixed(1)},${y.toFixed(1)}`;
        });

        const latest = history[history.length - 1];
        const first = history[0];
        const delta = (latest.total || 0) - (first.total || 0);
        const trendLabel =
          delta > 0 ? `▲ +${formatNumber(delta)}` : delta < 0 ? `▼ ${formatNumber(delta)}` : '— flat';

        container.innerHTML = '';
        container.hidden = false;

        const svgNs = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(svgNs, 'svg');
        svg.setAttribute('viewBox', `0 0 ${w} ${h}`);
        svg.setAttribute('class', 'trend-svg');
        svg.setAttribute('aria-hidden', 'true');

        const polyline = document.createElementNS(svgNs, 'polyline');
        polyline.setAttribute('points', points.join(' '));
        polyline.setAttribute('class', 'trend-line');
        svg.appendChild(polyline);

        if (points.length) {
          const [lastX, lastY] = points[points.length - 1].split(',');
          const dot = document.createElementNS(svgNs, 'circle');
          dot.setAttribute('cx', lastX);
          dot.setAttribute('cy', lastY);
          dot.setAttribute('r', '2.5');
          dot.setAttribute('class', 'trend-dot');
          svg.appendChild(dot);
        }

        const label = document.createElement('span');
        label.className = 'trend-label';
        label.textContent = `${trendLabel} over ${history.length} runs`;
        container.setAttribute(
          'aria-label',
          `Indicator count: ${formatNumber(latest.total || 0)}; ${trendLabel} over ${history.length} runs`
        );

        container.appendChild(svg);
        container.appendChild(label);
      })
      .catch((error) => {
        console.warn('Trend sparkline unavailable', error);
        container.hidden = true;
      });
  };

  const initialiseDownloadFallbacks = () => {
    const availability = new Map();
    qsa('[data-download-fallback]').forEach((link) => {
      const primaryUrl = link.href;
      if (!availability.has(primaryUrl)) {
        availability.set(
          primaryUrl,
          fetch(primaryUrl, { method: 'HEAD', cache: 'no-store' })
            .then((response) => response.ok)
            .catch(() => false)
        );
      }

      availability.get(primaryUrl).then((available) => {
        if (available) return;
        link.href = resolveIocUrl(link.dataset.downloadFallback);
        link.title =
          'The curated export is not available in this snapshot; downloading the complete feed instead.';
        const title = link.querySelector('span');
        const caption = link.querySelector('small');
        if (title) {
          title.textContent = link.dataset.fallbackTitle || 'Download complete feed';
          if (caption) {
            caption.textContent = link.dataset.fallbackCaption || 'Current snapshot';
          }
        } else if (link.dataset.fallbackLabel) {
          link.textContent = link.dataset.fallbackLabel;
        }
      });
    });
  };

  const initialiseDetectionDownloads = () => {
    const optionalLinks = qsa('[data-detection-artifact]');
    if (!optionalLinks.length) return;
    fetch(DETECTION_MANIFEST_URL, {
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    })
      .then((response) => (response.ok ? response.json() : null))
      .then((manifest) => {
        const included = manifest?.included;
        if (!included || typeof included !== 'object') return;
        const hasNetwork = ['ipv4', 'ipv6', 'ipv4_cidr', 'ipv6_cidr']
          .some((kind) => Number(included[kind]) > 0);
        const availability = {
          'sigma/network-iocs.yml': hasNetwork,
          'sigma/dns-iocs.yml': Number(included.domain) > 0,
        };
        optionalLinks.forEach((link) => {
          link.hidden = !availability[link.dataset.detectionArtifact];
        });
      })
      .catch((error) => {
        console.warn('Detection manifest unavailable', error);
      });
  };

  // Open collapsed tools for existing section bookmarks and in-page links.
  // Fragment lookup uses IDs, not CSS selectors: malformed/shared IOC fragments
  // cannot throw or accidentally select another element.
  const initialiseSectionNavigation = () => {
    const sectionLinks = qsa('.top-nav .nav-links a[href^="#"]')
      .map((link) => ({ link, target: document.getElementById(link.hash.slice(1)) }))
      .filter(({ target }) => target);
    let navFrame = 0;
    const highlightSection = () => {
      navFrame = 0;
      const threshold = document.querySelector('.top-nav')?.getBoundingClientRect().height + 32 || 96;
      const reached = sectionLinks.filter(({ target }) => target.getBoundingClientRect().top <= threshold)
        .sort((a, b) => b.target.getBoundingClientRect().top - a.target.getBoundingClientRect().top)[0];
      sectionLinks.forEach(({ link }) => {
        if (link === reached?.link) link.setAttribute('aria-current', 'location');
        else link.removeAttribute('aria-current');
      });
    };
    const scheduleHighlight = () => { if (!navFrame) navFrame = window.requestAnimationFrame(highlightSection); };
    window.addEventListener('scroll', scheduleHighlight, { passive: true });
    window.addEventListener('resize', scheduleHighlight, { passive: true });
    const reveal = () => {
      let id;
      try { id = decodeURIComponent(window.location.hash.slice(1)); }
      catch { return; }
      if (!id || id.startsWith('ioc=') || id.startsWith('view=')) return;
      const target = document.getElementById(id);
      if (!target) return;
      let parent = target.parentElement;
      let opened = false;
      while (parent) {
        if (parent.matches('details') && !parent.open) {
          parent.open = true;
          opened = true;
        }
        parent = parent.parentElement;
      }
      if (opened) window.requestAnimationFrame(() => target.scrollIntoView({ block: 'start' }));
    };
    window.addEventListener('hashchange', () => { reveal(); scheduleHighlight(); });
    // Clicking the same hash again must also reopen a manually closed tool.
    document.addEventListener('click', (event) => {
      const link = event.target.closest('a[href^="#"]');
      if (link && link.hash === window.location.hash) reveal();
    });
    reveal();
    scheduleHighlight();
  };

  /* ==========================================================================
   *  BOOTSTRAP
   * ========================================================================= */

  initialiseSectionNavigation();
  initialiseTableToggles();
  initialiseInvestigationWorkspace();
  initialiseStatusBanner();
  initialiseVulnerabilities();
  initialiseDiscovery();
  initialiseCampaignGraph();
  initialiseTopThreats();
  initialiseIocLookup();
  initialiseTrendSparkline();
  initialiseDownloadFallbacks();
  initialiseDetectionDownloads();
  loadStats();
  initialisePreview();
})();
