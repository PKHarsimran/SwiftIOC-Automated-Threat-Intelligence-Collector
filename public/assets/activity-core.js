/* Validate aggregate reporting samples without inferring incident or attribution claims. */
((root, factory) => {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SwiftIOCActivity = factory();
})(typeof window !== 'undefined' ? window : globalThis, () => {
  'use strict';
  const count = (value) => Number.isSafeInteger(value) && value >= 0;
  function day(value, limit) {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
    const time = Date.parse(`${value}T00:00:00Z`);
    return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value && time <= limit;
  }
  function build(data, now = Date.now()) {
    if (data?.schema_version !== 1 || !count(data.sample?.recent_victims)) throw new Error('Invalid reporting sample');
    const published = Date.parse(data.generated_at);
    if (!Number.isFinite(published) || published > now + 300000) throw new Error('Invalid reporting date');
    const total = data.sample.recent_victims;
    const breakdowns = {};
    for (const kind of ['sectors', 'countries', 'groups']) {
      const source = data.activity?.[kind];
      const seen = new Set();
      const rows = Array.isArray(source) && source.length <= 500 ? source.filter((row) => {
        if (typeof row?.name !== 'string' || !row.name.trim() || row.name.length > 200
          || !count(row.count) || row.count === 0 || row.count > total || seen.has(row.name.trim().toLowerCase())) return false;
        seen.add(row.name.trim().toLowerCase()); return true;
      }).map((row) => ({ name: row.name.trim(), count: row.count })) : [];
      breakdowns[kind] = rows.reduce((sum, row) => sum + row.count, 0) <= total
        ? rows.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)) : [];
    }
    const source = data.activity?.by_day;
    const seenDays = new Set();
    let days = Array.isArray(source) && source.length <= 500 ? source.filter((row) => {
      if (!day(row?.date, Math.min(published, now)) || !count(row.count) || row.count > total || seenDays.has(row.date)) return false;
      seenDays.add(row.date); return true;
    }).map((row) => ({ date: row.date, count: row.count })).sort((a, b) => a.date.localeCompare(b.date)) : [];
    if (days.reduce((sum, row) => sum + row.count, 0) > total) days = [];
    return { total, generatedAt: data.generated_at, breakdowns, days,
      firstDay: days[0]?.date || '', lastDay: days.at(-1)?.date || '' };
  }
  return { build };
});
