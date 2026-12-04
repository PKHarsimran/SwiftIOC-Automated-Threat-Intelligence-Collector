const test = require('node:test');
const assert = require('node:assert/strict');
const { build } = require('./activity-core.js');
const sample = (activity = {}) => ({ schema_version: 1, generated_at: '2026-11-29T12:00:00Z', sample: { recent_victims: 100 }, activity });
const now = Date.parse('2026-11-29T13:00:00Z');
test('aggregate sample preserves date gaps and reports category coverage without extrapolation', () => {
  const result = build(sample({ by_day: [{ date: '2026-11-29', count: 10 }, { date: '2026-11-27', count: 30 }],
    sectors: [{ name: 'Healthcare', count: 20 }, { name: 'Technology', count: 40 }] }), now);
  assert.deepEqual(result.days.map((d) => d.date), ['2026-11-27', '2026-11-29']);
  assert.equal(result.breakdowns.sectors.reduce((n, r) => n + r.count, 0), 60);
  assert.equal(result.total, 100);
});
test('malformed dates, future dates, repeated labels and impossible totals do not become evidence', () => {
  const result = build(sample({ by_day: [{ date: '2026-02-30', count: 1 }, { date: '2026-12-01', count: 1 }, { date: '2026-11-29', count: 10 }],
    groups: [{ name: 'A', count: 4 }, { name: ' a ', count: 4 }, { name: 'B', count: -1 }],
    countries: [{ name: 'US', count: 60 }, { name: 'CA', count: 50 }] }), now);
  assert.equal(result.days.length, 1);
  assert.deepEqual(result.breakdowns.groups, [{ name: 'A', count: 4 }]);
  assert.deepEqual(result.breakdowns.countries, []);
});
test('zero samples are valid; invalid or future snapshots are rejected', () => {
  assert.equal(build({ ...sample(), sample: { recent_victims: 0 } }, now).total, 0);
  assert.throws(() => build({ ...sample(), generated_at: 'unknown' }, now));
  assert.throws(() => build({ ...sample(), generated_at: '2026-12-01' }, now));
  assert.throws(() => build({ ...sample(), sample: { recent_victims: 1.5 } }, now));
});
