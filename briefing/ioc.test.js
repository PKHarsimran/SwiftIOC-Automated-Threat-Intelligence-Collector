const test = require('node:test');
const assert = require('node:assert/strict');
const {identify, parseReport} = require('./ioc.js');

test('preserve URL paths and distinguish hosts', () => {
  const entry = identify('hXXps[:]//EXAMPLE[.]org/Case?a=Value');
  assert.equal(entry.key,'https://example.org/Case?a=Value');
  assert.equal(entry.host.key,'example.org');
  assert.notEqual(entry.key,identify('https://example.org/case?a=Value').key);
});
test('recognize addresses and file hashes without guessing bad values', () => {
  assert.equal(identify('192[.]0[.]2[.]3').kind,'IPv4');
  assert.equal(identify('A'.repeat(64)).key,'a'.repeat(64));
  for (const bad of ['256.1.2.3','192.168.1','foo','example..org','https://user:pw@example.org','data:text/plain,1'])
    assert.equal(identify(bad),null);
});
test('reject invalid or mismatched records', () => {
  const header = 'type,indicator,classification,detected_date\n';
  assert.throws(()=>parseReport(header+'ipv4,example.org,label,2026-01-01',false));
  assert.throws(()=>parseReport('bad',true));
  assert.equal(parseReport(header+'domain,example.org,label,2026-01-01',false)[0].label,'label');
});
const {parseRolling} = require('./ioc.js');
const now = Date.parse('2026-12-17T12:00:00Z');
test('scanner rejects stale, truncated or malformed files and excludes IPv6', () => {
  const sample = '# Updated: 2026-12-17T04:00:00Z\n# Entries: 2\n192.0.2.1\n2001:db8::1';
  assert.equal(parseRolling('scanner',sample,now).rows.length,1);
  assert.throws(()=>parseRolling('scanner',sample,now+48*3600000));
  assert.throws(()=>parseRolling('scanner',sample.replace('Entries: 2','Entries: 3'),now));
  assert.throws(()=>parseRolling('scanner',sample.replace('192.0','999.0'),now));
});
test('URL feed keeps only recent signals and never adds a domain verdict', () => {
  const row = {url:'https://example.org/a',date:'2026-12-17T04:00:00Z',verdict:'medium'};
  const data = JSON.stringify([row,row,{...row,url:'https://example.org/b',verdict:'noise'},
    {...row,url:'https://example.org/c',date:'2026-01-01'}]);
  const {rows} = parseRolling('phishunt',data,now);
  assert.deepEqual(rows.map(x=>x.key),[row.url]);
  assert.throws(()=>parseRolling('phishunt',data,now+48*3600000));
  assert.equal(identify('https://example.org').key,identify('https://example.org/').key);
});
