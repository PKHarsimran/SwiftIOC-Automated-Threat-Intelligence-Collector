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
