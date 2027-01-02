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
const {communityRows,bulkKeys} = require('./ioc.js');
test('only the same numeric post connects indicators', () => {
  const line=(kind,value,id)=>'2026-03-01 09:00:00,user,'+kind+','+value+',tag,https://x.com/user/status/'+id;
  const rows=communityRows([line('domain','example.org',1),line('url','https://example.org/path',2),
    line('sha256','a'.repeat(64),2),line('ip','192.0.2.1',3)].join('\n'),Date.parse('2026-03-01T10:00:00Z')).rows;
  const hash=rows.find(r=>r.kind==='SHA-256');
  assert.equal(hash.members.size,2);
  assert(hash.members.has('https://example.org/path'));
  assert(!hash.members.has('192.0.2.1'));
  assert.throws(()=>communityRows(line('domain','example.org',2),Date.parse('2026-03-05T10:00:00Z')));
});
test('require complete snapshots, valid keys and recent metadata', () => {
  const clock=Date.parse('2026-03-01T10:00:00Z');
  const meta={sha256:1,updated:'2026-03-01T23:59:59Z'};
  const hash='b'.repeat(64);
  assert(bulkKeys('hashes',hash,meta,clock).keys.has(hash));
  assert.throws(()=>bulkKeys('hashes',hash,{...meta,sha256:2},clock));
  assert.throws(()=>bulkKeys('hashes',hash,meta,clock+4*86400000));
  const domains={generatedAt:'2026-03-01T09:00:00Z',counts:{primary_dns:{value:1}}};
  assert(bulkKeys('domains','["Example.org"]',domains,clock).keys.has('example.org'));
  assert.throws(()=>bulkKeys('domains','["https://example.org"]',domains,clock));
});
const {graphEdges} = require('./ioc.js');
test('graph labels literal hosts separately from shared posts and deduplicates repeated evidence', () => {
  const host = identify('example.org'), url = identify('https://example.org/a');
  const file = identify('c'.repeat(64));
  const hosts = new Map([[host.key,new Map([[url.key,url]])]]);
  const members = new Map([[file.key,file],[url.key,url]]);
  const hit = {publisher:'Test',members};
  const edges = graphEdges(url,[hit,hit],hosts);
  assert.deepEqual(edges.map(e=>e.type),['source','host','post']);
  assert.equal(edges[1].row.key,host.key);
  assert.equal(edges[2].row.key,file.key);
  assert.deepEqual(graphEdges(host,[],hosts).map(e=>e.row.key),[url.key]);
  assert.equal(graphEdges(identify('https://example.org/unknown'),[],hosts).length,0);
  assert.equal(graphEdges(identify('https://example.org/unknown'),[],hosts,true)[0].type,'host');
});

test('only reviewed research from the correct publisher links a file to a group report', () => {
  const file = identify('a'.repeat(64));
  const hit = {publisher:'ESET',title:'Embargo · Ransomware toolkit'};
  const topics = hits => graphEdges(file,hits,new Map()).filter(e=>e.type==='topic');
  assert.deepEqual(topics([hit,hit]),[{type:'topic',name:hit.title,label:'Ransomware research'}]);
  assert.deepEqual(topics([{...hit,publisher:'Other'},{...hit,title:'Groundbait'}]),[]);
});

test('community tags stay on the exact row and never name a group from a generic tag', () => {
  const line = (domain,tags) => '2026-03-01 09:00:00,user,domain,'+domain+','+tags+',https://x.com/user/status/1';
  const rows = communityRows([line('example.org','#Ransomware #AsyncRAT'),
    line('example.org','#AsyncRAT'),line('example.net','#AsyncRATfoo')].join('\n'),
    Date.parse('2026-03-01T10:00:00Z')).rows;
  const names = row => graphEdges(row,[row],new Map()).filter(e=>e.type==='topic').map(e=>e.name);
  assert.deepEqual(names(rows[0]),['Ransomware (group unspecified)','AsyncRAT']);
  assert.deepEqual(names(rows[1]),[]);
});

const {studyFiles,studyRows} = require('./ioc.js');
test('research selection checks license, paths, month, size and request limit', () => {
  const file = path=>({type:'blob',path,size:200,mode:'100644'});
  const license = {...file('LICENSE'),sha:'0e259d42c996742e9e3cba14c677129b2c1b6311'};
  const paths = ['2024/10/Akira-ransomware-continues-to-evolve.json','2023/01/old.json',
    '2026/08/../other.json','2026/12/future.json',...['a','b','c','d','e'].map(x=>'2026/09/'+x+'.json')];
  const tree = {sha:'a'.repeat(40),tree:[license,...paths.map(file),{...file('2026/09/large.json'),size:500001}]};
  const select = ()=>studyFiles('talos',tree,Date.UTC(2026,8,10));
  assert.deepEqual(select(),[paths[0],...paths.slice(-4).reverse()]);
  license.sha = '0'.repeat(40);
  assert.throws(select);
});
test('Talos requires report references, exact patterns and public markings', () => {
  const report = {type:'report',name:'Sample',object_refs:['one','two']};
  const marker = {type:'marking-definition',id:'m',definition_type:'tlp',definition:{tlp:'white'}};
  const hit = {type:'indicator',id:'one',pattern:"[domain-name:value = 'example.org']",object_marking_refs:['m']};
  const parse = ()=>studyRows('talos',JSON.stringify({objects:[report,marker,hit,
    {...hit,id:'two',pattern:hit.pattern+' OR '+hit.pattern},
    {...hit,id:'three',pattern:"[domain-name:value = 'example.net']"}]}));
  assert.deepEqual(parse().rows,[identify('example.org')]);
  marker.definition.tlp='amber';
  assert.throws(parse);
  marker.definition.tlp='clear';
  hit.object_marking_refs=['unknown'];
  assert.throws(parse);
});
test('Huntress accepts only supported entries and omits contextual domains and secrets', () => {
  const csv = 'type,data,info\ndescription,example.org,Research\ndomain,example[.]org,\n'+
    'domain,example.net,Nonexistent sandbox domain\npassword,example.com,\nip,example.edu,';
  assert.deepEqual(studyRows('huntress',csv).rows,[identify('example.org')]);
  assert.throws(()=>studyRows('huntress',csv+'\ncomment,TLP:RED,'));
});

const {highlights} = require('./ioc.js');
test('highlights rank individual dates and skip single-source duplicates', () => {
  const records = new Map();
  for (const [key,date] of [['old.org','2025-01-02'],['new.org','2026-02-03'],['unknown.org',''],['single.org','2026-04-01']]) {
    const row = identify(key);
    records.set(key,[{...row,date,publisher:'A'},{...row,stamp:'2027-01-01',publisher:key==='single.org'?'A':'B'}]);
  }
  const result = highlights(records,new Map(),new Map(),row=>records.get(row.key));
  assert.deepEqual(result.map(f=>f.row.key),['new.org','old.org','unknown.org']);
  assert.equal(result[2].date,'');
});

const {featuredConnections} = require('./ioc.js');
test('featured picks prefer direct research plus malware and rotate across topics', () => {
  const records = new Map();
  const add = (key, ...hits)=>records.set(key,hits.map(hit=>({...identify(key),...hit})));
  const group = {publisher:'ESET',title:'Embargo · Ransomware toolkit'};
  const malware = {publisher:'TweetFeed',topics:['AsyncRAT']};
  add('a'.repeat(64),group);
  add('b'.repeat(64),group,malware);
  add('c'.repeat(64),malware);
  add('example.org',{publisher:'A'},{publisher:'B'});
  const picks = featuredConnections(records,new Map(),row=>records.get(row.key)||[]);
  assert.deepEqual(picks.map(p=>p.key),['b'.repeat(64),'c'.repeat(64),'example.org']);
  assert.match(picks[0].reason,/Embargo.*AsyncRAT.*2 publishers/);
});
test('a shared host or post cannot transfer a research label', () => {
  const url = identify('https://example.org/path');
  const other = {...identify('example.org'),publisher:'Infoblox',label:'voltastealer'};
  const records = new Map([[url.key,[{...url,publisher:'A',members:new Map([[url.key,url],[other.key,other]])}]]]);
  const picks = featuredConnections(records,new Map(),row=>records.get(row.key)||[other]);
  assert.equal(picks.length,1);
  assert.doesNotMatch(picks[0].reason,/Volta/);
  assert.deepEqual(featuredConnections(new Map(),new Map(),()=>[]),[]);
});

const {networkRows} = require('./ioc.js');
test('overview mixes reports without transferring names between keys or publishers',()=>{
  const keys = ['a','b','c','d','e'].map(ch=>ch.repeat(64));
  const picks = keys.map(key=>({key}));
  const rows = networkRows(picks,0,id=>id.key===keys[4] ?
    [{publisher:'TweetFeed',topics:['AsyncRAT']}] :
    [{publisher:'ESET',title:'Embargo · Ransomware toolkit'},{publisher:'Other'}]);
  assert.equal(rows.length,4);
  assert.deepEqual(rows[0].sources,['ESET','Other']);
  assert.equal(rows[0].labels.length,1);
  assert.equal(rows[1].labels[0].name,'AsyncRAT');
  assert.deepEqual(rows[1].sources,['TweetFeed']);
});

const {expandReport} = require('./ioc.js');
test('tap expansion skips existing nodes and bounds large reports without copying source claims',()=>{
  const entries = Array.from({length:20},(_,n)=>identify('item'+n+'.example.org'));
  const lookup = id=>[{publisher:id.key}];
  const rows = [{id:entries[0]}];
  const added = expandReport(rows,[entries[0],entries[1],...entries],lookup,2);
  assert.deepEqual(added.map(r=>r.id),entries.slice(1,3));
  assert.deepEqual(added[0].sources,[entries[1].key]);
  assert.equal(expandReport(entries.slice(0,11).map(id=>({id})),entries,lookup,3).length,1);
  assert.equal(expandReport(entries.map(id=>({id})),entries,lookup,3).length,0);
});

const {correlationIndex} = require('./ioc.js');
test('cross-study matches use distinct files and publisher counts use distinct names',()=>{
  const id = identify('example.org');
  const hit = {...id,publisher:'ESET',title:'One',link:'study1'};
  const hits = [hit,hit];
  const groups = ()=>correlationIndex(new Map([[id.key,hits]]),new Map(),()=>hits).map(g=>g.name);
  assert.deepEqual(groups(),[]);
  hits.push({...hit,link:'study2',title:'Two'});
  assert.deepEqual(groups(),['Shared across studies']);
  hits.push({...hit,publisher:'Other'});
  assert.deepEqual(groups(),['Shared across publishers','Shared across studies']);
});
test('a file needs the same post and a different exact host publisher for a three-step path',()=>{
  const file = identify('f'.repeat(64)), url = identify('https://sub.example.org/x');
  const members = new Map([[file.key,file]]);
  const hits = [{...file,publisher:'TweetFeed',members,link:'post1',date:'2026-07-02'}];
  const records = new Map([[file.key,hits]]);
  let publisher='TweetFeed';
  const lookup = r=>r.key===url.host.key ? [{publisher}] : hits;
  const groups = ()=>correlationIndex(records,new Map(),lookup);
  assert.equal(groups().length,0);
  members.set(url.key,url);
  assert.equal(groups().length,1);
  publisher='Host feed';
  const chain = groups().find(g=>g.name==='Files with a listed URL host');
  assert.deepEqual(chain.evidence.get(file.key).path,[url,url.host]);
  assert.equal(chain.evidence.get(file.key).post,'post1');
  hits.push({...hits[0],link:'post2'});
  assert(!groups().some(g=>g.name==='Mentioned on multiple days'));
  hits.push({...hits[0],link:'post3',date:'2026-07-05'});
  assert.deepEqual(groups().find(g=>g.name==='Mentioned on multiple days').evidence.get(file.key).days,
    ['2026-07-02','2026-07-05']);
});
test('multiple URLs on a host never imply the host is separately listed',()=>{
  const urls = ['a','b'].map(part=>identify('https://example.org/'+part));
  const hosts = new Map([['example.org',new Map(urls.map(u=>[u.key,u]))]]);
  const groups = correlationIndex(new Map(),hosts,()=>[]);
  assert.deepEqual(groups.map(g=>g.name),['Hosts with multiple URLs']);
  assert.deepEqual(groups[0].evidence.get('example.org').path,urls);
});

const {connectionPath} = require('./ioc.js');
test('network paths keep study, publisher and post evidence distinct',()=>{
  const file = identify('c'.repeat(64)), url = identify('https://example.org/file');
  const names = ['A','B','C'];
  for (const type of ['publishers','reports']) {
    const steps = connectionPath(type,file,{names});
    assert.equal(steps[0].title,'A');
    assert.equal(steps[1].id,file);
    assert.equal(steps[2].title,'B');
    assert.match(steps[2].caption,/1 more/);
    assert.equal(steps[0].caption,type==='reports'?'Study':'Publisher');
  }
  const chain = connectionPath('chains',file,{path:[url,url.host],summary:'Host listed by B'});
  assert.deepEqual(chain.map(step=>step.id),[file,url,url.host]);
  assert.match(chain[1].caption,/same post/);
  assert.equal(chain[2].caption,'Host listed by B');
  const mention = connectionPath('mentioned',file,{path:[url]});
  assert.equal(mention[1].title,'Same public post');
  assert.equal(mention[2].id,url);
});
test('host and date networks navigate to exact entries only',()=>{
  const a = identify('https://example.org/a'), b = identify('https://example.org/b');
  const host = a.host;
  const reused = connectionPath('reused',host,{path:[a,b],summary:'2 distinct URLs'});
  assert.deepEqual(reused.map(step=>step.id),[a,host,b]);
  const listed = connectionPath('listed',host,{path:[a],source:'A'});
  assert.deepEqual(listed.map(step=>step.id),[a,host,host]);
  assert.equal(listed[2].title,'A');
  const days = ['2026-02-01','2026-02-03','2026-02-04'];
  const repeated = connectionPath('repeated',a,{days});
  assert.equal(repeated[0].title,days[0]);
  assert.equal(repeated[2].title,days[2]);
  assert.match(repeated[1].caption,/3 days/);
});

const {buildNetwork,networkSlice} = require('./ioc.js');
test('combined network shares exact nodes and preserves the layer behind each edge',()=>{
  const url=identify('https://example.org/a'), host=url.host;
  const hits=[{...host,publisher:'First'}, {...host,publisher:'Second'}];
  const records=new Map([[host.key,hits]]);
  const hosts=new Map([[host.key,new Map([[url.key,url]])]]);
  const model=buildNetwork(correlationIndex(records,hosts,()=>hits),[],()=>hits);
  const graph=networkSlice(model,0);
  assert.equal(graph.nodes.size,4);
  assert.equal(graph.nodes.get('ioc:example.org').records.size,2);
  assert.equal(graph.lines.size,3);
  const overlap=[...graph.lines.values()].find(edge=>edge.types.size===2);
  assert.deepEqual([...overlap.types].sort(),['listed','publishers']);
  assert.equal([...graph.lines.values()].filter(edge=>edge.types.has('listed')).length,2);
});
test('combined graph keeps unrelated posts and same-name studies distinct across expansions',()=>{
  const file=identify('a'.repeat(64)), other=identify('b'.repeat(64)), peer=identify('192.0.2.5');
  const records=new Map();
  for(const id of [file,other]){
    const members=new Map([[id.key,id],[peer.key,peer]]);
    records.set(id.key,[{...id,publisher:'TweetFeed',link:id.key,members,date:'2026-01-01'},
      {...id,publisher:'ESET',link:'study-'+id.key,title:'One'},
      {...id,publisher:'ESET',link:'other-'+id.key,title:'Two'}]);
  }
  const lookup=id=>records.get(id.key)||[];
  const model=buildNetwork(correlationIndex(records,new Map(),lookup),[],lookup);
  const slice=networkSlice(model,0,[...model.layers.values()].flat());
  assert.equal([...slice.nodes.values()].filter(n=>n.kind==='Post').length,2);
  assert.equal([...slice.nodes.values()].filter(n=>n.kind==='Study').length,4);
  assert.equal(slice.nodes.get('ioc:192.0.2.5').records.size,2);
  assert.notDeepEqual([...networkSlice(model,0).shown],[...networkSlice(model,1).shown]);
});

const {matchingTopics,findNetwork,searchSlice} = require('./ioc.js');
test('name search reaches unfeatured files, including large groups without sampling',()=>{
  const name='Embargo · Ransomware toolkit';
  const rows=new Map();
  for(let i=0;i<75;i++) {
    const id=identify(i.toString(16).padStart(64,'0'));
    rows.set(id.key,{...id,publisher:'ESET',title:name,link:'report'});
  }
  const topics=new Map([[name,{name,rows}]]);
  assert.deepEqual(matchingTopics('EMBARGO ransomware group',topics).map(t=>t.name),[name]);
  const lookup=id=>rows.has(id.key)?[rows.get(id.key)]:[];
  const result=findNetwork(name,topics,lookup,new Map(),{incident:new Map()});
  const graph=searchSlice(result,new Set(result.layers.keys()));
  assert(graph.grouped);
  assert.equal(graph.all.length,76);
  assert.equal(result.matched.size,75);
  assert.equal(graph.nodes.size,3);
  const last=[...rows.keys()].at(-1);
  assert(graph.all.some(n=>n.id?.key===last));
  const byFile=findNetwork(last,topics,lookup,new Map(),{incident:new Map()});
  assert.equal(searchSlice(byFile,new Set(['research'])).all[0].title,name);
  assert.equal(searchSlice(byFile,new Set()).all.length,0);
});
test('network search separates publisher, exact host and unknown URL',()=>{
  const host=identify('example.org');
  const lookup=id=>id.key===host.key?[{...host,publisher:'Example'}]:[];
  const search=term=>findNetwork(term,new Map(),lookup,new Map(),{incident:new Map()});
  const result=search('example[.]org');
  assert.equal(result.root.id.key,host.key);
  assert.equal(searchSlice(result,new Set(['publishers'])).all[0].title,'Example');
  const url=search('hxxps://example[.]org/Case');
  assert(url.hostOnly);
  assert.equal(url.root.id.key,'https://example.org/Case');
  assert(!url.layers.has('publishers'));
  assert.equal(search('unknown.example.org'),null);
});

test('globe features loaded research and excludes empty or inferred groups', () => {
  const {globeTopics} = require('./ioc.js');
  const rows = new Map([['id',{}]]);
  const one = {kind:'Ransomware research',rows}, two = {...one};
  const malware = {kind:'Malware research',rows};
  const topics = new Map([one,two,malware,{...one,evidence:true},{...malware,rows:new Map()}]
    .map((topic,i)=>[i,topic]));
  assert.deepEqual(globeTopics(topics),[one,malware,two]);
  assert.deepEqual(globeTopics(new Map()),[]);
});

test('3D network shares exact indicators and only draws reported links', () => {
  const {orbitScene} = require('./globe.js');
  const group = keys=>({rows:keys.map(key=>({key})),short:r=>r.key});
  const scene = orbitScene([group(['one','shared']),group(['two','shared'])]);
  assert.equal(scene.nodes.length,3);
  assert.equal(scene.arcs.length,4);
  assert.equal(scene.arcs[1].target,scene.arcs[3].target);
  for (const {hub,target,path} of scene.arcs) {
    assert(hub.rows.some(row=>row.key===target.row.key));
    for (const point of path) assert(Math.hypot(...point)>=.99999);
    assert(Math.hypot(...path[16])>1);
  }
  assert.equal(orbitScene(Array(12).fill(group(['one']))).hubs.length,6);
});

test('globe uses elapsed time, limits idle frames and skips hidden time', () => {
  const {motionClock} = require('./globe.js');
  for (const rate of [60,90,120]) {
    const clock=motionClock();
    let elapsed=0, frames=0;
    for (let i=0;i<=rate;i++) {
      const delta=clock.advance(i*1000/rate);
      elapsed+=delta;
      if (delta) frames++;
    }
    assert.equal(frames,60);
    assert.equal(elapsed,1000);
    assert.equal(clock.advance(5000),80);
    clock.reset();
    assert.equal(clock.advance(90000),0);
  }
});

test('globe focus includes exact cross-report links without following unrelated neighbors', () => {
  const {orbitScene,orbitFocus}=require('./globe.js');
  const report=(index,key,extra=[])=>({index,rows:[{key}],short:r=>r.key,members:new Set([key,...extra])});
  const scene=orbitScene([report(0,'shared'),report(1,'two',['shared']),report(2,'other')]);
  const file=orbitFocus(scene,scene.nodes[0]);
  assert.equal(file.links.size,2);
  assert.deepEqual([...file.points],[scene.nodes[0],scene.hubs[0],scene.hubs[1]]);
  const group=orbitFocus(scene,{...scene.hubs[1],total:8});
  assert.equal(group.more,6);
  assert.equal(group.links.size,2);
  assert(group.points.has(scene.nodes[0]) && group.points.has(scene.nodes[1]));
  assert(!group.points.has(scene.hubs[0]));
  assert.equal(orbitFocus(scene,null),null);
});

test('catalog search combines date, vendor, product and known ransomware use', () => {
  const {prepareCatalog,filterCatalog}=require('./lookup.js');
  const vulnerabilities=['2025-12-31','2026-01-06','2026-01-07'].map((dateAdded,i)=>({
    dateAdded, cveID:'CVE-2025-1234'+(i||''), vendorProject:'North', product:'Blue Sky',
    knownRansomwareCampaignUse:i===1?'Unknown':'Known'
  }));
  const data={dateReleased:'2026-01-07',count:3,vulnerabilities};
  const {items}=prepareCatalog(data);
  assert.deepEqual(filterCatalog(items,'SKY north',false,'2025-12-31','2026-01-06'),[vulnerabilities[1],vulnerabilities[0]]);
  assert.deepEqual(filterCatalog(items,'',true,'2025-12-31','2026-01-06'),[vulnerabilities[0]]);
  assert.deepEqual(filterCatalog(items,'cve-2025-1234',false),[vulnerabilities[0]]);
  assert.throws(()=>prepareCatalog({...data,count:4}));
  assert.throws(()=>prepareCatalog({...data,dateReleased:'2026-01-06'}));
  assert.throws(()=>prepareCatalog({...data,vulnerabilities:[...items.slice(1),items[1]]}));
});

test('CVE mode links only reviewed advisory pairs and resolves the source per edge', () => {
  const {advisoryTopics}=require('./ioc.js');
  const {orbitScene,orbitFocus}=require('./globe.js');
  const reports=advisoryTopics();
  assert.equal(new Set(reports.flatMap(t=>[...t.rows.keys()])).size,37);
  assert.equal(reports.reduce((n,t)=>n+t.rows.size,0),47);
  const scene=orbitScene(reports.map((t,index)=>({index,rows:[...t.rows.values()],short:r=>r.key}))
    .filter(group=>group.rows.some(row=>row.key==='CVE-2017-0144')));
  const match=scene.nodes.find(n=>n.row.key==='CVE-2017-0144');
  const evidence=[...orbitFocus(scene,match).links].map(edge=>reports[edge.hub.index]);
  assert.deepEqual(evidence.map(t=>t.name),['RansomHub','WannaCry']);
  assert.equal(new Set(evidence.map(t=>t.rows.get(match.row.key).link)).size,2);
  for (const t of reports) for (const [id,row] of t.rows) {
    assert.match(id,/^CVE-\d{4}-\d{4,}$/);
    if (t.name==='Sorry') {
      assert.equal(id,'CVE-2026-142748');
      assert.equal(row.link,'https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/');
      continue;
    }
    if (['Cuba','FormBook','Play'].includes(t.name)) {
      assert.equal(row.link,'https://www.cisa.gov/news-events/cybersecurity-advisories/'+t.source.split(' ').pop().toLowerCase());
      continue;
    }
    assert.match(row.link,/^https:\/\/www\.(?:cisa|ic3)\.gov\/.+\.pdf#page=\d+$/);
  }
});

test('archive keeps shared CVEs separate and excludes speculative and broker-only links',()=>{
  const {advisoryTopics}=require('./advisories.js');
  const topics=advisoryTopics([['G0000','Play','CVE-2018-13379','T1190',true]]);
  assert.equal(topics.filter(t=>t.name==='Play' && t.rows.has('CVE-2018-13379')).length,1);
  const report=name=>topics.find(t=>t.name===name);
  assert.equal(report('Akira').archiveYear,'2024');
  assert.ok(report('Akira').rows.get('CVE-2024-40711').link.endsWith('251113.pdf#page=5'));
  assert.ok(!report('Play').rows.has('CVE-2024-57727'));
  assert.ok(!report('RansomHub').rows.has('CVE-2020-0787'));
  const shared=topics.filter(t=>t.rows.has('CVE-2020-1472'));
  assert.deepEqual(shared.map(t=>t.name),['Black Basta','Cuba','RansomHub']);
  assert.equal(new Set(shared.map(t=>t.rows.get('CVE-2020-1472').link)).size,3);
});

const {discoveries,productFindings,discoveryGraph}=require('./ioc.js');
test('discoveries count distinct entries per research file and separate snapshots',()=>{
  const file=identify('a'.repeat(64)), domain=identify('example.org');
  const a={publisher:'ESET',title:'Study A',link:'a'};
  const b={publisher:'Talos',study:{name:'Study B'},link:'b'};
  const feed={publisher:'List',stamp:'2026-01-20',link:'list'};
  const records=new Map([[file.key,[{...file,...a},{...file,...a},{...file,...b}]],
    [domain.key,[{...domain,...a}]]]);
  const lookup=id=>[...records.get(id.key),...(id===records.get(domain.key)[0]?[feed]:[])];
  const hosts=new Map();
  const stories=discoveries(correlationIndex(records,hosts,lookup),hosts,lookup,records);
  assert.equal(stories.length,2);
  assert.equal(stories[0].score,.5);
  assert.equal(stories[0].rows.size,1);
  assert.equal(stories[1].type,'publishers');
  assert.match(stories[1].metric,/2026-01-20/);
  const slice=searchSlice(discoveryGraph(stories[0]),new Set(['reports']));
  assert.equal(slice.lines.size,2);
  assert.equal(slice.nodes.size,3);
});

test('host findings retain every path and distinguish a listing by another publisher',()=>{
  const urls=Array.from({length:12},(_,i)=>identify('https://example.org/'+i));
  const hosts=new Map([['example.org',new Map(urls.map(r=>[r.key,r]))]]);
  const stories=discoveries([],hosts,r=>[{publisher:r.kind==='URL'?'A':'B'}],new Map());
  assert.equal(stories[0].cross,true);
  assert.equal(searchSlice(discoveryGraph(stories[0]),new Set(['reused'])).lines.size,12);
  assert.equal(discoveries([],hosts,()=>[{publisher:'A'}],new Map())[0].cross,false);
  assert.deepEqual(discoveries([],new Map(),()=>[],new Map()),[]);
});

test('product watch separates vendors, counts days and respects the inclusive release window',()=>{
  const items=['2026-04-30','2026-04-30','2026-04-01','2026-03-31','2026-04-23']
    .map((dateAdded,i)=>({vendorProject:i===4?'B':'A',product:'Core',dateAdded,cveID:'CVE-2026-100'+i}));
  const results=productFindings({items,date:'2026-04-30'});
  assert.equal(results.length,1);
  assert.equal(results[0].days,2);
  assert.equal(results[0].rows.size,3);
  const graph=searchSlice(discoveryGraph(results[0]),new Set(['products']));
  assert.equal(graph.lines.size,3);
  assert.ok(graph.all.every(p=>p.kind==='CVE' && !p.id));
});

test('large discoveries collapse entries without inventing a direct link between studies',()=>{
  const rows=new Map(Array.from({length:34},(_,i)=>{
    const row=identify('item'+i+'.example.org');
    return [row.key,row];
  }));
  const hubs=['A','B'].map(key=>({key,title:key,kind:'Study'}));
  const slice=searchSlice(discoveryGraph({type:'reports',rows,hubs}),new Set(['reports']));
  assert.equal(slice.grouped,true);
  assert.equal(slice.all.length,35);
  assert.equal(slice.lines.size,2);
  assert.ok([...slice.lines.values()].every(edge=>[edge.a,edge.b].includes('Collection:Domain')));
});

test('remembered sources require an exact, unexpired set of reviewed options',()=>{
  const {readChoices,sourceVersion}=require('./ioc.js');
  const now=Date.UTC(2026,11,20);
  const saved={ids:['studies','community'],until:now+90*86400000,version:sourceVersion};
  const parse=changes=>readChoices(JSON.stringify({...saved,...changes}),now);
  assert.deepEqual(parse({}),saved);
  assert.equal(readChoices('{'),null);
  for (const changes of [{until:now},{until:saved.until+1},{version:'old'},
    {ids:['community','community']},{ids:['other']},{ids:['constructor']},{ids:[]},{ids:true}])
    assert.equal(parse(changes),null);
});

test('weekly baseline handles small numbers and existing peaks',()=>{
  const {weeklySignal,productKey}=require('./lookup.js');
  assert.equal(weeklySignal([0,0,0,0,0,0,0,4]).unusual,false);
  assert.equal(weeklySignal([7,5,5,5,6,1,2,10]).unusual,true);
  assert.equal(weeklySignal([7,5,5,5,6,1,2,9]).unusual,false);
  assert.equal(weeklySignal([5]),null);
  assert.notEqual(productKey({product:'Core',vendorProject:'A'}),productKey({product:'Core',vendorProject:'B'}));
  assert.equal(productKey({product:'Core'}),'');
});
test('connection changes ignore revision churn and identify added paths',async()=>{
  const {markChanges,snapshotStories}=require('./ioc.js');
  const story={type:'reports',hubs:[{key:'/blob/'+'a'.repeat(40)+'/study'}],rows:new Map([['example.org',{}]])};
  const first=await snapshotStories([story]);
  story.hubs[0].key=story.hubs[0].key.replaceAll('a','b');
  story.rows.set('another.example',{});
  assert.equal(markChanges(await snapshotStories([story]),first.map(r=>r.id)),1);
  assert.deepEqual([...story.fresh],['another.example']);
});

test('a shared flaw opens the chosen report and unknown links cannot introduce claims',()=>{
  const {advisoryTopics,advisorySelection}=require('./advisories.js');
  const list=advisoryTopics();
  assert.deepEqual(advisorySelection('#cve-links?id=CVE-2017-0144&report=WannaCry',list),
    {key:'CVE-2017-0144',report:'WannaCry'});
  assert.equal(advisorySelection('#cve-links?id=CVE-2017-0144&report=Akira',list).report,'RansomHub');
  assert.deepEqual(advisorySelection('#cve-links?id=unknown',list),{});
  assert.equal(advisorySelection('#other',list),null);
});
test('direct links deduplicate entries without linking sources to each other',()=>{
  const {directLinks}=require('./ioc.js');
  const [a,b,c,d]=['study','file','publisher','domain'].map(key=>({key}));
  const rows=[{parts:[a,b,c]},{parts:[a,d]},{parts:[a,b]}];
  assert.deepEqual([...directLinks(a.key,rows).keys()],['file','domain']);
  assert.deepEqual([...directLinks(b.key,rows).keys()],['study','publisher']);
});

const {advisoryFindings}=require('./ioc.js');
test('only named report members and exact title CVEs become references',()=>{
  const report={type:'report',name:'CVE-2025-1234 and cve-2025-1234',object_refs:['file','v','m','a']};
  const objects=[report,{type:'indicator',id:'file',pattern:"[domain-name:value = 'example.org']"},
    {type:'malware',id:'m',name:'Sample RAT'},{type:'intrusion-set',id:'a',name:'Sample Group'},
    {type:'threat-actor',id:'other',name:'Unrelated'},
    {type:'vulnerability',id:'v',external_references:[{source_name:'cve',external_id:'CVE-2020-8888'},
      {source_name:'other',external_id:'CVE-2020-7777'}]}];
  const parse=()=>studyRows('talos',JSON.stringify({objects}));
  assert.deepEqual([...parse().members.keys()].sort(),['CVE-2020-8888','CVE-2025-1234','Sample Group','Sample RAT']);
  report.name='TLP:AMBER CVE-2020-8888';
  assert.throws(parse);
  const csv='type,data,info\ndescription,,CVE-2024-1234 and CVE-2025-1234x\ndomain,example.org,CVE-2025-2345';
  assert.deepEqual([...studyRows('huntress',csv).members.keys()],['CVE-2024-1234']);
});

test('mixed report graph keeps references visible without drawing exploit edges',()=>{
  const rows=new Map();
  for(let i=0;i<40;i++){
    const id=identify('host'+i+'.example.org');
    rows.set(id.key,{...id,publisher:'Sample',link:'report'});
  }
  const cve='CVE-2025-1234';
  const topic={name:'Sample',rows,members:new Map([[cve,'CVE'],['Sample RAT','Malware']])};
  const [story]=advisoryFindings([topic],[]);
  const graph=discoveryGraph(story);
  assert.equal(graph.records.size,42);
  for(const r of graph.records) assert.equal(r.parts[0].key,'Study:report');
  const slice=searchSlice(graph,new Set(['advisory']));
  assert.ok(slice.grouped && slice.nodes.has('CVE:'+cve) && slice.nodes.has('Malware:Sample RAT'));
  assert.equal(slice.lines.size,3);
  const reviewed=[{related:'Sample',name:'Reviewed',source:'Agency',rows:new Map([[cve,{key:cve,kind:'CVE',link:'agency'}]])}];
  delete topic.members;
  assert.equal(advisoryFindings([topic],reviewed)[0].rows.get(cve).link,'agency');
  topic.name='Sample 2';
  assert.equal(advisoryFindings([topic],reviewed).length,0);
});

test('WithSecure parsers retain only reviewed labels and validated file hashes',()=>{
  const {componentRows}=require('./ioc.js');
  const hash='a'.repeat(64);
  const data='Indicator type,Data\nSILKLOADER_SHA256,'+hash+'\nIP,192.0.2.1\nUnknown_SHA256,'+hash;
  assert.deepEqual([...componentRows(data).keys()],['SILKLOADER']);
  assert.deepEqual([...componentRows('Value,Type,Notes\n'+hash+',SHA256,\nexample.org,Domain,').get('Andariel study').keys()],[hash]);
  assert.throws(()=>componentRows(data+'\nTLP:AMBER'));
  assert.throws(()=>componentRows(data.replace(hash,'bad')));
  assert.throws(()=>componentRows('Type,Data\nSILKLOADER_SHA256,'+hash));
});

test('only new report links move to the front and light their own globe arcs',()=>{
  const {prioritizeChanges,markChanges}=require('./ioc.js');
  const {orbitScene}=require('./globe.js');
  const group=()=>({rows:[{key:'shared'}],short:r=>r.key});
  const a=group(),b=group(),c=group(),stories=[a,b,c];
  assert.equal(markChanges([{key:'shared',story:a,id:'seen'},{key:'shared',story:c,id:'added'}],['seen']),1);
  prioritizeChanges(stories);
  assert.deepEqual(stories,[c,a,b]);
  assert.deepEqual(orbitScene(stories).arcs.map(e=>e.fresh),[true,false,false]);
});

test('homepage loading requires a separate current opt-in and a quiet minute',()=>{
  const {readChoices,autoEligible,sourceVersion}=require('./ioc.js');
  const now=Date.UTC(2026,11,20);
  const saved={ids:['studies'],version:sourceVersion,until:now+100000};
  const parse=change=>readChoices(JSON.stringify({...saved,...change}),now);
  assert.equal(autoEligible(parse({}),null,now),false);
  assert.equal(autoEligible(parse({auto:false}),null,now),false);
  assert.equal(parse({auto:'true'}),null);
  assert.equal(parse({auto:true,ids:['invalid']}),null);
  assert.equal(parse({auto:true,version:'old'}),null);
  const base=parse({auto:true,ids:[]});
  assert.deepEqual(base.ids,[]);
  assert.equal(autoEligible(base,null,now),true);
  assert.equal(autoEligible(base,null,base.until),false);
  assert.equal(autoEligible(base,now-59999,now),false);
  assert.equal(autoEligible(base,now-60000,now),true);
  assert.equal(autoEligible(base,NaN,now),false);
});

test('report statistics deduplicate files and count publishers separately from studies',()=>{
  const {reportStats}=require('./ioc.js');
  const hash=identify('a'.repeat(64));
  const hit={...hash,publisher:'A',link:'one',study:{kind:'Ransomware research',name:'Sample'}};
  const records=new Map([[hash.key,[hit,hit,{...hit,link:'two'}]]]);
  const stats=reportStats(records,[]);
  assert.equal(stats.reports,2);
  assert.equal(stats.ransom.length,1);
  assert.equal(stats.shared.length,0);
  assert.equal(stats.comparable,0);
  const list={kind:hash.kind,keys:new Set([hash.key]),hit:{publisher:'B',stamp:'2026-01-01'}};
  const joined=reportStats(records,[list]);
  assert.equal(joined.current.length,1);
  assert.equal(joined.comparable,1);
  assert.equal(joined.shared.length,1);
  assert.equal(joined.shared[0].count,2);
});
test('listed hosts do not count as URL matches and missing list types are excluded',()=>{
  const {reportStats}=require('./ioc.js');
  const records=new Map(['https://example.org/a','other.example.org'].map(value=>{
    const id=identify(value);
    return [id.key,[{...id,publisher:'Infoblox',link:'study'}]];
  }));
  const stats=reportStats(records,[{kind:'Domain',keys:new Set(['example.org']),hit:{publisher:'B'}}]);
  assert.equal(stats.current.length,0);
  assert.equal(stats.comparable,1);
  assert.equal(stats.shared.length,0);
});

test('rankings count each entry once per group and order tied names consistently',()=>{
  const {rankedGroups}=require('./ioc.js');
  assert.deepEqual(rankedGroups([{groups:['B','A','B']},{groups:['C','A']}]),
    [['A',2],['B',1],['C',1]]);
  assert.deepEqual(rankedGroups([]),[]);
});

test('30-day changes separate additions, removals, continuous and returning entries',()=>{
  const {statHistory,statDelta}=require('./ioc.js');
  const day=86400000;
  const save=(history,d,...shared)=>statHistory(history,{shared,current:[],ransom:[]},day*d);
  let checks=save([],1,'old');
  assert.equal(statDelta(checks,'shared'),null);
  checks=save(checks,2,'back','gone','kept');
  checks=save(checks,8,'kept');
  checks=save(checks,31,'kept','back','new');
  assert.equal(checks.length,3);
  assert.deepEqual(statDelta(checks,'shared'),{gone:1,labels:['Every check','Returned','New'],counts:[3,2,1]});
  assert.equal(statDelta(save(checks,32),'shared').gone,1);
  assert.equal(save(checks,62).length,1);
});
test('history keeps only first and last check each UTC day, using per-card fingerprints',async()=>{
  const {statSnapshot,statHistory}=require('./ioc.js');
  const rows=[{key:'ioc:example.org'}];
  const sample=await statSnapshot({shared:rows,current:rows,ransom:[]});
  assert.notEqual(sample.shared[0],sample.current[0]);
  assert.ok(!JSON.stringify(sample).includes('example.org'));
  let checks=[];
  for (const t of [1,5,10,86400000,86400001,86400002]) checks=statHistory(checks,sample,t);
  assert.deepEqual(checks.map(c=>c.time),[1,10,86400000,86400002]);
});

test('discovery globe keeps whole pairs, favors common entries and bounds the scene',()=>{
  const {discoverySet}=require('./ioc.js');
  const {orbitScene}=require('./globe.js');
  const make=(key,values)=>({hubs:[{key}],rows:new Map(values.map(key=>[key,{key}]))});
  const stories=[make('a',['shared','one']),make('b',['two']),make('c',['shared','three'])];
  stories[2].hubs.push({key:'d'});
  const groups=discoverySet(stories,0,0,t=>[...t.rows.values()],3);
  assert.deepEqual(groups.map(g=>g.part.key),['a','c','d']);
  const scene=orbitScene(groups.map(g=>({...g,short:r=>r.key})));
  assert.equal(scene.nodes.length,3);
  assert.equal(scene.arcs.length,6);
  assert.ok(scene.arcs.every(e=>e.hub.members.has(e.target.row.key)));
  const large=Array.from({length:40},(_,i)=>make(String(i),[String(i)]));
  assert.equal(discoverySet(large,21,0,t=>[...t.rows.values()])[0].storyIndex,21);
  assert.equal(discoverySet(large,21,0,t=>[...t.rows.values()]).length,12);
});
test('arc picking uses the nearest visible segment and respects end points',()=>{
  const {closestArc}=require('./globe.js');
  const segments=[0,8].map(y=>({a:{x:0,y},b:{x:100,y},edge:y}));
  assert.equal(closestArc(segments,45,6,5),8);
  assert.equal(closestArc(segments,50,0,5),0);
  assert.equal(closestArc(segments,120,0,5),undefined);
});

test('tour advances once per eight seconds of visible playback and resets on manual navigation',()=>{
  const {discoveryClock}=require('./globe.js');
  const clock=discoveryClock();
  assert.equal(clock.advance(4000),false);
  assert.equal(clock.progress,.5);
  assert.equal(clock.advance(0),false);
  assert.equal(clock.advance(3999),false);
  assert.equal(clock.advance(1),true);
  assert.equal(clock.progress,0);
  clock.advance(7999);
  clock.reset();
  assert.equal(clock.advance(1),false);
});

test('tour puts newly seen connections first and favors recent exact overlap over older matches',()=>{
  const {prioritizeChanges}=require('./ioc.js');
  const make=month=>({type:'reports',hubs:[{publisher:'A',month},{publisher:'B'}],
    rows:new Map([['one',{kind:'Domain'}],['two',{kind:'SHA-256'}]])});
  const old=make('2023-01'),recent=make('2026-04'),fresh=make('2022-01');
  fresh.fresh=new Set(['one']);
  const stories=[old,recent,fresh];
  prioritizeChanges(stories,Date.UTC(2026,3,30));
  assert.deepEqual(stories,[fresh,recent,old]);
  assert.match(recent.brief.text,/A and B have 1 domain and 1 file fingerprint/);
  assert.match(recent.brief.date,/Apr 2026/);
});

test('a list refresh alone cannot date a connection or newly rank an old report',()=>{
  const {discoveryBrief}=require('./ioc.js');
  const story={type:'publishers',hubs:[{title:'Study'},{title:'Source'}],
    rows:new Map([['one',{kind:'IPv4',stamp:'2026-04-30'}]])};
  const brief=discoveryBrief(story,Date.UTC(2026,3,30));
  assert.equal(brief.date,'');
  assert.match(brief.text,/1 IP address from Study also appears/);
  story.hubs[0].month='2028-05';
  assert.equal(discoveryBrief(story,Date.UTC(2026,3,30)).date,'');
});

test('continuous tour keeps the leading discovery on the visible side through a full turn',()=>{
  const {orbitScene}=require('./globe.js');
  const groups=Array.from({length:12},(_,index)=>({index,mapRows:[],members:new Map()}));
  for (let step=0;step<90;step++) {
    const yaw=step*Math.PI/45;
    const scene=orbitScene(groups,{yaw,tilt:0});
    const [x,,z]=scene.hubs[0].point;
    assert.equal(scene.hubs[0].index,0);
    // Eight seconds of a 90-second turn spans 16 degrees either side of center.
    for (const angle of [yaw-16*Math.PI/180,yaw,yaw+16*Math.PI/180]) {
      assert.ok(z*Math.cos(angle)-x*Math.sin(angle)>0);
    }
  }
});

test('tour changes preserve the surface coordinates and pulse of shared connections',()=>{
  const {orbitScene}=require('./globe.js');
  const reports=ids=>ids.map((id,index)=>({
    index,storyIndex:id,part:{key:String(id)},color:'color'+index,short:r=>r.key,
    mapRows:[{key:'shared'},{key:'entry'+id}]
  }));
  let scene=orbitScene(reports([1,2,3]));
  for (let step=1;step<=24;step++) {
    const next=orbitScene(reports(step%2?[3,4,1]:[1,2,3]),{yaw:step*Math.PI/6,tilt:0},scene);
    assert.equal(new Set(next.hubs.map(h=>h.slot)).size,3);
    for (const edge of next.arcs) {
      const old=scene.arcs.find(e=>e.hub.id===edge.hub.id && e.target.row.key===edge.target.row.key);
      assert.equal(edge.incoming,!old);
      if (!old) continue;
      assert.deepEqual(edge.path,old.path);
      assert.equal(edge.phase,old.phase);
      assert.equal(edge.hub.color,old.hub.color);
    }
    scene=next;
  }
});

test('long globe routes move in equal angular steps and stay above the surface',()=>{
  const {route}=require('./globe.js');
  for (const end of [[0,0,-1],[.6,0,-.8],[0,1,0]]) {
    const path=route([0,0,1],end);
    assert.deepEqual(path.at(-1),end);
    const angles=path.map(v=>Math.acos(v[2]/Math.hypot(...v)));
    for (const [i,v] of path.entries()) {
      assert.ok(Math.hypot(...v)>=.99999);
      assert.ok(Math.abs(angles[i]-angles.at(-1)*i/(path.length-1))<1e-6);
    }
  }
});

test('IP map preserves range boundaries, gaps and the Earth longitude offset',()=>{
  const {findPlace,locationReports}=require('./ioc.js');
  const {orbitScene}=require('./globe.js');
  const tile=[[123,124,0,126,126,1],[[45,15,'Example','ZZ'],[-10,-100,'Other','ZZ']]];
  assert.equal(findPlace(tile,'0.0.0.122'),null);
  assert.equal(findPlace(tile,'0.0.0.123').lat,45);
  assert.equal(findPlace(tile,'0.0.0.124').lon,15);
  assert.equal(findPlace(tile,'0.0.0.125'),null);
  assert.equal(findPlace(tile,'0.0.0.126').lon,-100);
  const place=findPlace(tile,'0.0.0.123');
  const rows=[{key:'a',kind:'IPv4',place},{key:'b',kind:'IPv4',place},{key:'c',kind:'IPv4'}];
  const scene=orbitScene([{geo:true,index:0,origin:place,mapRows:rows}]);
  assert.equal(scene.arcs.length,2);
  assert.deepEqual(scene.nodes[0].point,scene.nodes[1].point);
  assert.ok(Math.abs(scene.nodes[0].point[1]+Math.SQRT1_2)<1e-8);
  assert.equal(scene.nodes[0].point[0],0);
  const reports=locationReports([{name:'Study',rows:new Map([['a',rows[0]],['host',{kind:'Domain'}]])},
    {name:'Unrelated',rows:new Map([['host',{kind:'Domain'}]])}]);
  assert.equal(reports.length,1);
  assert.deepEqual([...reports[0].rows.keys()],['a']);
});

test('combined IP map deduplicates exact matches and keeps colocated IPs separate',()=>{
  const {mapBatch}=require('./ioc.js');
  const {orbitScene,orbitFocus,mapCenter}=require('./globe.js');
  const report=(name,keys)=>({name,rows:new Map(keys.map(key=>[key,{key,kind:'IPv4'}]))});
  const input=[report('A',['one','two','both']),report('B',['three','both','five']),report('C',['four'])];
  const {page,reportsShown}=mapBatch(input,0,2);
  assert.equal(page[0].key,'both');
  assert.equal(page.length,4);
  assert.equal(reportsShown.length,2);
  for (const row of page) row.place={lat:40,lon:179,label:'Same city'};
  assert.equal(input[0].rows.get('one').place,undefined);
  const origin=mapCenter([{lat:40,lon:179},{lat:40,lon:-179}]);
  assert.ok(Math.abs(Math.sin(origin.lon*Math.PI/180))<.01);
  const scene=orbitScene(reportsShown.map(g=>({...g,origin,mapRows:g.rows})));
  assert.equal(scene.nodes.length,4);
  assert.equal(scene.arcs.length,5);
  assert.notDeepEqual(scene.hubs[0].point,scene.hubs[1].point);
  assert.equal(orbitFocus(scene,{row:page[0]}).links.size,2);
  assert.equal(orbitFocus(scene,{row:{key:'one'}}).links.size,1);
  assert.equal(mapBatch(input,2,2).reportsShown[0].index,2);
});

test('IP tour groups matching reports, highlights shared IPs first and visits every mapped report',()=>{
  const {mapOrder,mapBatch,mapHighlights}=require('./ioc.js');
  const study=(name,keys)=>({name,rows:new Map(keys.map(key=>[key,{key}]))});
  const reports=[study('A',['one']),study('B',['shared','another']),study('C',['two']),study('D',['shared'])];
  const sorted=mapOrder(reports,2);
  assert.deepEqual(sorted.map(t=>t.name),['B','D','A','C']);
  assert.equal(reports[0].name,'A');
  const visited=[];
  for (const start of [0,2]) {
    const {page,reportsShown}=mapBatch(sorted,start,2);
    const groups=reportsShown.map(g=>({...g,mapRows:g.rows}));
    const highlights=mapHighlights(groups,page);
    if (!start) {
      assert.equal(highlights[0].row.key,'shared');
      assert.equal(highlights[0].links.length,2);
    }
    for (const stop of highlights) if (stop.group) visited.push(stop.group.index);
  }
  assert.deepEqual(visited,[0,1,2,3]);
  assert.deepEqual(mapHighlights([],[]),[]);
});

test('manual IP highlights wrap both ways across uneven sets',()=>{
  const {mapStepTarget}=require('./ioc.js');
  assert.deepEqual(mapStepTarget(1,4,1,0,3),{batch:0,index:2});
  assert.deepEqual(mapStepTarget(0,4,-1,0,3),{batch:2,index:-1});
  assert.deepEqual(mapStepTarget(0,1,1,2,3),{batch:0,index:0});
  assert.deepEqual(mapStepTarget(0,4,-1,0,1),{batch:0,index:-1});
});

test('report layout moves a diamond away from a pin without relocating the IP',()=>{
  const {orbitScene}=require('./globe.js');
  const origin={lon:15,lat:0};
  const u=.78*Math.cos(.72),v=.78*Math.sin(.72),z=Math.sqrt(1-.78**2);
  const place={lon:15+Math.atan2(u,z)*180/Math.PI,lat:-Math.asin(v)*180/Math.PI};
  const scene=orbitScene([0,1].map(index=>({geo:true,index,origin,mapRows:[{key:'shared',place}]})));
  const pin=scene.nodes[0].point;
  assert.ok(Math.hypot(pin[0]-u,pin[1]-v,pin[2]-z)<1e-8);
  assert.ok(scene.hubs.every(h=>Math.hypot(...pin.map((x,i)=>x-h.point[i]))>.3));
});

test('IP clusters split with zoom, preserve exact evidence and cross the date line',()=>{
  const {orbitScene,clusterMap,orbitFocus}=require('./globe.js');
  const row=(key,lon)=>({key,place:{lat:0,lon,label:'Example'}});
  const a=row('a',177), b=row('b',-177), c=row('c',177), far=row('far',20);
  const scene=orbitScene([[a,b,far],[b,c]].map((mapRows,index)=>({
    geo:true,index,mapRows,origin:a.place,label:'Report '+index
  })));
  const overview=clusterMap(scene,140,24);
  assert.equal(overview.nodes.length,2);
  const cluster=overview.nodes.find(n=>n.cluster);
  assert.equal(cluster.members.length,3);
  assert.equal(cluster.hubs.length,2);
  assert.equal(overview.arcs.length,3);
  assert.equal(orbitFocus(scene,cluster).links.size,4);
  assert.equal(orbitFocus(scene,{row:a}).links.size,1);
  assert.equal(orbitFocus(scene,{row:b}).links.size,2);
  const closer=clusterMap(scene,420,24);
  assert.equal(closer.nodes.length,3);
  assert.deepEqual(closer.nodes.find(n=>n.cluster).members.map(n=>n.row.key),['a','c']);
  assert.equal(scene.nodes.length,4);
  assert.equal(scene.arcs.length,5);
});

test('larger IP map samples give each report a turn and keep unique colors',()=>{
  const {mapBatch}=require('./ioc.js');
  const studies=Array.from({length:10},(_,i)=>({
    name:'Study '+i,rows:new Map(Array.from({length:6},(_,j)=>[i+'-'+j,{key:i+'-'+j}]))
  }));
  for (const [size,passes] of [[6,3],[9,4]]) {
    const {page,reportsShown}=mapBatch(studies,0,size,passes);
    assert.equal(page.length,size*passes);
    assert.equal(new Set(reportsShown.map(g=>g.color)).size,size);
    assert.ok(reportsShown.every(g=>g.rows.length===passes));
  }
});

test('cluster camera turns forward, holds the close-up and restores the ordinary tour',()=>{
  const {clusterFlight,flightFrame,discoveryClock}=require('./globe.js');
  const plan=clusterFlight(.4,-.1,1,{lon:145,lat:30},.15);
  const clock=discoveryClock();
  clock.reset(plan.duration);
  let last=flightFrame(plan,0);
  assert.equal(last.zoom,1);
  for (let t=20;t<plan.duration;t+=20) {
    const frame=flightFrame(plan,t);
    assert.ok(frame.yaw>=last.yaw);
    assert.ok(Math.abs(frame.zoom-last.zoom)<.05);
    last=frame;
  }
  assert.equal(flightFrame(plan,plan.turn+3000).zoom,plan.peak);
  assert.equal(flightFrame(plan,plan.duration).zoom,1);
  assert.ok(plan.peak>clusterFlight(0,0,1,{lon:0,lat:0},.4).peak);
  assert.equal(clock.advance(plan.duration-1),false);
  assert.equal(clock.advance(1),true);
  assert.equal(clock.advance(8000),true);
});

test('close-ups prioritize shared addresses and named reports without inventing links',()=>{
  const {mapHighlights}=require('./ioc.js');
  const points=Array.from({length:8},(_,i)=>({key:String(i)}));
  const groups=[[0,1,2,3],[2,4,5],[6,7]].map((ids,index)=>({index,mapRows:ids.map(i=>points[i])}));
  const reports=[{kind:'Reported scanning'},{kind:'Malware research'},{kind:'Ransomware research'}];
  const clusters=[0,2,4,6].map(i=>({
    members:points.slice(i,i+2).map(row=>({row})),hubs:groups.filter(g=>g.mapRows.includes(points[i]))
  }));
  const stops=mapHighlights(groups,points,clusters,reports);
  assert.deepEqual(stops.filter(s=>s.cluster).map(s=>s.cluster),[clusters[1],clusters[2]]);
  assert.equal(stops[0].shared,1);
  assert.equal(stops[1].shared,0);
  assert.equal(stops[2].row,points[2]);
  assert.deepEqual(stops.slice(3).map(s=>s.group),groups);
  assert.ok(!mapHighlights(groups,points,[clusters[0]],reports)[0].cluster);
});

test('cluster stories separate shared IP evidence from other reports in the area',()=>{
  const {clusterBrief}=require('./ioc.js');
  const a={}, b={}, addresses=[a,b];
  const links=[a,a,b].map((row,index)=>({index,mapRows:[row]}));
  const reports=[{kind:'Recent studies',members:new Map([['CVE-2025-12345','CVE']])},
    {kind:'Recent studies'},{name:'Interlock · Cisco Talos',kind:'Ransomware research'}];
  assert.deepEqual(clusterBrief({addresses,links},reports),{
    summary:'1 IP appears in 2 reports',detail:'Other reports in this cluster mention Interlock.'});
  reports[0].members.set('Example','Malware');
  reports[1].members=new Map([['Example','Malware'],['Group A','Reported actor']]);
  assert.equal(clusterBrief({addresses,links},reports).detail,'Shared IP reports mention Example and Group A.');
  assert.deepEqual(clusterBrief({addresses,links:links.slice(1)},reports),{
    summary:'2 nearby IPs in 2 separate reports',detail:'Reports mention Example, Group A, Interlock.'});
});

test('four-week changes handle zero baselines and compare equal windows',()=>{
  const {trendSummary}=require('./lookup.js');
  const t=trendSummary([11,7,19,6,12,28,16,16]);
  assert.deepEqual([t.current,t.previous,t.change,t.median],[72,43,67,12]);
  assert.equal(trendSummary([0,0,0,0,1,0,0,0]).change,null);
  assert.equal(trendSummary([1,0,0,0,0,0,0,0]).change,-100);
});

test('recurrence counts distinct weeks and first listings use all supplied history',()=>{
  const {productHistory}=require('./lookup.js');
  const weeks=[{from:'2026-01-01',until:'2026-01-07'},{from:'2026-01-08',until:'2026-01-14'}];
  const row=(dateAdded,vendorProject='A',product='App')=>({dateAdded,vendorProject,product});
  const h=productHistory([row('2026-01-14'),row('2026-01-07'),row('2026-01-01'),
    row('2025-02-01'),row('2026-01-08','B'),row('2026-01-14','B'),row('2026-01-15','C'),
    row('2026-01-10','D','')],weeks);
  assert.equal(h.total,2);
  assert.deepEqual(h.recurring.map(p=>p.counts),[[2,1]]);
  assert.deepEqual(h.weekly.map(w=>[w.fresh,w.returning]),[[0,1],[1,1]]);
  assert.equal(h.weekly[1].ranked[0].name,'B · App');
  assert.equal(productHistory([],weeks).recurring.length,0);
});

test('weekly names require a cited CVE, not a vendor, product, or ransomware flag',()=>{
  const {evidenceByWeek,productKey}=require('./lookup.js');
  const {advisoryTopics}=require('./advisories.js');
  const row={vendorProject:'Example',product:'App',dateAdded:'2026-01-07',knownRansomwareCampaignUse:'Known'};
  const records=new Map([['CVE-2017-0144',row],['CVE-2026-1234',row],
    ['CVE-2022-31199',{...row,dateAdded:'2025-12-31',knownRansomwareCampaignUse:'Unknown'}],
    ['CVE-2023-4966',{...row,dateAdded:'2026-01-08'}]]);
  const matches=evidenceByWeek(records,advisoryTopics(),[{from:'2026-01-01',until:'2026-01-07'}]);
  assert.deepEqual(matches.map(r=>[r.topic.name,r.index,r.linked]),[
    ['RansomHub',0,true],['WannaCry',0,true],['Truebot',-1,false]]);
  assert.ok(matches.every(r=>r.key===productKey(row)));
  assert.equal(matches[0].id,'CVE-2017-0144');
  assert.match(matches[0].url,/#page=5$/);
});

test('automatic advisory matches preserve provenance and defer to reviewed pairs',()=>{
  const {advisoryTopics,advisorySelection}=require('./advisories.js');
  const topics=advisoryTopics([['G1032','INC Ransom','CVE-2023-3519','T1190',true],
    ['S1234','Example','CVE-2022-31199','T1203',false],['S9999','Truebot','CVE-2022-31199','T1203',false]]);
  const auto=topics.filter(t=>t.automatic);
  assert.deepEqual(auto.map(t=>t.kind),['Ransomware group','Malware']);
  assert.equal(auto[0].rows.get('CVE-2023-3519').link,'https://attack.mitre.org/groups/G1032/#techniques');
  assert.equal(advisorySelection('#cve-links?id=CVE-2022-31199&report=Example',topics).report,'Example');
  assert.equal(topics.filter(t=>t.name==='Truebot').length,1);
});

test('link history distinguishes new pairs, expired highlights, and returning sources',()=>{
  const {track}=require('../scripts/link_history.cjs');
  const {advisoryTopics}=require('./advisories.js');
  const old=advisoryTopics([]).filter(t=>!t.reviewedOn);
  const base=track(old,null,'2027-01-01');
  assert.deepEqual(base.recent,{});
  const first=track(advisoryTopics([]),base.state,'2027-01-02');
  assert.equal(Object.keys(first.recent).length,14);
  const retry=track(advisoryTopics([]),first.state,'2027-01-08');
  assert.deepEqual(retry.recent,first.recent);
  const outage=track(old,retry.state,'2027-01-09');
  assert.deepEqual(track(advisoryTopics([]),outage.state,'2027-01-10').recent,{});
  assert.throws(()=>track(old,{version:1,pairs:{}},'2027-01-01'));
});

test('globe highlights only the newly indexed connection to a shared CVE',()=>{
  const {advisoryTopics}=require('./advisories.js');
  const id='CVE-2017-0144';
  const entries=advisoryTopics([],{[JSON.stringify(['WannaCry',id])]:'2027-01-01'}).filter(t=>t.rows.has(id));
  assert.equal(entries[0].name,'WannaCry');
  const scene=require('./globe.js').orbitScene(entries.map((t,index)=>({
    index,rows:[t.rows.get(id)],fresh:t.fresh,short:r=>r.key
  })));
  assert.deepEqual(scene.arcs.map(a=>a.fresh),[true,false]);
});

test('federal citations preserve source pages and cannot duplicate an existing pair',()=>{
  const {advisoryTopics}=require('./advisories.js');
  const link='https://www.ic3.gov/CSA/2026/260101.pdf';
  const ref=['FBI','Example','Malware',link,'CVE-2026-1234',3];
  const topics=advisoryTopics([],{},[ref,ref,['CISA','Truebot','Malware','https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-001a','CVE-2022-31199',0]]);
  const added=topics.find(t=>t.name==='Example');
  assert.equal(added.automatic,true);
  assert.equal(added.rows.get(ref[4]).link,link+'#page=3');
  assert.equal(topics.filter(t=>t.name==='Truebot').length,1);
  assert.equal(topics.find(t=>t.name==='Truebot').rows.get('CVE-2022-31199').also.length,1);
});

test('automatic archive citations appear on their exact CVE with historical context',()=>{
  const {advisoryTopics}=require('./advisories.js');
  const url='https://www.ic3.gov/CSA/2022/220501.pdf';
  const topics=advisoryTopics([],{},[['FBI','Example','Malware',url,'CVE-2020-2000',4,true]]);
  const topic=topics.find(t=>t.name==='Example');
  assert.equal(topic.archiveYear,'2022');
  assert.ok(topic.automatic);
  assert.equal(topic.rows.get('CVE-2020-2000').link,url+'#page=4');
});

test('replaying reviewed PDF evidence does not split Medusa into two groups',()=>{
  const {advisoryTopics}=require('./advisories.js');
  const url='https://www.ic3.gov/CSA/2026/260818.pdf';
  const topics=advisoryTopics([],{},[['FBI','Medusa','Ransomware group',url,'CVE-2026-1731',6,true]]);
  const hits=topics.filter(t=>t.rows.has('CVE-2026-1731'));
  assert.equal(hits.length,1);
  assert.equal(hits[0].name,'Medusa Group');
  assert.equal(hits[0].rows.get('CVE-2026-1731').also,undefined);
});

test('the globe prioritizes exact peers outside the current window and keeps the chosen report first',()=>{
  const {reportWindow}=require('./ioc.js');
  const reports=Array.from({length:10},(_,i)=>({rows:new Map([[i%3?'other':'match',i]])}));
  assert.deepEqual(reportWindow(reports,3,'match'),[3,6,9,0,4,5]);
  assert.deepEqual(reportWindow(reports,9),[9,0,1,2,3,4]);
  assert.deepEqual(reportWindow(reports.slice(0,2),1,'other'),[1,0]);
});

test('scoped endpoints keep the port and respect public markings and exclusions',()=>{
  const pair=identify('192.0.2.1:443');
  assert.equal(pair.kind,'IP and port');
  assert.notEqual(pair.key,identify('192.0.2.1').key);
  assert.notEqual(pair.key,identify('192.0.2.1:80').key);
  for (const raw of ['192.0.2.1:0','192.0.2.1:65536','999.0.2.1:80']) assert.equal(identify(raw),null);
  const csv='type,data,info\ndescription,,Sample\nip_port,192[.]0[.]2[.]1:443,"test, sample"\nip:port,192.0.2.1:80,"benign, skip"';
  assert.deepEqual(studyRows('huntress',csv).rows,[pair]);
  const pattern="[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '192.0.2.1' AND network-traffic:dst_port = 443]";
  const objects=[{type:'report',name:'Demo',object_refs:['one']},
    {type:'marking-definition',id:'m',definition_type:'tlp',definition:{tlp:'clear'}},
    {type:'indicator',id:'one',pattern,object_marking_refs:['m']}];
  assert.deepEqual(studyRows('talos',JSON.stringify({objects})).rows,[pair]);
  objects[1].definition.tlp='amber';
  assert.throws(()=>studyRows('talos',JSON.stringify({objects})));
});

test('two different report paths share only host context, never an exact entry',()=>{
  const urls=['a','b'].map(path=>identify('https://example.org/'+path));
  const hosts=new Map([['example.org',new Map(urls.map(r=>[r.key,r]))]]);
  const records=new Map(urls.map(r=>[r.key,[{...r,publisher:'ESET',title:r.key,link:r.key}]]));
  const lookup=r=>records.get(r.key)||[];
  const get=()=>discoveries(correlationIndex(records,hosts,lookup),hosts,lookup,records);
  assert.deepEqual(get().map(s=>s.type),['reused']);
  assert.equal(get()[0].context.length,2);
  lookup(urls[1])[0].link=urls[0].key;
  assert.equal(get()[0].context.length,0);
});
