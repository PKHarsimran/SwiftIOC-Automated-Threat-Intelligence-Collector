'use strict';
// Accept exact keys only. No DNS, external navigation, telemetry or URL state.
function identify(raw) {
  const value = raw.trim().replaceAll('[.]', '.').replace(/^hxxp(s?)/i, 'http$1').replace('[:]', ':');
  if (/^[a-f0-9]{64}$/i.test(value)) return {kind:'SHA-256', key:value.toLowerCase()};
  if (/^https?:\/\//i.test(value)) {
    try {
      const parsed = new URL(value);
      if (parsed.username || parsed.password || /[\s\\]/.test(value)) return null;
      const host = identify(parsed.hostname);
      if (!host) return null;
      // Preserve path/query case and escaping rather than merging distinct URLs.
      const key = value.replace(/^[^/]+\/\/[^/?#]+/, part => part.toLowerCase());
      return {kind:'URL', key:key === parsed.origin ? key + '/' : key, host};
    } catch { return null; }
  }
  const endpoint=/^([0-9.]+):([1-9][0-9]{0,4})$/.exec(value);
  if (endpoint && +endpoint[2]<=65535 && identify(endpoint[1])?.kind==='IPv4')
    return {kind:'IP and port',key:value};
  const key = value.toLowerCase().replace(/\.$/, '');
  if (/^[\d.]+$/.test(key)) {
    return key.split('.').length === 4 && key.split('.').every(n => /^(0|[1-9]\d{0,2})$/.test(n) && +n <= 255)
      ? {kind:'IPv4', key} : null;
  }
  if (key.length > 253 || !key.includes('.') ||
      !key.split('.').every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))) return null;
  return {kind:'Domain', key};
}

function parseReport(text, hashes) {
  const lines = text.trim().split(/\r?\n/);
  if (!hashes && lines.shift() !== 'type,indicator,classification,detected_date') throw Error();
  const rows = [];
  for (const line of lines) {
    const [type, raw, label, date] = hashes ? ['sha256',line,'File listed in ESET research',''] : line.split(',');
    const kind = {domain:'Domain', ip:'IPv4', ipv4:'IPv4', url:'URL', sha256:'SHA-256'}[type];
    const id = identify(raw);
    if (!id || id.kind !== kind || !label || (!hashes && !/^\d{4}-\d\d-\d\d$/.test(date))) throw Error();
    rows.push({...id, label, date});
  }
  if (!rows.length) throw Error();
  return rows;
}

function parseRolling(source, text, now = Date.now()) {
  const rows = new Map();
  let latest = 0;
  const cutoff = now - 48 * 3600000;
  if (source === 'scanner') {
    latest = Date.parse(text.match(/^# Updated: (\S+)/m)?.[1]);
    const lines = text.split(/\r?\n/).filter(line => line.trim() && !line.startsWith('#'));
    if (lines.length !== Number(text.match(/^# Entries: (\d+)/m)?.[1])) throw Error('Incomplete IP list');
    for (const line of lines) {
      if (line.includes(':')) continue;
      const id = identify(line);
      if (id?.kind !== 'IPv4') throw Error('Invalid IP list');
      rows.set(id.key,{...id,label:'Observed by a honeypot. This address may be shared or reassigned.'});
    }
  } else if (source === 'phishunt') {
    const data = JSON.parse(text);
    if (!Array.isArray(data)) throw Error();
    for (const row of data) {
      const time = Date.parse(row.date);
      if (!['low','medium','high','critical'].includes(row.verdict) ||
          !Number.isFinite(time) || time > now + 300000 || time < cutoff ||
          typeof row.url !== 'string' || row.url.length > 4096) continue;
      const id = identify(row.url);
      if (id?.kind !== 'URL') continue;
      latest = Math.max(latest,time);
      rows.set(id.key,{...id,date:new Date(time).toISOString().slice(0,10),label:'Suspected phishing URL. This is an automated signal, not a confirmed verdict.'});
    }
  }
  if (!Number.isFinite(latest) || latest < cutoff || latest > now + 300000 || !rows.size) throw Error();
  return {rows:[...rows.values()],stamp:new Date(latest).toISOString().slice(0,16).replace('T',' ') + ' UTC'};
}

const huntressArchives=new Map([['2026/2026-05/20260521_gentlemen.csv','The Gentlemen']]);
const archives = new Map([
  ['2023/11/deep-dive-into-phobos-ransomware.json','8Base · Phobos'],
  ['2024/03/GhostSec-GhostLocker2-ransomware.json','GhostSec · GhostLocker 2'],
  ['2024/10/Akira-ransomware-continues-to-evolve.json','Akira'],
  ['2024/11/emerging-interlock-ransomware.json','Interlock'],
  ['2025/07/new-chaos-ransomware.json','Chaos'],
  ['2025/10/uncovering-qilin-attack-methods-exposed-through-multiple-cases.json','Qilin'],
  ['2025/11/Kraken-ransomware-group.json','Kraken'],
  ['2025/12/byovd-loader-deadlock-ransomware.json','DeadLock']
]);
const licenses = {
  talos:'0e259d42c996742e9e3cba14c677129b2c1b6311',
  huntress:'c2fada66f86f2cfbba0eed55ed69e0ad8145271d'
};

function studyFiles(source, tree, now = Date.now()) {
  if (tree.truncated || !/^[a-f0-9]{40}$/.test(tree.sha) ||
      !tree.tree.some(f=>f.path==='LICENSE' && f.type==='blob' && f.sha===licenses[source])) throw Error();
  const pattern = source==='talos' ? /^(20\d\d)\/(0[1-9]|1[012])\/[\w-]+\.json$/ :
    /^(20\d\d)\/\1-(0[1-9]|1[012])\/\1\2\d\d_[\w-]+\.csv$/;
  const recent = [], fixed = [];
  for (const file of tree.tree) {
    const match = file.path.match(pattern);
    if (!match || file.type!=='blob' || file.mode!=='100644' || !(file.size>0 && file.size<=500000)) continue;
    const date = Date.UTC(+match[1],+match[2]-1);
    if ((source==='talos'?archives:huntressArchives).has(file.path)) fixed.push(file.path);
    else if (date<=now && now-date<=120*86400000) recent.push(file.path);
  }
  // Talos folders have month precision. Within a month use a stable filename order.
  return [...new Set([...fixed,...recent.sort().reverse().slice(0,4)])];
}

// Pinned, reviewed CSV layouts. Take only the named SHA-256 columns.
const withSecureFiles=[
  ['Andariel2025/andariel_iocs.csv','290f891ccfb20ca8998793874e33884971f189067fa9d7449a8dfd162a1dfbcc'],
  ['SILKLOADER/iocs.csv','88dab9075258f3a559dcaea4089deb3db80c83122da11252d55ab8fb1a9ce0c9'],
  ['TangleCrypt/TangleCrypt_IOC.csv','6efbd5263e0aaba1fe1cc35a7922d33003440e85f2c7ba276ab2ebc654f90ee9']
];
function componentRows(text) {
  const lines=text.trim().split(/\r?\n/);
  const header=lines.shift();
  if (!['Value,Type,Notes','Indicator type,Data',
    'Component,SHA256,Applied packers,Architecture,Payload compiler,Driver name,Targeted AV/EDR vendors,Cert thumbprint'].includes(header) ||
    /\btlp\s*:/i.test(text)) throw Error();
  const groups=new Map();
  const components=new Map([['SILKLOADER_SHA256','SILKLOADER'],['BAILLOADER_SHA256','BAILLOADER'],
    ['SILKLOADER_dropper_SHA256','SILKLOADER dropper']]);
  for (const line of lines) {
    const [a,b]=line.split(',',2);
    let name,hash;
    if (header==='Value,Type,Notes' && b==='SHA256') {
      name='Andariel study'; hash=a;
    } else if (header==='Indicator type,Data') {
      name=components.get(a); hash=b;
    } else if (header.startsWith('Component,') && ['STONESTOP','ABYSSWORKER','XWorm'].includes(a)) {
      name=a; hash=b;
    }
    if (!name) continue;
    const id=identify(hash || '');
    if (id?.kind!=='SHA-256') throw Error();
    if (!groups.has(name)) groups.set(name,new Map());
    groups.get(name).set(id.key,id);
  }
  if (!groups.size) throw Error();
  return groups;
}

function studyRows(source,text) {
  const rows = new Map();
  function add(kind,value) {
    const id = identify(value);
    if (id && id.kind===kind && value.length<=4096) rows.set(id.key,id);
  }
  const members=new Map();
  let title;
  if (source==='talos') {
    const {objects} = JSON.parse(text);
    const reports = objects.filter(o=>o.type==='report');
    const markings = objects.filter(o=>o.type==='marking-definition');
    const publicIds = new Set(markings.filter(o=>o.id && o.definition_type==='tlp' &&
      ['white','clear'].includes(o.definition?.tlp)).map(o=>o.id));
    const withheld = markings.length!==publicIds.size || objects.some(o=>o.revoked ||
      o.object_marking_refs?.some(ref=>!publicIds.has(ref)) || o.granular_markings?.length ||
      o.labels?.some(l=>/tlp/i.test(l) && !/^\s*tlp:\s*(white|clear)\s*$/i.test(l)));
    if (reports.length!==1 || withheld || /\btlp\s*:\s*(?!white\b|clear\b)\w/i.test(reports[0].name)) throw Error();
    const refs = new Set(reports[0].object_refs);
    title = reports[0].name;
    for (const o of objects) {
      if (!o.id || !refs.has(o.id)) continue;
      if (o.type==='vulnerability') {
        for (const ref of o.external_references || []) {
          if (ref.source_name==='cve' && /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(ref.external_id))
            members.set(ref.external_id,'CVE');
        }
      }
      if (['malware','intrusion-set','threat-actor'].includes(o.type) &&
          typeof o.name==='string' && /^[A-Za-z0-9][A-Za-z0-9 ._/-]{1,63}$/.test(o.name))
        members.set(o.name,o.type==='malware'?'Malware':'Reported actor');
      if (o.type!=='indicator') continue;
      const field = /^\[(file:hashes\.SHA256|domain-name:value|url:value|ipv4-addr:value) = '([^']+)'\]$/.exec(o.pattern);
      if (field) add({'file:hashes.SHA256':'SHA-256','domain-name:value':'Domain',
        'url:value':'URL','ipv4-addr:value':'IPv4'}[field[1]],field[2]);
      const ip = /^\[network-traffic:dst_ref\.type = 'ipv4-addr' AND network-traffic:dst_ref\.value = '([\d.]+)'\]$/.exec(o.pattern);
      if (ip) add('IPv4',ip[1]);
      const service=/^\[network-traffic:dst_ref\.type = 'ipv4-addr' AND network-traffic:dst_ref\.value = '([\d.]+)' AND network-traffic:dst_port = ('\d+'|\d+)\]$/.exec(o.pattern);
      if (service) add('IP and port',service[1]+':'+service[2].replaceAll("'",''));
    }
  } else {
    const lines = text.trim().split(/\r?\n/);
    if (lines.shift()!=='type,data,info' || !lines[0]?.startsWith('description,') ||
        /\btlp\s*:\s*(?!white\b|clear\b)\w/i.test(text)) throw Error();
    title = lines.shift().split(',').slice(2).join(',');
    for (const line of lines) {
      const match = /^(domain|ip|ip_port|ip:port|sha256|url),([^",]+),([^",]*|"(?:[^"]|"")*")$/.exec(line);
      if (!match || /nonexistent|benign|legitimate|sandbox/i.test(match[3])) continue;
      add({domain:'Domain',ip:'IPv4',ip_port:'IP and port','ip:port':'IP and port',sha256:'SHA-256',url:'URL'}[match[1]],match[2]);
    }
  }
  if (!rows.size || typeof title!=='string' || !title.trim() || title.length>300) throw Error();
  // Titles are report metadata. Never mine IOC strings, free-form comments or filenames.
  for (const id of title.match(/\bCVE-[0-9]{4}-[0-9]{4,19}\b/gi) || []) members.set(id.toUpperCase(),'CVE');
  return {title,rows:[...rows.values()],members};
}

// Only curated report names and exact tags create paths. Never inherit labels from a host or peer.
const research = new Map([
  ['Embargo · Ransomware toolkit','embargo-ransomware-rocknrust'],
  ['RansomHub · EDRKillShifter','shifting-sands-ransomhub-edrkillshifter'],
  ['NukeSped / Lazarus',null],
  ['Stantinko · Cryptominer',null]
]);
const tags = new Map([
  ['#asyncrat','AsyncRAT'], ['#valleyrat','ValleyRAT'], ['#remcos','Remcos'],
  ['#ransomware','Ransomware (group unspecified)']
]);

function topicsFor(hit) {
  if (hit.study) {
    if (hit.publisher==='Infoblox' && hit.label?.toLowerCase()==='voltastealer')
      return [hit.study,{name:'Volta Stealer',kind:'Infoblox label',link:hit.link}];
    return [hit.study];
  }
  if (hit.publisher === 'ESET' && research.has(hit.title)) {
    const article = research.get(hit.title);
    return [{name:hit.title,kind:article ? 'Ransomware research' : 'Malware research',
      link:article ? 'https://www.welivesecurity.com/en/eset-research/'+article+'/' : hit.link}];
  }
  if (hit.publisher === 'Infoblox' && hit.label?.toLowerCase() === 'voltastealer')
    return [{name:'Volta Stealer',kind:'Infoblox label',link:hit.link}];
  if (hit.publisher === 'TweetFeed')
    return (hit.topics || []).map(name=>({name,kind:'Community tag'}));
  return [];
}

function communityRows(text, now = Date.now()) {
  const posts = new Map();
  let latest = 0;
  for (const line of text.split(/\r?\n/)) {
    const parts = line.split(',');
    const [stamp,,type,value] = parts;
    const post = parts.at(-1)?.match(/^https:\/\/(?:x|twitter)\.com\/\w+\/status\/(\d+)$/);
    const time = Date.parse(stamp.replace(' ','T')+'Z');
    if (parts.length !== 6 || !post || !Number.isFinite(time) ||
        time > now + 300000 || time < now - 7*86400000 || value.length > 4096) continue;
    const id = identify(value);
    if (!id || id.kind !== ({domain:'Domain',ip:'IPv4',url:'URL',sha256:'SHA-256'})[type]) continue;
    latest = Math.max(latest,time);
    if (!posts.has(post[1])) posts.set(post[1],new Map());
    const members = posts.get(post[1]);
    const topics = new Set(members.get(id.key)?.topics);
    for (const tag of parts[4].toLowerCase().split(/\s+/)) if (tags.has(tag)) topics.add(tags.get(tag));
    members.set(id.key,{topics:[...topics],...id,date:stamp.slice(0,10),link:'https://x.com/i/status/'+post[1],
      title:'Community report',publisher:'TweetFeed',label:'Mentioned in a public post',members});
  }
  if (!latest || latest < now-48*3600000) throw Error();
  return {rows:[...posts.values()].flatMap(m=>[...m.values()]),latest};
}

function bulkKeys(source, text, meta, now = Date.now()) {
  const domains = source === 'domains';
  // The honeypot timestamp marks the end of its reporting day, not a live observation.
  const date = domains ? meta.generatedAt : meta.updated;
  const stamp = Date.parse(date);
  const endOfDay = !domains && date === new Date(now).toISOString().slice(0,10)+'T23:59:59Z';
  if (!Number.isFinite(stamp) || stamp < now-48*3600000 || (stamp > now+300000 && !endOfDay)) throw Error();
  const values = domains ? JSON.parse(text) : text.trim().split(/\r?\n/);
  if (!Array.isArray(values) || !values.length ||
      values.length !== (domains ? meta.counts.primary_dns.value : meta.sha256)) throw Error();
  const keys = new Set();
  for (const value of values) {
    if (typeof value !== 'string') continue;
    if (domains) {
      const id = identify(value);
      if (id?.kind === 'Domain') keys.add(id.key);
    } else if (/^[a-f0-9]{64}$/i.test(value)) keys.add(value.toLowerCase());
  }
  if (!keys.size) throw Error();
  return {keys, date:date.slice(0,10)};
}

// One entry can belong to several views. A host or a co-mention never inherits a label.
function isResearch(hit) {
  return hit.link && (hit.study || hit.publisher==='Infoblox' || hit.publisher==='ESET');
}

// Compare only like-for-like entries. A URL host is never a match for the URL itself.
function rankedGroups(rows) {
  const counts=new Map();
  for (const row of rows) for (const name of new Set(row.groups))
    counts.set(name,(counts.get(name)||0)+1);
  return [...counts].sort(([a,n],[b,m])=>m-n || a.localeCompare(b));
}

function reportStats(records,lists) {
  const covered=new Set(lists.map(list=>list.kind));
  const shared=[],current=[],ransom=[],files=new Set();
  let comparable=0;
  for (const hits of records.values()) {
    for (const h of hits) if (h.stamp && !isResearch(h)) covered.add(h.kind);
  }
  for (const [key,hits] of records) {
    const row=hits[0];
    const studies=hits.filter(isResearch);
    const rolling=hits.filter(h=>h.stamp && !isResearch(h));
    for (const list of lists) if (list.kind===row.kind && list.keys.has(key)) rolling.push(list.hit);
    const publishers=new Set([...hits,...rolling].map(h=>h.publisher).filter(Boolean));
    if (publishers.size>1) shared.push({...graphEntry(row),count:publishers.size,
      groups:[{IPv4:'IP addresses',Domain:'Domains',URL:'URLs','SHA-256':'Files'}[row.kind] || row.kind],
      detail:[...publishers].sort().join(' · ')});
    if (!studies.length) continue;
    if (covered.has(row.kind)) {
      comparable++;
      if (rolling.length) current.push({...graphEntry(row),groups:rolling.map(h=>h.publisher),
        detail:[...new Set(studies.map(h=>h.study?.name || h.title))].join(', ')+' → '+
          [...new Set(rolling.map(h=>h.publisher+' · '+h.stamp))].join(', ')});
    }
    if (row.kind!=='SHA-256') continue;
    const names=new Set();
    for (const h of studies) for (const t of topicsFor(h)) {
      if (t.kind!=='Ransomware research') continue;
      files.add(h.link);
      names.add(t.name);
    }
    if (names.size) ransom.push({...graphEntry(row),groups:[...names],count:names.size,detail:[...names].sort().join(' · ')});
  }
  const rank=(a,b)=>b.count-a.count || a.title.localeCompare(b.title);
  return {shared:shared.sort(rank),current,comparable,ransom:ransom.sort(rank),reports:files.size};
}

function correlationIndex(records, hosts, lookup) {
  const groups = [];
  function group(type,name,route,note) {
    const view = {type,name,route,note,kind:'Connections',rows:new Map(),evidence:new Map()};
    groups.push(view);
    return (row,summary,path=[],detail={}) => {
      if (view.rows.has(row.key)) return;
      view.rows.set(row.key,row);
      view.evidence.set(row.key,{summary,path,...detail});
    };
  }
  const publishers = group('publishers','Shared across publishers','Source · Entry · Source',
    'Two or more publishers list the same entry. They may share data.');
  const reports = group('reports','Shared across studies','Study · Entry · Study',
    'An exact match across different research files. Shared tools or infrastructure do not establish a common operator.');
  const chains = group('chains','Files with a listed URL host','File · URL · Host',
    'The file and URL appear in one post. A different publisher lists the exact host. This does not prove the URL delivered the file.');
  const repeated = group('repeated','Mentioned on multiple days','First mention · Latest mention',
    'Distinct public posts mention this entry on different UTC dates within the loaded week. These are report dates, not attack dates.');
  const reused = group('reused','Hosts with multiple URLs','URL · Host · URL',
    'Two or more different reported URLs use the exact same host. A shared host can serve unrelated sites.');
  const listed = group('listed','Hosts listed separately','URL · Host · Source',
    'A URL contains an IP or domain that also appears as an entry. A host listing alone cannot confirm a specific URL.');
  const mentioned = group('mentioned','Files mentioned with URLs or IPs','File · Same post · URL or IP',
    'These file hashes appear in a public post with a URL or IP. Co-mentions alone do not prove a download.');
  const seenPosts = new Set();
  for (const hits of records.values()) {
    const row = hits[0];
    const names = [...new Set(lookup(row).map(h=>h.publisher))].sort();
    if (names.length>1) publishers(row,names.join(' + '),[],{names});
    const studies = new Map();
    const posts = new Map();
    for (const hit of hits) {
      if (isResearch(hit))
        studies.set(hit.link,hit.study?.name || hit.title);
      if (!hit.members) continue;
      posts.set(hit.link,hit.date);
      if (seenPosts.has(hit.members)) continue;
      seenPosts.add(hit.members);
      const entries = [...hit.members.values()];
      const urls = entries.filter(r=>r.kind==='URL');
      const peer = entries.find(r=>r.kind==='IPv4') || urls[0];
      if (!peer) continue;
      const url = urls.find(u=>lookup(u.host).some(h=>h.publisher!==hit.publisher));
      const source = url && lookup(url.host).find(h=>h.publisher!==hit.publisher);
      for (const file of entries) if (file.kind==='SHA-256') {
        mentioned(file,'Mentioned with '+(peer.kind==='URL'?'a URL':'an IP'),[peer],{postId:hit.link});
        if (url) {
          chains(file,'Host listed by '+source.publisher,[url,url.host],{post:hit.link});
        }
      }
    }
    if (studies.size>1) reports(row,[...studies.values()].sort().join(' + '),[],{names:[...studies.values()].sort(),studies:[...studies]});
    const days = [...new Set(posts.values())].sort();
    if (days.length>1) repeated(row,days.length+' days · '+days[0]+' to '+days.at(-1),[],{days});
  }
  for (const urls of hosts.values()) {
    const first = urls.values().next().value;
    const matches = lookup(first.host);
    if (urls.size>1) reused(first.host,urls.size+' distinct URLs',[...urls.values()].slice(0,2));
    if (matches.length) listed(first.host,'Also listed by '+matches[0].publisher,[first],{source:matches[0].publisher});
  }
  return groups.filter(g=>g.rows.size);
}

// Only report membership and literal URL hosts create indicator edges.
// A study is identified by its source file, a post by its original link and an
// indicator by its normalized key. Equal captions alone never connect records.
const layerInfo = {
  advisory:['Report links','#77e1d4'],
  products:['Product flaws','#ffc68b'],
  reports:['Studies','#d5aeff'], chains:['File + URL + host','#ffc68b'],
  publishers:['Publishers','#88caff'], repeated:['Multiple days','#ffadcb'],
  reused:['Shared hosts','#85e9c4'], listed:['Listed hosts','#c2e68b'],
  mentioned:['Same post','#ffad92'], research:['Research labels','#afaaff']
};

const graphEntry = id=>({key:'ioc:'+id.key,id,title:id.key,kind:id.kind});
const entity = (kind,key,title=key)=>({key:kind+':'+key,kind,title});
const graphPublisher = name=>entity('Publisher',name);

// Each discovery is a small bipartite graph. The globe pages through the
// entries, while the graph uses the same hubs with the full set of entries.
function discoveries(groups,hosts,lookup,records) {
  const sizes=new Map(), pairs=new Map(), history=new Map(), infrastructure=[];
  // Only count report sizes when a pair exists, once per distinct key and source.
  if (groups.some(group=>group.type==='reports')) for (const hits of records.values()) {
    if (!hits.some(isResearch)) continue;
    for (const link of new Set(hits.filter(isResearch).map(h=>h.link)))
      sizes.set(link,(sizes.get(link)||0)+1);
  }
  const label=h=>h.study?.name || h.title;
  function add(index,a,b,row) {
    const id=JSON.stringify([a.link,b.link]);
    if (!index.has(id)) index.set(id,{sources:[a,b],rows:new Map()});
    index.get(id).rows.set(row.key,row);
  }
  const members=type=>groups.find(g=>g.type===type)?.rows.values() || [];
  for (const row of members('reports')) {
    const files=[...new Map(lookup(row).filter(isResearch).map(h=>[h.link,h])).values()]
      .sort((a,b)=>a.link.localeCompare(b.link));
    files.forEach((a,i)=>files.slice(i+1).forEach(b=>add(pairs,a,b,row)));
  }
  for (const row of members('publishers')) {
    const hits=lookup(row);
    for (const a of hits.filter(isResearch)) for (const b of hits)
      if (b.stamp && !isResearch(b) && b.publisher!==a.publisher) add(history,a,b,row);
  }
  const reportHub=h=>({...entity('Study',h.link,label(h)),link:h.link,publisher:h.publisher,month:h.month});
  const shortName=h=>h.study?.kind==='Recent studies'?h.study.name.split(' · ')[1] || label(h):label(h).split(' · ')[0];
  const exact=[...pairs.values()].map(({sources,rows})=>{
    const items=[...rows.values()], files=items.filter(r=>r.kind==='SHA-256').length;
    const union=sizes.get(sources[0].link)+sizes.get(sources[1].link)-rows.size;
    const nested=items.some(r=>r.host && rows.has(r.host.key));
    const kinds=[...new Set(items.map(r=>r.kind==='IPv4'?'IP address':r.kind))];
    return {type:'reports',kind:files?'Shared file fingerprint':'Shared infrastructure',
      name:sources.map(shortName).join(' + '),rows,hubs:sources.map(reportHub),
      score:rows.size/union,
      metric:rows.size+' shared out of '+union+' unique entries · '+(100*rows.size/union<.1?'<0.1':(100*rows.size/union).toFixed(1))+'% overlap',
      note:(files?'Both studies list the same file fingerprint. A tool can be used by different groups.':'Both studies list matching '+kinds.join(' and ')+' entries.')+
        (nested?' A shared URL uses a matching host. Count that host once.':'')+
        ' This does not establish who was behind an attack.'};
  }).sort((a,b)=>b.score-a.score || a.name.localeCompare(b.name));
  const recent=[...history.values()].map(({sources:[a,b],rows})=>({
    type:'publishers',kind:'Research + recent list',name:label(a)+' + '+b.publisher,
    rows,hubs:[reportHub(a),graphPublisher(b.publisher)],
    metric:rows.size+' exact '+(rows.size===1?'match':'matches')+' · Snapshot '+b.stamp,
    note:'These entries also appear in the latest list loaded here. They may no longer be active.'
  })).sort((a,b)=>b.rows.size-a.rows.size || a.name.localeCompare(b.name));
  for (const rows of hosts.values()) {
    const host=rows.values().next().value.host, listed=lookup(host);
    if (rows.size<2 && !listed.length) continue;
    const names=new Set(), sources=new Set(listed.map(h=>h.publisher));
    // A hostname can connect different paths, without turning them into identical URLs.
    const research=new Map(), evidence=new Set();
    function remember(h,key) {
      if (!isResearch(h)) return;
      research.set(h.link,h);
      evidence.add(key);
    }
    for (const h of listed) remember(h,host.key);
    let reported='';
    for (const url of rows.values()) for (const h of lookup(url)) {
      remember(h,url.key);
      names.add(h.publisher);
      if (h.date && h.date>reported) reported=h.date;
    }
    const cross=[...sources].some(p=>[...names].some(n=>n!==p));
    const context=research.size>1 && evidence.size>1?[...research.values()].map(reportHub):[];
    infrastructure.push({context,type:'reused',kind:cross?'Host in another publisher’s list':'Website connections',
      name:host.key.replaceAll('.','[.]'),rows,hubs:[graphEntry(host)],cross,reported,
      metric:rows.size+(rows.size===1?' URL':' URLs')+' · '+names.size+' URL '+(names.size===1?'publisher':'publishers'),
      note:(context.length?'Host appears in '+context.map(h=>h.title).join(' and ')+'. ':'')+
        (listed.length?'Host listed separately by '+[...sources].join(', ')+'. ':'')+
        'These links use the same address. Unrelated sites can share an address.'});
  }
  infrastructure.sort((a,b)=>Number(b.cross)-Number(a.cross)||b.rows.size-a.rows.size||a.name.localeCompare(b.name));
  // Surface each available category before showing more of the same kind.
  const ranked=[exact,recent,infrastructure];
  return [...ranked.map(list=>list.shift()).filter(Boolean),...ranked.flat()];
}

function productFindings({items,date}) {
  const start=new Date(Date.parse(date)-29*86400000).toISOString().slice(0,10);
  const products=new Map();
  for (const row of items) {
    if (!row.product || !row.vendorProject || row.dateAdded<start || row.dateAdded>date) continue;
    const id=JSON.stringify([row.vendorProject,row.product]);
    if (!products.has(id)) products.set(id,new Map());
    products.get(id).set(row.cveID,{key:row.cveID,kind:'CVE',date:row.dateAdded,
      publisher:'CISA',link:'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+row.cveID});
  }
  const results=[];
  for (const [key,rows] of products) {
    if (rows.size<2) continue;
    const days=new Set([...rows.values()].map(r=>r.date)).size;
    const name=JSON.parse(key).join(' · ');
    results.push({name,days,rows,type:'products',kind:'Products to watch',hubs:[entity('Product',key,name)],
      metric:rows.size+' flaws added '+(days===1?'on one day':'across '+days+' days'),
      note:'CISA additions in the 30 days ending '+date+'. Dates show when flaws were listed. They do not count attacks.'});
  }
  return results.sort((a,b)=>b.days-a.days || b.rows.size-a.rows.size || a.name.localeCompare(b.name));
}

// A study is a common source, not a direct actor-to-file or exploit claim.
// Only an explicitly reviewed cross-reference can bridge two separate publications.
function advisoryFindings(topics,citations) {
  const found=[];
  for (const topic of topics.values()) {
    if (!topic.rows.size || topic.evidence) continue;
    const reviewed=citations.find(c=>c.related && c.related===topic.name);
    const rows=new Map();
    const first=topic.rows.values().next().value;
    for (const [key,kind] of topic.members || []) {
      if (topic.rows.has(key)) continue;
      rows.set(key,{kind,key,reference:true,publisher:first.publisher,month:first.month,
        link:first.link,reason:'Named in the research file'});
    }
    if (reviewed) for (const [key,row] of reviewed.rows) {
      if (!rows.has(key)) rows.set(key,{...row,reference:true,reason:'Cited by '+reviewed.source});
    }
    if (!rows.size && !topic.featured) continue;
    const refs=rows.size;
    for (const [key,row] of topic.rows) rows.set(key,row);
    const name=reviewed ? reviewed.name+' · '+first.publisher+' + advisory' : topic.name;
    const identity=first.publisher==='WithSecure Labs'?first.link+'#'+first.title:first.link;
    const hub={...entity(reviewed?'Subject':'Study',identity,reviewed?.name || topic.name),
      publisher:first.publisher,link:first.link,month:first.month};
    if (!refs) {
      found.push({type:'advisory',kind:'Research by name',name,rows,hubs:[hub],
        metric:rows.size+(rows.size===1?' listed indicator · ':' listed indicators · ')+first.publisher,
        note:'These entries appear together in the linked research. A match alone cannot identify who used a file or address.'});
      continue;
    }
    found.push({type:'advisory',kind:'Advisories & indicators',name,rows,hubs:[hub],
      metric:refs+(refs===1?' reference':' references')+' · '+topic.rows.size+' listed indicators',
      note:reviewed ? reviewed.source+' names flaws linked to '+reviewed.name+'. '+first.publisher+
        ' lists indicators separately. No specific file or address is tied to a flaw here.' :
        'This research file names these subjects or flaws and lists these indicators. It does not establish which indicator goes with which flaw.'});
  }
  return found.sort((a,b)=>a.kind.localeCompare(b.kind));
}

// Include whole discoveries. Prefer links to the focus, then new findings
// and different sources. Never invent links just to fill the sphere.
function discoverySet(stories,current,start,ordered,limit=12) {
  const focus=stories[current], keys=new Set(ordered(focus).slice(start,start+4).map(r=>r.key));
  const ranked=stories.map((story,index)=>({story,index,score:
    (index===current?100:0)+(story.fresh?.size?2:0)+
    [...keys].filter(key=>story.rows.has(key)).length*4+
    (story.hubs.length>1?1.5:0)+Math.min(story.rows.size,4)/4}));
  ranked.sort((a,b)=>b.score-a.score);
  const picks=[],used=new Set();
  let room=limit;
  for (const repeat of [false,true]) for (const candidate of ranked) {
    const {story}=candidate;
    if (!room) break;
    if (story.hubs.length>room || picks.includes(candidate)) continue;
    if (!repeat && story.hubs.some(h=>used.has(h.key))) continue;
    picks.push(candidate);
    room-=story.hubs.length;
    story.hubs.forEach(h=>used.add(h.key));
  }
  const groups=[];
  const palette=['#78efce','#ffbf85','#ac9bff','#84cbff','#ff98b6','#e5d67e'];
  for (const [i,{story,index}] of picks.entries()) {
    const offset=index===current?start:0;
    const rows=ordered(story);
    const page=rows.slice(offset,offset+4);
    const extra=[];
    const count=room>=3?Math.min(16,Math.ceil(4*room/picks.length)):0;
    for (const row of rows) {
      if (extra.length>=count) break;
      if (!page.includes(row)) extra.push(row);
    }
    for (const part of story.hubs) groups.push({index:groups.length,storyIndex:index,part,
      rows:page,mapRows:page.concat(extra),members:story.rows,offset,fresh:story.fresh,
      color:palette[i%palette.length]});
  }
  return groups;
}

function discoveryGraph(story) {
  const records=new Set(),matched=new Set();
  for (const row of story.rows.values()) {
    const part=row.reference?{...entity(row.kind,row.key),link:row.link}:row.kind==='CVE'?entity('CVE',row.key):graphEntry(row);
    matched.add(part.key);
    for (const hub of story.hubs) records.add({type:story.type,row,parts:[hub,part],
      summary:row.reason || (story.type==='advisory'?'Listed by '+row.publisher:row.kind==='CVE'?'Added '+row.date:story.metric)});
  }
  return {root:story.hubs[0],query:'',story,records,matched,layers:new Map([[story.type,true]])};
}

function buildNetwork(groups,picks,lookup) {
  const layers = new Map(), incident = new Map();
  const entry = graphEntry, publisher = graphPublisher;
  function add(type,row,parts,summary) {
    if (!layers.has(type)) layers.set(type,[]);
    const record = {type,row,parts,summary};
    layers.get(type).push(record);
    for (const part of parts) {
      if (!incident.has(part.key)) incident.set(part.key,new Set());
      incident.get(part.key).add(record);
    }
  }
  for (const {type,rows,evidence} of groups) for (const row of rows.values()) {
    const p = evidence.get(row.key);
    const core = entry(row);
    const peers = p.path.map(entry);
    let parts;
    switch (type) {
      case 'reports': parts = p.studies.map(([link,title])=>entity('Study',link,title)); break;
      case 'publishers': parts = p.names.map(publisher); break;
      case 'repeated': parts = p.days.map(day=>entity('Post date',row.key+'|'+day,day)); break;
      case 'chains': parts = [core,...peers]; break;
      case 'reused': parts = [peers[0],core,peers[1]]; break;
      case 'listed': parts = [peers[0],core,publisher(p.source)]; break;
      case 'mentioned': parts = [core,entity('Post',p.postId,'TweetFeed'),peers[0]]; break;
      default: continue;
    }
    if (['reports','publishers','repeated'].includes(type)) {
      // Connect every endpoint to the matching entry, never to each other.
      parts = parts.flatMap((part,i)=>i ? [core,part] : [part]);
    }
    add(type,row,parts,p.summary);
  }
  for (const pick of picks) {
    const id = identify(pick.key);
    for (const hit of lookup(id)) for (const tag of topicsFor(hit)) {
      const label = tag.kind!=='Infoblox label' && (hit.study || hit.publisher==='ESET') ?
        entity('Study',hit.link,tag.name) : entity('Label',tag.name);
      add('research',id,[publisher(hit.publisher),entry(id),label],tag.name);
    }
  }
  // Prefer a connected starting set. Order each list only once so later
  // pages still cover every match, including the less connected entries.
  const diversity = new Map();
  for (const [key,set] of incident) diversity.set(key,new Set([...set].map(r=>r.type)).size);
  const anchors = new Set();
  for (const type of Object.keys(layerInfo)) {
    const list = layers.get(type);
    if (!list) continue;
    for (const record of list) {
      const ids = new Set(record.parts.filter(p=>p.id).map(p=>p.key));
      record.score = [...ids].reduce((n,k)=>n+diversity.get(k)+(anchors.has(k)?20:0),0);
      if (type==='reports' && lookup(record.row).some(hit=>topicsFor(hit).some(t=>t.kind==='Ransomware research')))
        record.score+=5;
    }
    list.sort((a,b)=>b.score-a.score || a.row.key.localeCompare(b.row.key));
    for (const p of list[0].parts) if (p.id) anchors.add(p.key);
  }
  return {layers,incident};
}

function matchingTopics(query,topics) {
  const clean = value=>value.toLowerCase().replace(/[^a-z0-9]/g,'');
  const term = clean(query.replace(/\b(?:ransomware|malware|group)\b/gi,'')) || clean(query);
  if (!term) return [];
  return [...topics.values()].filter(t=>!t.evidence && clean(t.name).includes(term))
    .sort((a,b)=>clean(a.name).indexOf(term)-clean(b.name).indexOf(term) || a.name.length-b.name.length);
}

// Build on demand from the full lookup, including single-source and unfeatured entries.
function findNetwork(query,topics,lookup,hosts,model) {
  const id = identify(query);
  const topic = topics.get(query);
  const named = topic && !topic.evidence;
  if (!named && !id) return null;
  const rows = named ? topic.rows.values() : [id];
  const records = new Set(), matched = new Set();
  let root = null;
  for (const row of rows) {
    const core = graphEntry(row);
    if (!named) root = core;
    else matched.add(core.key);
    const hits = lookup(row);
    for (const record of model.incident.get(core.key) || []) {
      if (record.type!=='research') records.add(record);
    }
    const sources = new Set(), labels = new Set();
    const add = (type,other,summary) => records.add({type,row,parts:[core,other],summary});
    for (const hit of hits) {
      if (!sources.has(hit.publisher)) {
        sources.add(hit.publisher);
        add('publishers',graphPublisher(hit.publisher),hit.publisher);
      }
      for (const tag of topicsFor(hit)) {
        const node = tag.kind!=='Infoblox label' && (hit.study || hit.publisher==='ESET') ?
          entity('Study',hit.link,tag.name) : entity('Label',tag.name);
        if (named && tag.name===query) root=node;
        if (labels.has(node.key)) continue;
        labels.add(node.key);
        add('research',node,tag.name);
      }
    }
    for (const edge of graphEdges(row,hits,hosts,!!row.host && lookup(row.host).length)) {
      if (edge.row) add(edge.type==='post'?'mentioned':'reused',graphEntry(edge.row),edge.label);
    }
  }
  if (!root || !records.size) return null;
  const layers = new Map();
  for (const r of records) layers.set(r.type,true);
  return {root,query,records,layers,matched,hostOnly:!named && !!id.host && !lookup(id).length};
}

function searchSlice(search,enabled) {
  const active = [...search.records].filter(r=>enabled.has(r.type));
  const graph = networkSlice({layers:new Map()},0,active);
  const all = [...graph.nodes.values()].filter(n=>n.key!==search.root.key)
    .sort((a,b)=>Number(search.matched.has(b.key))-Number(search.matched.has(a.key)) ||
      b.records.size-a.records.size || a.title.localeCompare(b.title));
  if (graph.nodes.size<=32) return {...graph,all};
  // Collapse by node kind only for display. Keep the complete evidence for drill-down.
  const groups = new Map();
  for (const part of all) {
    if (search.story && !search.matched.has(part.key)) continue;
    if (!groups.has(part.kind)) groups.set(part.kind,[]);
    groups.get(part.kind).push(part);
  }
  const records = [];
  for (const [kind,parts] of groups) {
    if (search.story?.type==='advisory' && ['CVE','Malware','Reported actor'].includes(kind) && parts.length<=6) {
      for (const part of parts) records.push(...part.records);
      continue;
    }
    const bucket = {...entity('Collection',kind,parts.length.toLocaleString()+' × '+kind),bucket:kind};
    for (const type of new Set(parts.flatMap(n=>[...n.records].map(r=>r.type))))
      for (const hub of search.story?.hubs || [search.root])
        records.push({type,row:hub.id,parts:[hub,bucket],summary:bucket.title});
  }
  return {...networkSlice({layers:new Map()},0,records),all,grouped:true};
}

function networkSlice(model,page,extra=[]) {
  const nodes = new Map(), lines = new Map(), shown = new Set();
  function include(record) {
    if (shown.has(record)) return;
    shown.add(record);
    let prev;
    for (const part of record.parts) {
      if (!nodes.has(part.key)) nodes.set(part.key,{...part,records:new Set()});
      nodes.get(part.key).records.add(record);
      if (prev && prev!==part.key) {
        const key = JSON.stringify([prev,part.key].sort());
        if (!lines.has(key)) lines.set(key,{a:prev,b:part.key,types:new Set()});
        lines.get(key).types.add(record.type);
      }
      prev = part.key;
    }
  }
  for (const type of Object.keys(layerInfo)) {
    const list = model.layers.get(type);
    if (list) include(list[page%list.length]);
  }
  extra.forEach(include);
  return {nodes,lines,shown};
}

// Only immediate neighbors count. A third node on the same path is indirect.
function directLinks(key,records) {
  const nearby=new Map();
  for (const {parts} of records) {
    for (let i=0;i<parts.length;i++) {
      if (parts[i].key!==key) continue;
      for (const other of [parts[i-1],parts[i+1]]) {
        if (other && other.key!==key) nearby.set(other.key,other);
      }
    }
  }
  return nearby;
}

function connectionPath(type,row,proof) {
  const entry = (id,caption=id.kind) => ({id,caption,type:'indicator',
    tint:id.kind==='URL' ? 'url' : id.kind==='SHA-256' ? 'file' : 'host'});
  const context = (title,caption,style='publisher') => ({title,caption,type:style,id:row});
  const {names,days,path} = proof;
  switch (type) {
    case 'publishers':
    case 'reports': {
      const label = type==='reports' ? 'Study' : 'Publisher';
      const style = type==='reports' ? 'label' : 'publisher';
      return [context(names[0],label,style),entry(row,'Same '+row.kind),
        context(names[1],label+(names.length>2?' · +'+(names.length-2)+' more':''),style)];
    }
    case 'chains':
      return [entry(row,'File hash'),entry(path[0],'URL in the same post'),entry(path[1],proof.summary)];
    case 'repeated':
      return [context(days[0],'First post · UTC','related'),entry(row,days.length+' days · '+row.kind),
        context(days.at(-1),'Latest post · UTC','related')];
    case 'reused':
      return [entry(path[0],'First example'),entry(row,proof.summary),entry(path[1],'Second example')];
    case 'listed':
      return [entry(path[0]),entry(row,'Exact host'),context(proof.source,'Lists the host')];
    case 'mentioned':
      return [entry(row,'File hash'),context('Same public post','TweetFeed','related'),entry(path[0])];
    default: throw Error('Unknown connection type');
  }
}

// Only individual report dates qualify for recency. A feed refresh can cover older entries.
function highlights(records, hosts, shared, lookup) {
  const findings = [];
  for (const [key,hits] of records) {
    const row = hits[0];
    const date = hits.reduce((latest,h)=>h.date>latest ? h.date : latest,'');
    const matches = lookup(row);
    const publishers = [...new Set(matches.map(h=>h.publisher))].sort();
    const post = hits.find(h=>h.members?.size>1);
    if (publishers.length>1) {
      findings.push({row,date,rank:shared?.has(key) ? 0 : 1,text:publishers.join(' + ')});
    } else if (row.host && lookup(row.host).length) {
      findings.push({row,date,rank:2,text:publishers[0]+' · Host also listed as '+row.host.kind});
    } else if (post && row.kind==='SHA-256') {
      const kinds = [...new Set([...post.members.values()].map(x=>x.kind))].filter(k=>k!==row.kind);
      if (kinds.length) findings.push({row,date,rank:3,text:'Same post as '+kinds.join(' + ')});
    } else if (hosts.has(key)) {
      findings.push({row,date,rank:4,text:publishers[0]+' · Host of '+hosts.get(key).size+' listed URL(s)'});
    }
  }
  return findings.sort((a,b)=>b.date.localeCompare(a.date)||a.rank-b.rank||a.row.key.localeCompare(b.row.key));
}

// One representative per report or label. Only exact hits can add names to a pick.
function featuredConnections(records, hosts, lookup) {
  const best = new Map();
  const compare = (a,b) => b.priority-a.priority || b.publishers-a.publishers ||
    b.date.localeCompare(a.date) || a.key.localeCompare(b.key);
  for (const [key,hits] of records) {
    if (key.length>4096) continue;
    const row = hits[0];
    const matches = lookup(row);
    const publishers = new Set(matches.map(h=>h.publisher)).size;
    const names = matches.flatMap(topicsFor);
    const ransom = names.find(t=>t.kind==='Ransomware research');
    const malware = names.find(t=>t.kind==='Malware research' || t.kind==='Infoblox label' ||
      (t.kind==='Community tag' && t.name!=='Ransomware (group unspecified)'));
    const peer = hits.some(h=>h.members?.size>1);
    const host = hosts.has(key) || (row.host && lookup(row.host).length);
    const topic = ransom || malware || names[0];
    if (!topic && publishers<2 && !peer && !host) continue;
    const both = ransom && malware;
    const crossStudy = hits.length>1 && new Set(hits.filter(isResearch).map(h=>h.link)).size>1;
    const priority = both ? 11 : crossStudy && topic ? 10 : (ransom || malware) && publishers>1 ? 9 :
      (ransom || malware) && (peer || host) ? 8 : ransom ? 7 : malware ? 6 : topic && publishers>1 ? 5 :
      topic ? 4 : publishers>1 ? 3 : host ? 2 : 1;
    const group = topic?.name || (publishers>1 ? 'Shared entry' : host ? 'Host match' : 'Shared post');
    const reason = [];
    if (topic) reason.push(both ? ransom.name+' + '+malware.name : topic.name);
    if (publishers>1) reason.push(publishers+' publishers list this exact entry');
    if (host) reason.push('URL and host both listed');
    if (peer) reason.push('Mentioned with other entries in a post');
    if (reason.length===1 && topic) reason.push('Exact entry in the publisher’s data');
    const date = hits.reduce((latest,h)=>h.date>latest ? h.date : latest,'');
    const pick = {key,priority,publishers,date,hasTopic:!!topic,reason:reason.join(' · ')};
    if (!best.has(group) || compare(pick,best.get(group))<0) best.set(group,pick);
  }
  return [...best.values()].sort(compare);
}

function networkRow(id,index,lookup) {
  const hits = lookup(id);
  const labels = new Map(hits.flatMap(topicsFor).map(t=>[t.name,t]));
  return {index,id,labels:[...labels.values()],sources:[...new Set(hits.map(h=>h.publisher))].sort()};
}

// A shared report adds siblings via the report node, never a direct IOC-to-IOC link.
function expandReport(rows,entries,lookup,batchSize) {
  const added = [];
  const present = new Set(rows.map(r=>r.id.key));
  for (const other of entries) {
    if (added.length>=batchSize || rows.length+added.length>=12) break;
    if (present.has(other.key)) continue;
    present.add(other.key);
    added.push(networkRow(other,'extra:'+other.key,lookup));
  }
  return added;
}

// Keep a mix of research types in view. Every line comes from the selected key's own hits.
function networkRows(picks, start, lookup) {
  const rows = [];
  for (let n=0; n<picks.length; n++) {
    const index = (start+n)%picks.length;
    const id = identify(picks[index].key);
    rows.push(networkRow(id,index,lookup));
  }
  const chosen = new Set(rows.slice(0,1));
  for (const kinds of [['Ransomware research'],['Malware research','Infoblox label','Community tag']]) {
    const match = rows.find(r=>r.labels.some(t=>kinds.includes(t.kind)));
    if (match) chosen.add(match);
  }
  for (const row of rows) if (row.labels.length && chosen.size<4) chosen.add(row);
  return [...chosen];
}

function graphEdges(id, hits, hosts, listedHost = false) {
  const edges = new Map();
  const connect = (type, row, label) => {
    const key = type + ':' + row.key;
    if (row.key === id.key || edges.has(key)) return;
    edges.set(key,{type,row,label});
  };
  if (id.host && (hits.length || listedHost)) connect('host',id.host,'Host in this URL');
  for (const url of hosts.get(id.key)?.values() || []) connect('host',url,'URL on this host');
  for (const hit of hits) {
    for (const topic of topicsFor(hit)) {
      edges.set('topic:'+topic.name,{type:'topic',name:topic.name,label:topic.kind});
    }
    for (const other of hit.members?.values() || []) connect('post',other,'Same public post');
  }
  const sources = new Map();
  hits.forEach((hit,index) => {
    if (!sources.has(hit.publisher)) sources.set(hit.publisher,{type:'source',label:'Listed by',index,name:hit.publisher});
  });
  return [...sources.values(),...edges.values()];
}


// Only explicit IPv4 entries in the same report qualify. Never resolve domains.
function locationReports(indicators,records=new Map()) {
  const reports=indicators.map(topic=>({...topic,rows:new Map([...topic.rows].filter(([,r])=>r.kind==='IPv4'))}))
    .filter(topic=>topic.rows.size)
    .sort((a,b)=>Number(b.kind==='Ransomware research')-Number(a.kind==='Ransomware research'));
  const rows=new Map();
  for (const [key,hits] of records) {
    const scanner=hits.find(r=>r.kind==='IPv4' && r.publisher==='Zen Morro');
    if (scanner) rows.set(key,scanner);
  }
  if (rows.size) reports.push({name:'Scanner List',kind:'Reported scanning',rows,link:rows.values().next().value.link});
  return reports;
}

// Round-robin sampling gives each report a turn before adding more IPs.
// Only exact address matches make a link, including matches outside the sample.
// Keep overlapping studies together before splitting the tour into small sets.
function mapOrder(reports,limit) {
  const owners=new Map(), scores=reports.map(()=>new Map());
  for (const [i,t] of reports.entries()) for (const key of t.rows.keys()) {
    if (!owners.has(key)) owners.set(key,[]);
    for (const j of owners.get(key)) {
      scores[i].set(j,(scores[i].get(j)||0)+1);
      scores[j].set(i,scores[i].get(j));
    }
    owners.get(key).push(i);
  }
  const remaining=new Set(reports.keys()), order=[];
  while (remaining.size) {
    const batch=[];
    while (batch.length<limit && remaining.size) {
      let best=-1,weight=-1;
      for (const i of remaining) {
        const overlap=batch.reduce((sum,j)=>sum+(scores[i].get(j)||0),0);
        const score=overlap || [...scores[i]].reduce((n,[j,count])=>remaining.has(j)?Math.max(n,count):n,0)*.001;
        if (score>weight) { best=i; weight=score; }
      }
      batch.push(best);
      remaining.delete(best);
      order.push(reports[best]);
    }
  }
  return order;
}

function mapStepTarget(index,count,direction,batch,batches) {
  const next=index+direction;
  if (next>=0 && next<count) return {batch,index:next};
  return {batch:(batch+direction+batches)%batches,index:direction>0?0:-1};
}

// Only name a study against the addresses it actually lists. A nearby IP
// does not inherit a shared address's report links (or vice versa).
function clusterBrief({addresses,links},reports) {
  const overlaps=addresses.map(row=>links.filter(g=>g.mapRows.includes(row)))
    .filter(hits=>hits.length>1);
  const shared=new Set(overlaps.flat());
  const names=new Set(), nearby=new Set();
  for (const hub of links) {
    const topic=reports[hub.index];
    const bucket=shared.has(hub)?names:nearby;
    if (['Ransomware research','Malware research','Infoblox label'].includes(topic.kind))
      bucket.add(topic.name.replace(/ · (Cisco Talos|Huntress|WithSecure Labs)$/,''));
    if (topic.members instanceof Map) for (const [name,kind] of topic.members)
      if (kind==='Reported actor' || kind==='Malware') bucket.add(name);
  }
  const summary=overlaps.length===1?'1 IP appears in '+shared.size+' reports':
    overlaps.length?overlaps.length+' IPs appear in multiple reports':
    addresses.length+' nearby IPs in '+links.length+(links.length===1?' report':' separate reports');
  const labels=[...(names.size?names:nearby)];
  const prefix=names.size?'Shared IP reports mention ':overlaps.length?'Other reports in this cluster mention ':
    links.length===1?'The report covers ':'Reports mention ';
  const listed=labels.length===2?labels.join(' and '):labels.slice(0,3).join(', ');
  const detail=labels.length?prefix+listed+(labels.length>3?' +'+(labels.length-3):'')+'.':
    overlaps.length?'No verified malware or group label for this match.':'No IP appears in more than one report.';
  return {summary,detail};
}

function mapHighlights(groups,points,clusters=[],reports=[]) {
  const common=points.map(row=>({row,links:groups.filter(g=>g.mapRows.includes(row))}))
    .filter(s=>s.links.length>1).sort((a,b)=>b.links.length-a.links.length);
  // Rank exact overlaps above nearby listings. Proximity never adds an edge.
  const closeups=clusters.map(cluster=>{
    const addresses=cluster.members.map(m=>m.row);
    const links=cluster.hubs;
    const shared=common.filter(s=>addresses.includes(s.row)).length;
    const named=links.filter(g=>{
      const topic=reports[g.index];
      return ['Ransomware research','Malware research'].includes(topic?.kind) ||
        (topic?.members instanceof Map && [...topic.members.values()].some(k=>k==='Malware' || k==='Reported actor'));
    }).length;
    return {cluster,links,addresses,shared,named};
  }).filter(s=>s.named || s.links.length>1)
    .sort((a,b)=>b.shared-a.shared || b.named-a.named || b.links.length-a.links.length ||
      b.addresses.length-a.addresses.length).slice(0,2);
  return [...closeups,...common,...groups.map(group=>({group,links:[group]}))];
}

function mapBatch(reports,start,limit=5,passes=2) {
  const colors=['#79f3d5','#ffc082','#c3abff','#78caff','#ff9cbc','#e7ed80','#f3a1ff','#a8ee84','#87efff'];
  const batch=reports.slice(start,start+limit);
  const counts=new Map();
  for (const report of batch) for (const key of report.rows.keys())
    counts.set(key,(counts.get(key)||0)+1);
  const lists=batch.map(t=>[...t.rows.keys()].sort((a,b)=>counts.get(b)-counts.get(a)));
  const chosen=new Map();
  for (let pass=0;pass<passes;pass++) for (const [i,list] of lists.entries()) {
    const key=list.find(k=>!chosen.has(k));
    if (key) chosen.set(key,{...batch[i].rows.get(key)});
  }
  const page=[...chosen.values()];
  const reportsShown=batch.map((topic,i)=>({
    index:start+i,offset:0,geo:true,color:colors[i],
    label:topic.name.replace(/^(Cisco Talos|Huntress) · /,'').split(' · ')[0].slice(0,18),
    rows:page.filter(row=>topic.rows.has(row.key))
  }));
  return {page,reportsShown};
}

function findPlace([ranges,places],ip) {
  const address=ip.split('.').reduce((n,x)=>n*256+Number(x),0);
  let lo=0,hi=ranges.length/3-1;
  while (lo<=hi) {
    const mid=Math.floor((lo+hi)/2), k=mid*3;
    if (address<ranges[k]) hi=mid-1;
    else if (address>ranges[k+1]) lo=mid+1;
    else {
      const [lat,lon,city,country]=places[ranges[k+2]];
      if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat)>90 || Math.abs(lon)>180) return null;
      return {lat,lon,label:[city,country].filter(Boolean).join(', ')};
    }
  }
  return null;
}

function locationReader() {
  const cache=new Map();
  let release;
  async function read(path) {
    const response=await fetch('geo/'+path,{credentials:'omit',referrerPolicy:'no-referrer',signal:AbortSignal.timeout(15000)});
    if (!response.ok) throw Error('Location data unavailable');
    return response;
  }
  return async function locate(ip) {
    const prefix=Number(ip.split('.')[0]);
    if (!prefix || prefix===127 || prefix===10 || prefix>=224) return null;
    release ??= read('version.json').then(r=>r.json()).catch(e=>{release=null;throw e;});
    const month=await release;
    if (!cache.has(prefix)) {
      if (cache.size>=12) cache.delete(cache.keys().next().value);
      cache.set(prefix,read(prefix+'.bin?v='+month).then(response=>
        new Response(response.body.pipeThrough(new DecompressionStream('gzip'))).json()
      ).catch(e=>{cache.delete(prefix);throw e;}));
    }
    return {month,place:findPlace(await cache.get(prefix),ip)};
  };
}

function globeTopics(topics) {
  const kinds = ['Ransomware research','Malware research','Recent studies','Research files','Community tag','Infoblox label'];
  const files=new Set([...topics.values()].filter(t=>t.kind==='Research files').map(t=>t.link));
  const groups = kinds.map(kind=>[...topics.values()].filter(t=>t.kind===kind && t.rows.size && !t.evidence &&
    !(kind==='Infoblox label' && t.link && files.has(t.link))));
  const ordered = [];
  for (let i=0;groups.some(group=>group.length>i);i++)
    for (const group of groups) if (group[i]) ordered.push(group[i]);
  return ordered;
}

// Bump this version when the reviewed terms or source choices change.
const sourceVersion='2-withsecure-20261230';
const preferenceKey='swiftIOC.sourceChoices';
const preferenceLifetime=90*86400000;
const sourceNames={studies:'Ransomware & malware',community:'TweetFeed',consent:'Phishunt'};
function autoEligible(saved,last,now=Date.now()) {
  return saved?.auto===true && saved.until>now &&
    (last===null || (Number.isSafeInteger(last) && now-last>=60000));
}
function readChoices(raw,now=Date.now()) {
  let saved;
  try { saved=JSON.parse(raw); } catch { return null; }
  if (saved?.version!==sourceVersion || !Number.isSafeInteger(saved.until) ||
      saved.until<=now || saved.until>now+preferenceLifetime ||
      (saved.auto!==undefined && typeof saved.auto!=='boolean') ||
      !Array.isArray(saved.ids) || (!saved.ids.length && !saved.auto) ||
      !saved.ids.every(id=>typeof id==='string' && Object.hasOwn(sourceNames,id)) ||
      new Set(saved.ids).size!==saved.ids.length) return null;
  return saved;
}

// Repository revisions change even when the exact report and entry do not.
function connectionId(story,key) {
  const sources=story.hubs.map(h=>h.key.replace(/[/]blob[/][a-f0-9]{40}[/]/i,'/blob/')).sort();
  return JSON.stringify([story.type,sources,key]);
}
async function snapshotStories(stories) {
  const encoder=new TextEncoder(), rows=[];
  for (const story of stories) {
    if (story.type==='products') continue;
    for (const key of story.rows.keys()) rows.push({story,key});
  }
  for (let i=0;i<rows.length;i+=100) {
    await Promise.all(rows.slice(i,i+100).map(async row=>{
      const bytes=encoder.encode(connectionId(row.story,row.key));
      const digest=await crypto.subtle.digest('SHA-256',bytes);
      row.id=btoa(String.fromCharCode(...new Uint8Array(digest)));
    }));
  }
  return rows;
}
const statKeys=['shared','current','ransom'];
const utcDay=time=>Math.floor(time/86400000);

// Keep the first and latest complete checks per UTC day, never raw entries.
async function statSnapshot(stats) {
  const sample={};
  const encoder=new TextEncoder();
  for (const name of statKeys) {
    const rows=stats[name], ids=[];
    for (let i=0;i<rows.length;i+=100) {
      const batch=await Promise.all(rows.slice(i,i+100).map(async row=>{
        const bytes=encoder.encode(JSON.stringify(['card',name,row.key]));
        const digest=await crypto.subtle.digest('SHA-256',bytes);
        return btoa(String.fromCharCode(...new Uint8Array(digest)));
      }));
      ids.push(...batch);
    }
    sample[name]=ids;
  }
  return sample;
}

function statHistory(previous,sample,time) {
  const day=utcDay(time);
  const checks=[];
  if (Array.isArray(previous)) for (const check of previous) {
    if (!Number.isSafeInteger(check?.time) || check.time>=time || utcDay(check.time)<day-29 ||
        !statKeys.every(k=>Array.isArray(check[k]) && check[k].every(id=>typeof id==='string'))) continue;
    checks.push(check);
  }
  checks.sort((a,b)=>a.time-b.time);
  if (checks.length>=2 && utcDay(checks.at(-2).time)===day) checks.pop();
  checks.push({...sample,time});
  return checks;
}

function statDelta(checks,name) {
  if (checks.length<2) return null;
  const first=new Set(checks[0][name]), last=new Set(checks.at(-1)[name]);
  const frequency=new Map();
  for (const check of checks) {
    for (const id of new Set(check[name])) frequency.set(id,(frequency.get(id)||0)+1);
  }
  const labels=checks.at(-1)[name].map(id=>!first.has(id)?'New':
    frequency.get(id)===checks.length?'Every check':'Returned');
  const gone=[...first].filter(id=>!last.has(id)).length;
  return {gone,labels,counts:checks.at(-1)[name].map(id=>frequency.get(id))};
}

// Ranking is for reading order, never a risk or attribution score.
// Feed refresh times do not say when an individual entry was reported.
function discoveryBrief(story,now=Date.now()) {
  const rows=[...story.rows.values()], n=rows.length, hubs=story.hubs;
  const sources=new Set(hubs.map(h=>h.publisher).filter(Boolean));
  const dates=hubs.map(h=>h.month).filter(Boolean);
  const plural=(count,one,many=one+'s')=>count+' '+(count===1?one:many);
  const files=rows.filter(r=>r.kind==='SHA-256').length;
  const refs=rows.filter(r=>r.reference);
  const types=new Map();
  for (const row of rows) types.set(row.kind,(types.get(row.kind)||0)+1);
  const counts=[...types].map(([kind,count])=>{
    const label={'SHA-256':'file fingerprint',URL:'URL',Domain:'domain',IPv4:'IP address','IP and port':'IP and port pair'}[kind];
    return label?plural(count,label,label==='IP address'?'IP addresses':label+'s'):plural(count,'entry','entries');
  });
  const entries=counts.length>1?counts.slice(0,-1).join(', ')+' and '+counts.at(-1):counts[0];
  let reason,text,weight,dateKind='Research';
  if (story.type==='reports') {
    reason=sources.size>1?'Cross-publisher match':'Shared entries';
    const who=sources.size>1?[...sources].join(' and '):'The two studies';
    text=who+' have '+entries+' in common.';
    weight=8+Number(sources.size>1)+Number(files>0)+Math.min(1,story.score || 0);
  } else if (story.type==='publishers') {
    reason='Exact match';
    text=entries+' from '+hubs[0].title+' also '+(n===1?'appears':'appear')+' on the loaded '+hubs[1].title+' list.';
    weight=8;
  } else if (story.type==='products') {
    dates.push(...rows.map(r=>r.date));
    dateKind='Last added';
    reason='Repeated listings';
    text='CISA listed '+plural(n,'flaw')+' for '+story.name.split(' · ').at(-1)+' over the last 30 days.';
    weight=4+Math.min(2,story.days-1);
  } else if (story.type==='reused') {
    if (story.reported) dates.push(story.reported);
    dateKind='Last URL report';
    reason=story.cross?'Another publisher lists the host':'Shared website address';
    text=(n===1?'One reported URL uses ':plural(n,'reported URL')+' use ')+story.name+
      (story.cross?', which another publisher lists separately.':'.');
    weight=story.context?.length?6:story.cross?4:1;
  } else {
    const reviewed=hubs[0].kind==='Subject';
    reason=reviewed?'Reviewed link':refs.length?'Named in the report':'File collection';
    const subject=hubs[0].title.split(' · ')[0];
    const count=files===n-refs.length?plural(files,'file fingerprint'):plural(n-refs.length,'entry','entries');
    if (reviewed) text='An advisory names '+subject+'. '+hubs[0].publisher+' separately lists '+count+' in its '+subject+' study.';
    else if (refs.length) {
      const names=refs.slice(0,2).map(r=>r.key).join(' and ');
      text=hubs[0].publisher+' lists '+count+' in a report mentioning '+names+(refs.length>2?' and others':'')+'.';
    } else text=hubs[0].publisher+' lists '+entries+' in its '+subject.replace(/ study$/i,'')+' report.';
    weight=reviewed?7:refs.length?6:2;
  }
  const today=new Date(now).toISOString().slice(0,10);
  const date=dates.filter(d=>typeof d==='string' && /^\d{4}-\d{2}(-\d{2})?$/.test(d) &&
    d<=today && Number.isFinite(Date.parse(d))).sort().at(-1);
  // Compare calendar months at the precision available in research folders.
  const month=d=>Number(d.slice(0,4))*12+Number(d.slice(5,7));
  const age=date?month(today)-month(date):Infinity;
  const recency=age===0?6:age===1?4:age<=3?2:0;
  const stamp=date?new Date(date).toLocaleDateString('en-US',{timeZone:'UTC',year:'numeric',month:'short',
    day:date.length>7?'numeric':undefined}):'';
  return {reason,text,date:stamp?dateKind+' · '+stamp:'',sortDate:date || '',
    rank:weight+recency+Math.min(2,Math.log2(n+1)/2)};
}

function prioritizeChanges(stories,now=Date.now()) {
  for (const story of stories) if (story.hubs && !story.brief) story.brief=discoveryBrief(story,now);
  stories.sort((a,b)=>Number(!!b.fresh?.size)-Number(!!a.fresh?.size) ||
    (b.brief?.rank || 0)-(a.brief?.rank || 0) ||
    (b.brief?.sortDate || '').localeCompare(a.brief?.sortDate || '') ||
    (b.fresh?.size || 0)-(a.fresh?.size || 0));
}
function markChanges(rows,previous) {
  const seen=new Set(previous);
  let added=0;
  for (const {story,key,id} of rows) {
    if (seen.has(id)) continue;
    (story.fresh ??= new Set()).add(key);
    added++;
  }
  return added;
}

// Prefer reports containing the exact selected entry, then fill spare globe slots.
function reportWindow(options,current,key) {
  const matches=[current], other=[];
  for (let step=1;step<options.length && matches.length<6;step++) {
    const index=(current+step)%options.length;
    if (!key || options[index].rows.has(key)) matches.push(index);
    else if (other.length<5) other.push(index);
  }
  return matches.concat(other).slice(0,6);
}

if (typeof document === 'undefined') module.exports = {reportWindow,clusterBrief,mapStepTarget,mapOrder,mapHighlights,mapBatch,findPlace,locationReports,discoveryBrief,discoverySet,statSnapshot,statHistory,statDelta,rankedGroups,reportStats,autoEligible,prioritizeChanges,componentRows,advisoryFindings,directLinks,connectionId,snapshotStories,markChanges,readChoices,sourceVersion,discoveries,productFindings,discoveryGraph,advisoryTopics:require('./advisories.js').advisoryTopics, globeTopics, identify, parseReport, parseRolling, communityRows, bulkKeys, graphEdges, matchingTopics, findNetwork, searchSlice, buildNetwork, networkSlice, connectionPath, correlationIndex, expandReport, networkRows, featuredConnections, highlights, studyFiles, studyRows};
else {
  const byId = name => document.getElementById(name);
  const input = byId('indicator'), result = byId('result'), loadButton = byId('fetch');
  const records = new Map(), counts = new Map(), failed = [];
  const reports = window.reportFiles;
  const lists = [], hosts = new Map();
  function lookup(id) {
    const matches = [...(records.get(id.key) || [])];
    for (const list of lists) {
      if (list.keys.has(id.key)) matches.push({...id,...list.hit});
    }
    return matches;
  }
  const map = byId('network'), canvas = byId('canvas'), pager = byId('pager');
  let filter = 'all', offset = 0, edges = [], center, examples = [], cursor = 0;
  let correlations = [], findings=[], products=[];
  const graphFind=byId('graphFind');
  function discoveryMenu(menu,placeholder=false) {
    menu.replaceChildren();
    if (placeholder) menu.add(new Option('Choose a finding…',''));
    let group;
    for (const [i,story] of findings.entries()) {
      if (group?.label!==story.kind) {
        group=document.createElement('optgroup');
        group.label=story.kind;
        menu.append(group);
      }
      group.append(new Option((story.fresh?'New · ':'')+story.name+' · '+story.rows.size,String(i)));
    }
  }
  function renderOverlaps() {
    const panel=byId('sharedStudies');
    const exact=findings.filter(f=>f.type==='reports');
    const hosts=findings.filter(f=>f.type==='reused' && f.context?.length);
    const count=new Set(exact.flatMap(f=>[...f.rows.keys()])).size;
    panel.replaceChildren();
    panel.hidden=false;
    item(panel,'h3',count?count+' exact '+(count===1?'match':'matches')+' across research reports':'No exact matches across loaded research reports');
    item(panel,'small','We compare each entry with the same type in a different report. A match alone cannot identify an attacker.');
    function pair(parent,story) {
      const row=item(parent,'div','');
      row.className='studyPair';
      const text=item(row,'div','');
      item(text,'strong',story.context?'Same host · '+story.name:story.brief.text);
      const sources=item(text,'div','');
      for (const hub of story.context || story.hubs) {
        if (sources.childElementCount) sources.append(' ↔ ');
        const link=item(sources,'a',hub.title.split(' · ').includes(hub.publisher)?hub.title:hub.publisher+' · '+hub.title);
        link.href=hub.link;
        link.target='_blank';
        link.rel='noopener noreferrer';
      }
      if (typeof createWorld==='function') {
        item(row,'button','Globe').onclick=()=>{
          if (!globe) return openFinding(story);
          globe.discover(findings.indexOf(story));
          byId('orbitName').focus({preventScroll:true});
          byId('reportGlobe').scrollIntoView({block:'start'});
        };
      }
      item(row,'button','Graph →').onclick=()=>openFinding(story);
    }
    for (const story of exact) pair(panel,story);
    if (hosts.length) {
      const more=item(panel,'details','');
      item(more,'summary','Shared hosts · '+hosts.length+' possible connections');
      item(more,'small','Different links can use the same web address. Unrelated sites often share hosting.');
      for (const story of hosts) pair(more,story);
    }
  }
  function refreshFindings() {
    const previous=findings;
    findings=previous.filter(f=>f.type!=='products').concat(products);
    prioritizeChanges(findings);
    if (globe && previous.length) globe.reorder(previous);
    discoveryMenu(graphFind,true);
    graphFind.disabled=!findings.length;
    byId('findingPicker').hidden=!findings.length;
  }
  function openFinding(story,focusKey) {
    if (!combined()) render('@combined');
    searches.length=0;
    applySearch(discoveryGraph(story),true,focusKey);
    if (focusKey && selectedKey) {
      const button=paths.querySelector('.chosen');
      button?.focus({preventScroll:true});
      byId('selection').scrollIntoView({block:'nearest'});
    } else graphFind.focus({preventScroll:true});
  }
  graphFind.onchange=()=>{
    if (!graphFind.value) { searches.length=0; applySearch(null); return; }
    const index=Number(graphFind.value);
    globe?.discover(index);
    openFinding(findings[index]);
  };
  document.addEventListener('catalogReady',e=>{
    products=productFindings(e.detail);
    const button=byId('loadProducts');
    button.disabled=!products.length;
    byId('productStatus').textContent=products.length ? products.length+' products with multiple additions · 30 days' :
      'No repeated products in the last 30 days.';
    const openProducts=()=>{
      const index=findings.indexOf(products[0]);
      if (index<0) return;
      if (globe) {
        globe.discover(index);
        byId('reportGlobe').scrollIntoView({block:'start'});
        byId('orbitName').focus({preventScroll:true});
      } else openFinding(products[0]);
    };
    button.onclick=openProducts;
    if (model) {
      const selected=search?.story;
      refreshFindings();
      graphFind.value=selected && findings.includes(selected)?String(findings.indexOf(selected)):'';
      if (products.length && button.dataset.requested) openProducts();
      else globe?.refresh();
    }
  });
  byId('loadProducts').addEventListener('click',e=>{e.currentTarget.dataset.requested='yes';});
  function showFlaw(key) {
    const button=byId('orbitCheck');
    const previous=button.dataset.id;
    button.dataset.id=key;
    button.click();
    button.dataset.id=previous || '';
  }
  function timeline(story,rows) {
    const list=byId('matchSources'),events=new Map();
    list.replaceChildren();
    const entries=story.type==='advisory' ? story.rows.values() :
      story.type==='reused' ? [story.hubs[0].id,...rows] : rows;
    for (const row of entries) {
      for (const hit of row.kind==='CVE'||story.type==='advisory'?[row]:lookup(row)) {
        if (!hit.link) continue;
        if (story.type==='reports' && !story.hubs.some(h=>h.key==='Study:'+hit.link)) continue;
        if (story.type==='publishers' && !story.hubs.some(h=>h.key==='Study:'+hit.link || h.key==='Publisher:'+hit.publisher)) continue;
        const date=hit.month || hit.date || hit.stamp || '';
        const label=hit.month?'Report month':hit.reference?'Source':hit.kind==='CVE'?'Added':hit.date?'Reported':hit.stamp?'Snapshot':'Date unavailable';
        const title=hit.reference || hit.kind==='CVE'?hit.key:hit.study?.name || hit.title || hit.publisher;
        const eventKey=hit.link+'|'+date;
        if (hit.reference && events.has(eventKey)) events.get(eventKey).title+=', '+title;
        else if (!events.has(eventKey)) events.set(eventKey,{date,label,title,hit});
      }
    }
    for (const {date,label,title,hit} of [...events.values()].sort((a,b)=>(a.date||'z').localeCompare(b.date||'z'))) {
      const line=item(list,'div','');
      item(line,'small',label+' '+date);
      const link=item(line,'a',(title.includes(hit.publisher)?title:hit.publisher+' · '+title)+' ↗');
      link.href=hit.link;
      link.target='_blank';
      link.rel='noopener noreferrer';
    }
    if (!events.size) item(list,'small','No dated reports available.');
  }
  const connectionType = byId('connectionType');
  const networkHelp = byId('networkHelp').textContent;
  const selectedGroup = () => topics.get(activeTopic)?.evidence ? topics.get(activeTopic) : null;
  connectionType.onchange = () => {
    overview = true;
    visit('',true,connectionType.value,connectionType.value ? -1 : picks.length ? 0 : -1);
  };
  const topics = new Map(), picker = byId('topics');
  let activeTopic = '';
  const combined = () => activeTopic==='@combined';
  let model, page=0, extra=[], selectedKey='', refreshLayers;
  const enabled = new Set();
  byId('combined').onclick = () => visit('',true,'@combined');
  function changeSet(direction) {
    page += direction;
    extra = [];
    selectedKey = '';
    drawMap();
  }
  byId('prevSet').onclick = () => changeSet(-1);
  byId('nextSet').onclick = () => changeSet(1);
  let search = null, beforeSearch = null;
  const graphQuery = byId('graphQuery'), neighbors = byId('neighbors');
  const searches = [];
  const graphModel = () => search || model;
  function setupLayers(saved) {
    enabled.clear();
    byId('layers').replaceChildren();
    for (const [type,[label,color]] of Object.entries(layerInfo)) {
      if (!graphModel().layers.has(type)) continue;
      if (!saved || saved.has(type)) enabled.add(type);
      const button = item(byId('layers'),'button',label);
      button.dataset.layer = type;
      button.style.setProperty('--tone',color);
      button.onclick = () => {
        if (enabled.has(type)) enabled.delete(type);
        else enabled.add(type);
        if (search) drawMap(); else refreshLayers(true);
      };
    }
    byId('toggleLayers').onclick = () => {
      if (enabled.size===graphModel().layers.size) enabled.clear();
      else for (const type of graphModel().layers.keys()) enabled.add(type);
      if (search) drawMap(); else refreshLayers(true);
    };
  }
  picker.onchange = () => visit('',true,picker.value);
  let picks = [], featured = -1, overview = true;
  const atlas = byId('atlas'), paths = byId('paths'), modeButton = byId('viewMode');
  modeButton.onclick = () => {
    if (selectedGroup() || featured<0 || !picks[featured].hasTopic) {
      overview = true;
      visit('',true,'',0);
    } else {
      overview = !overview;
      drawMap();
    }
  };
  function highlightCount() {
    const named = picks.filter(p=>p.hasTopic).length;
    return overview && named>=2 ? named : picks.length;
  }
  byId('nextPick').onclick = () => {
    const count = highlightCount();
    visit('',true,'',(featured+1)%count);
  };
  const trail = [];
  const limit = 4;
  function display(row) {
    if (row.reference) return row.key;
    return row.key.replace(/^http/,'hxxp').replaceAll('.','[.]');
  }
  function visit(value,remember = true,topic = '',pick = -1) {
    if (remember && (input.value || activeTopic || featured>=0) &&
        (input.value !== value || activeTopic !== topic || pick!==featured)) {
      trail.push({value:input.value,topic:activeTopic,featured,overview,filter,offset});
      if (trail.length > 30) trail.shift();
    }
    input.value = value;
    render(topic,pick);
    byId('mapTitle').focus({preventScroll:true});
    map.scrollIntoView({block:'start'});
  }
  byId('mapBack').onclick = () => {
    const previous = trail.pop();
    if (!previous) return;
    overview = previous.overview;
    visit(previous.value,false,previous.topic,previous.featured);
    filter = previous.filter;
    offset = previous.offset;
    drawMap();
  };
  byId('mapExample').onclick = () => {
    if (examples.length) visit(examples[cursor++ % examples.length]);
  };
  const viewport = byId('viewport');
  const pointers = new Map(), positions = new Map();
  let links = [], initialRows = [], zoom = 1, panX = 0, panY = 0;
  let gesture = null, suppressClick = false;
  const clamp = (v,min,max) => Math.min(max,Math.max(min,v));
  function paint() {
    paths.style.transform = 'translate('+panX+'px,'+panY+'px) scale('+zoom+')';
    viewport.classList.toggle('scrollable',zoom===1 && paths.offsetHeight<=viewport.clientHeight);
    byId('scale').textContent = Math.round(zoom*100)+'%';
    byId('zoomOut').disabled = zoom<=0.25;
    byId('zoomIn').disabled = zoom>=3;
  }
  function zoomAt(value,x=viewport.clientWidth/2,y=viewport.clientHeight/2) {
    const next = clamp(value,0.25,3);
    panX = x-(x-panX)*next/zoom;
    panY = y-(y-panY)*next/zoom;
    zoom = next;
    paint();
  }
  function fit(minZoom=0.25) {
    const box = paths.getBoundingClientRect();
    let x=0,y=0,right=paths.offsetWidth,bottom=paths.offsetHeight;
    if (combined()) {
      if (!enabled.size) return;
      x=right; y=bottom; right=bottom=0;
    }
    for (const button of paths.querySelectorAll('button')) {
      const rect = button.getBoundingClientRect();
      if (!rect.width || button.style.visibility==='hidden') continue;
      x = Math.min(x,(rect.left-box.left)/zoom-8);
      right = Math.max(right,(rect.right-box.left)/zoom+8);
      y = Math.min(y,(rect.top-box.top)/zoom-8);
      bottom = Math.max(bottom,(rect.bottom-box.top)/zoom+8);
    }
    zoom = Math.max(minZoom,Math.min(1,viewport.clientWidth/(right-x),viewport.clientHeight/(bottom-y)));
    panX = (viewport.clientWidth-(right+x)*zoom)/2;
    panY = (viewport.clientHeight-(bottom+y)*zoom)/2;
    paint();
  }
  byId('fit').onclick = () => fit();
  byId('zoomIn').onclick = () => zoomAt(zoom*1.25);
  byId('zoomOut').onclick = () => zoomAt(zoom/1.25);
  byId('resetLayout').onclick = () => {
    if (combined()) { extra=[]; selectedKey=''; drawMap(); }
    else if (selectedGroup()) drawMap();
    else drawNetwork(initialRows);
  };
  const narrowRoutes = () => viewport.clientWidth<=670;
  const routeSize = () => narrowRoutes() ? 1 : 3;
  let lastSize = 0;
  function changePage(direction) {
    offset = clamp(offset+direction*routeSize(),0,edges.length-1);
    drawMap();
  }
  const routeJump = byId('routeJump');
  routeJump.oninput = () => {
    const first = (+routeJump.value-1)*routeSize();
    byId('routePage').textContent = 'Go to '+(first+1).toLocaleString();
  };
  routeJump.onchange = () => {
    offset = (+routeJump.value-1)*routeSize();
    drawMap();
  };
  byId('routePrev').onclick = () => changePage(-1);
  byId('routeNext').onclick = () => changePage(1);
  viewport.addEventListener('wheel',e=>{
    if (!e.ctrlKey && !e.metaKey) return;
    e.preventDefault();
    const r = viewport.getBoundingClientRect();
    zoomAt(zoom*Math.exp(-e.deltaY*.006),e.clientX-r.left,e.clientY-r.top);
  },{passive:false});
  function place(node,x,y) {
    positions.set(node.dataset.key,{x,y});
    node.style.transform = 'translate('+x+'px,'+y+'px)';
  }
  viewport.onkeydown = e=>{
    const delta = {ArrowLeft:[-20,0],ArrowRight:[20,0],ArrowUp:[0,-20],ArrowDown:[0,20]}[e.key];
    if (!delta) return;
    e.preventDefault();
    const node = e.target.closest('button');
    if (node) {
      const p = positions.get(node.dataset.key);
      place(node,p.x+delta[0],p.y+delta[1]);
      tracePaths();
    } else {
      panX+=delta[0]; panY+=delta[1]; paint();
    }
  };
  function pinch() {
    const [a,b] = pointers.values();
    const r = viewport.getBoundingClientRect();
    return {x:(a.x+b.x)/2-r.left,y:(a.y+b.y)/2-r.top,d:Math.max(1,Math.hypot(a.x-b.x,a.y-b.y))};
  }
  viewport.onpointerdown = e=>{
    if (e.button!==0 || pointers.size>=2) return;
    const node = e.target.closest('button');
    (node || viewport).setPointerCapture(e.pointerId);
    const point = {x:e.clientX,y:e.clientY};
    pointers.set(e.pointerId,point);
    if (pointers.size===2) {
      gesture?.node?.classList.remove('dragging');
      gesture = pinch();
      suppressClick = true;
    } else {
      gesture = {...point,node,start:node ? positions.get(node.dataset.key) : {x:panX,y:panY}};
      suppressClick = false;
    }
  };
  viewport.onpointermove = e=>{
    if (!gesture || !pointers.has(e.pointerId)) return;
    pointers.set(e.pointerId,{x:e.clientX,y:e.clientY});
    if (pointers.size===2) {
      const next = pinch();
      panX+=next.x-gesture.x;
      panY+=next.y-gesture.y;
      zoomAt(zoom*next.d/gesture.d,next.x,next.y);
      gesture = next;
      return;
    }
    const dx=e.clientX-gesture.x, dy=e.clientY-gesture.y;
    if (!suppressClick && Math.hypot(dx,dy)<6) return;
    suppressClick = true;
    const {node,start} = gesture;
    if (node) {
      node.classList.add('dragging');
      place(node,start.x+dx/zoom,start.y+dy/zoom);
      tracePaths();
    } else {
      panX=start.x+dx; panY=start.y+dy; paint();
    }
  };
  function release(e) {
    if (!pointers.delete(e.pointerId)) return;
    gesture?.node?.classList.remove('dragging');
    gesture = null;
  }
  viewport.onpointerup = viewport.onpointercancel = viewport.onlostpointercapture = release;
  viewport.addEventListener('click',e=>{
    if (suppressClick && e.detail) e.stopPropagation();
  },true);
  function tracePaths() {
    if (!paths.clientWidth || atlas.hidden) return;
    const box = paths.getBoundingClientRect();
    const mesh = combined();
    for (const {from,to,line} of links) {
      const a = from.getBoundingClientRect(), b = to.getBoundingClientRect();
      if (!a.width || !b.width) {
        line.removeAttribute('d');
        continue;
      }
      if (mesh) {
        const x=(a.left+a.width/2-box.left)/zoom, y=(a.top+a.height/2-box.top)/zoom;
        const u=(b.left+b.width/2-box.left)/zoom, v=(b.top+b.height/2-box.top)/zoom;
        const dx=u-x, dy=v-y;
        if (paths.classList.contains('evidenceLanes')) {
          // Keep connectors outside the entry cards, even in a single column.
          const side=from.classList.contains('farHub')?1:-1;
          const stacked=paths.classList.contains('stacked');
          const start=stacked ? x+side*a.width/(2*zoom) : x-side*a.width/(2*zoom);
          const end=u+side*b.width/(2*zoom);
          const mid=stacked ? (side<0 ? 10 : paths.clientWidth-10) : (start+end)/2;
          line.setAttribute('d','M '+start+' '+y+' C '+mid+' '+y+' '+mid+' '+v+' '+end+' '+v);
          continue;
        }
        // Route long links in the gap next to the starting card.
        let path;
        if (Math.abs(dy)>145) {
          const side = Math.sign(dx) || (x>paths.clientWidth/2 ? -1 : 1);
          const gutter = x+side*(a.width/(2*zoom)+10);
          const end = u-side*(b.width/(2*zoom)+10);
          const turn = v-Math.sign(dy)*(b.height/(2*zoom)+10);
          path = Math.abs(dx)<a.width/zoom+50 ?
            'M '+x+' '+y+' H '+gutter+' V '+v+' H '+u :
            'M '+x+' '+y+' H '+gutter+' V '+turn+' H '+end+' V '+v+' H '+u;
        } else if (Math.abs(dx)>a.width/zoom+55) {
          const gutter = y+(Math.sign(dy)||(y<80?1:-1))*(a.height/(2*zoom)+10);
          path = 'M '+x+' '+y+' V '+gutter+' H '+u+' V '+v;
        } else {
          path = 'M '+x+' '+y+' C '+(x+dx*.5)+' '+y+' '+(u-dx*.5)+' '+v+' '+u+' '+v;
        }
        line.setAttribute('d',path);
        continue;
      }
      if (selectedGroup() && narrowRoutes()) {
        const x = (a.left+a.width/2-box.left)/zoom, y = (a.bottom-box.top)/zoom;
        const end = (b.left+b.width/2-box.left)/zoom, bottom = (b.top-box.top)/zoom;
        const mid = (y+bottom)/2;
        line.setAttribute('d','M '+x+' '+y+' C '+x+' '+mid+' '+end+' '+mid+' '+end+' '+bottom);
        continue;
      }
      const x = (a.right-box.left)/zoom, y = (a.top+a.height/2-box.top)/zoom;
      const end = (b.left-box.left)/zoom, bottom = (b.top+b.height/2-box.top)/zoom;
      const mid = (x+end)/2;
      line.setAttribute('d','M '+x+' '+y+' C '+mid+' '+y+' '+mid+' '+bottom+' '+end+' '+bottom);
    }
  }
  let meshWidth = 0;
  const layoutObserver = new ResizeObserver(()=>{
    if (atlas.hidden) return;
    if (combined() && meshWidth!==viewport.clientWidth) {
      drawNetwork([],null,true);
      return;
    }
    if (selectedGroup() && lastSize!==routeSize()) {
      offset -= offset%routeSize();
      drawMap();
      return;
    }
    paint();
    tracePaths();
  });
  layoutObserver.observe(paths);
  layoutObserver.observe(viewport);
  // Keep adjacent nodes close without moving them during layer changes.
  function arrangeMesh(buttons,lines) {
    const cols = viewport.clientWidth<=670 ? 2 : 4;
    const slots = new Map([...buttons.keys()].map((k,i)=>[k,i]));
    const keys = [...buttons.keys()];
    const cost = () => {
      let sum=0;
      for (const {a,b} of lines.values()) {
        const i=slots.get(a), j=slots.get(b);
        const dx=Math.abs(i%cols-j%cols),dy=Math.abs(Math.floor(i/cols)-Math.floor(j/cols));
        sum+=dx*dx+dy*dy+((dx===0 && dy>1)||(dy===0 && dx>1) ? 8 : 0);
      }
      return sum;
    };
    let best = cost();
    for (let pass=0;pass<4;pass++) {
      const before=best;
      for (let i=0;i<keys.length;i++) for (let j=i+1;j<keys.length;j++) {
        const a=keys[i], b=keys[j], first=slots.get(a), second=slots.get(b);
        slots.set(a,second).set(b,first);
        const score=cost();
        if (score<best) best=score;
        else slots.set(a,first).set(b,second);
      }
      if (best===before) break;
    }
    for (const [key,slot] of slots) buttons.get(key).style.order=slot;
  }
  function matchingAdvisories(text) {
    const q=text.toLowerCase(), id=identify(text);
    if (id) return findings.filter(f=>f.type==='advisory' && f.rows.has(id.key));
    return findings.filter(f=>f.type==='advisory' && (f.name.toLowerCase().includes(q) ||
      [...f.rows.values()].some(r=>r.reference && r.key.toLowerCase().includes(q))));
  }
  function graphSuggestions() {
    const parent = byId('suggestions');
    parent.replaceChildren();
    const text = graphQuery.value.trim();
    if (text.length>=2) {
      for (const story of matchingAdvisories(text).slice(0,5)) {
        const button=item(parent,'button',story.name+' · References & indicators');
        button.onclick=()=>openFinding(story);
      }
    }
    if (identify(text)) return;
    const choices = text ? matchingTopics(text,topics).slice(0,5) :
      ['Ransomware research','Malware research','Infoblox label','Community tag']
        .map(kind=>[...topics.values()].find(t=>t.kind===kind)).filter(Boolean).slice(0,3);
    for (const topic of choices) {
      const button = item(parent,'button',topic.name+' · '+topic.rows.size.toLocaleString());
      button.onclick = () => runSearch(topic.name);
    }
  }
  function applySearch(next,scroll=true,focusKey) {
    if (next && !search) beforeSearch = new Set(enabled);
    search = next;
    byId('layerBox').classList.toggle('readingFinding',!!next?.story);
    byId('newSearch').hidden=!next?.story;
    graphFind.value=next?.story ? String(findings.indexOf(next.story)) : '';
    byId('graphExplanation').textContent=next?.story ? next.story.brief.text+' '+next.story.note : '';
    graphQuery.value = next ? next.query : '';
    byId('graphStatus').textContent = '';
    byId('suggestions').replaceChildren();
    byId('queryActions').hidden = !next;
    byId('queryBack').hidden = !searches.length;
    byId('within').value = '';
    neighbors.open = false;
    selectedKey = focusKey || '';
    setupLayers(next ? null : beforeSearch);
    if (!next) graphSuggestions();
    graphQuery.blur();
    drawMap();
    if (scroll) byId('graphSearch').scrollIntoView({block:'start'});
  }
  function runSearch(value,remember=true) {
    const query = value.trim();
    const matches = identify(query) ? [] : matchingTopics(query,topics);
    const next = findNetwork(query,topics,lookup,hosts,model) ||
      (matches.length===1 && findNetwork(matches[0].name,topics,lookup,hosts,model));
    if (!next) {
      const reports=query && matchingAdvisories(query);
      if (reports.length===1) {
        const reference=reports[0].rows.get(query.toUpperCase());
        return openFinding(reports[0],reference?.reference ? reference.kind+':'+reference.key : undefined);
      }
      graphSuggestions();
      byId('graphStatus').textContent = !query ? 'Enter an indicator or a name.' :
        matches.length || reports.length ? 'Choose a matching name above or type more letters.' :
        'No match in the loaded reports. Try a full indicator or a shorter name. The graph below is unchanged.';
      return;
    }
    if (remember && search && search.query!==next.query) {
      searches.push(search.story || search.query);
      if (searches.length>30) searches.shift();
    }
    applySearch(next);
  }
  byId('newSearch').onclick=()=>{
    byId('layerBox').classList.remove('readingFinding');
    byId('newSearch').hidden=true;
    graphQuery.focus();
  };
  graphQuery.oninput = () => {
    byId('graphStatus').textContent = '';
    graphSuggestions();
  };
  graphQuery.onkeydown = event => {
    if (event.key==='Enter' && !event.isComposing) {
      event.preventDefault();
      runSearch(graphQuery.value);
    }
  };
  byId('graphGo').onclick = () => runSearch(graphQuery.value);
  byId('queryBack').onclick = () => {
    const prev=searches.pop();
    if (typeof prev==='string') runSearch(prev,false);
    else if (prev) { globe?.discover(findings.indexOf(prev)); applySearch(discoveryGraph(prev)); }
  };
  byId('graphReset').onclick = () => { searches.length=0; applySearch(null); };
  function nodeTitle(part) {
    return part.id ? display(part.id) : part.title;
  }
  function followPart(part) {
    if (part.kind==='CVE') return showFlaw(part.title);
    if (part.kind==='Product' || (part.link && search?.story?.type==='advisory')) {
      globe?.discover(findings.indexOf(search.story));
      return byId('backGlobe').click();
    }
    if (part.id || topics.has(part.title)) runSearch(part.id ? part.id.key : part.title);
    else showMatches(part,directLinks(part.key,[...search.records].filter(r=>enabled.has(r.type))));
  }
  const sourceMatches=byId('sourceMatches');
  byId('closeMatches').onclick=()=>sourceMatches.close();
  let stats;
  function showReportStats(checks=[]) {
    const {shared,current,comparable,ransom,reports}=stats;
    const days=new Set(checks.map(c=>utcDay(c.time))).size;
    const first=checks.length?new Date(checks[0].time).toISOString().slice(0,10):'';
    const scope=byId('statsScope');
    scope.textContent=failed.length?'Partial results · Comparison paused':checks.length>1?
      'Since '+first+' · '+days+' of 30 days checked · UTC':checks.length?
      'First check saved · Changes will appear next visit':'Each entry counts once per card';
    const explanation=byId('statsMeaning');
    explanation.hidden=checks.length<2;
    const grid=byId('reportStats');
    const number=n=>n.toLocaleString();
    grid.replaceChildren();
    function card(nameKey,title,value,caption,rows,context,category) {
      const button=item(grid,rows.length?'button':'div','');
      item(button,'small',title);
      item(button,'strong',value);
      item(button,'span',caption);
      const delta=statDelta(checks,nameKey);
      if (delta) {
        const line=item(button,'span','');
        line.className='statChanges';
        for (const label of ['New','Gone','Every check','Returned']) {
          const n=label==='Gone'?delta.gone:delta.labels.filter(v=>v===label).length;
          if (label==='Returned' && !n) continue;
          item(line,'b',label+' '+number(n));
        }
        context+=' Compared with the first saved check on '+first+' UTC. '+number(delta.gone)+
          ' entries from that check are missing now. Only counts are available for missing entries.';
      }
      if (!rows.length) return;
      const groups=rankedGroups(rows);
      const [name,count]=groups[0];
      const share=100*count/rows.length;
      const lead=item(button,'span','');
      lead.className='statLead';
      item(lead,'b',(groups[1]?.[1]===count?'Joint lead · ':'')+name.replace(/ · (Cisco Talos|Huntress)$/,''));
      item(lead,'b',number(count)+' of '+number(rows.length));
      const track=item(button,'span','');
      track.className='statTrack';
      track.setAttribute('aria-hidden','true');
      item(track,'i','').style.width=share+'%';
      button.onclick=()=>showMatches({title,context,category,groups},delta?rows.map((r,i)=>({
        ...r,trend:delta.labels[i],detail:delta.labels[i]+' · '+delta.counts[i]+' of '+checks.length+' saved checks · '+r.detail
      })):rows);
    }
    card('shared','Listed by multiple publishers',number(shared.length),
      shared.length?'Exact matches by type':'No exact overlap found',shared,
      'At least two publishers listed each entry. They may share data. Entries with the most publishers appear first.','entry types');
    card('current','Research matches on current lists',comparable?number(current.length):'—',
      comparable?'Of '+number(comparable)+' research entries checked':'No comparable lists loaded',current,
      'Exact matches between research and the latest loaded lists. Only types covered by a loaded list count. Dates are list updates. A match does not prove recent activity.','lists');
    card('ransom','Files in ransomware reports',number(ransom.length),
      reports?'Across '+number(reports)+(reports===1?' study':' studies'):'No file hashes found',ransom,
      'Each file fingerprint counts once, even across several reports. A report can include shared tools. It cannot tell you who used a file.','studies');
    byId('reportOverview').hidden=false;
  }
  function showMatches(part,matches) {
    const list=byId('matchEntries');
    list.replaceChildren();
    byId('matchTitle').textContent=part.title;
    byId('matchContext').textContent=part.context || matches.size+(matches.size===1?' direct match':' direct matches')+
      ' in the selected connections. Choose an entry to check its evidence.';
    const allRows=Array.isArray(matches)?matches:[...matches.values()];
    let rows=allRows;
    const filter=byId('matchFilter');
    filter.replaceChildren();
    filter.hidden=!part.groups;
    filter.onchange=null;
    if (part.groups) {
      filter.setAttribute('aria-label','Filter by '+part.category);
      filter.add(new Option('All '+part.category+' · '+rows.length,''));
      for (const [name,count] of part.groups) filter.add(new Option(name+' · '+count,name));
      if (allRows[0]?.trend) {
        const options=item(filter,'optgroup','');
        options.label='Changes since first check';
        for (const label of ['New','Every check','Returned']) {
          const n=allRows.filter(r=>r.trend===label).length;
          if (n) options.append(new Option(label+' · '+n,'trend:'+label));
        }
      }
      if (part.groups.reduce((n,g)=>n+g[1],0)>rows.length)
        byId('matchContext').textContent+=' Some entries appear in more than one group.';
      filter.onchange=()=>{
        rows=filter.value.startsWith('trend:')?allRows.filter(r=>r.trend===filter.value.slice(6)):
          filter.value?allRows.filter(r=>r.groups.includes(filter.value)):allRows;
        start=0;
        list.replaceChildren();
        more();
      };
    }
    if (part.kind==='Study' || part.kind==='Subject') {
      const hit=part.link?part:rows[0]?.id && lookup(rows[0].id).find(h=>'Study:'+h.link===part.key);
      if (hit) {
        const link=item(byId('matchContext'),'a','Open '+hit.publisher+' research file ↗');
        link.href=hit.link;
        link.target='_blank';
        link.rel='noopener noreferrer';
      }
    }
    let start=0;
    function more() {
      for (const row of rows.slice(start,start+12)) {
        const button=item(list,'button','');
        item(button,'small',row.kind==='SHA-256'?'File fingerprint':row.kind==='IPv4'?'IP address':row.kind);
        item(button,'b',nodeTitle(row));
        if (row.detail) item(button,'span',row.detail);
        button.onclick=()=>{
          sourceMatches.close();
          if (row.id) visit(row.id.key);
          else if (row.kind==='CVE') showFlaw(row.title);
          else if (row.link && search?.story) followPart(row);
          else if (topics.has(row.title)) visit('',true,row.title);
        };
      }
      start+=12;
      if (start<rows.length) {
        const button=item(list,'button','Show more · '+(rows.length-start)+' left');
        button.onclick=()=>{
          const next=button.previousElementSibling;
          button.remove();
          more();
          next.nextElementSibling.focus();
        };
      }
    }
    more();
    sourceMatches.showModal();
    sourceMatches.scrollTop=0;
  }
  function showNeighbors(slice) {
    const list = byId('neighborList'), within = byId('within');
    neighbors.hidden = !slice.all.length;
    const matched = slice.all.filter(n=>search.matched.has(n.key)).length;
    const related = slice.all.length-matched;
    const description = search.matched.size ?
      matched.toLocaleString()+(matched===1?' indicator':' indicators')+' · '+related.toLocaleString()+(related===1?' related node':' related nodes') :
      related.toLocaleString()+(related===1 ? ' connection' : ' connections');
    byId('graphStatus').textContent = search.story ? search.story.name+(slice.grouped?' · Expand below for all entries':'') : nodeTitle(search.root)+(search.hostOnly?' · Host only, URL not listed':'')+
      ' · '+description+(slice.grouped ? ' · Grouped by type' : '');
    neighbors.querySelector('summary').textContent = 'Browse all connections ('+slice.all.length.toLocaleString()+')';
    const draw = () => {
      list.replaceChildren();
      const term = within.value.trim().toLowerCase().replaceAll('[.]','.').replace(/^hxxp/,'http');
      const fragment = document.createDocumentFragment();
      for (const part of slice.all) {
        if (term && !(part.kind+' '+part.title).toLowerCase().includes(term)) continue;
        const button = item(fragment,'button','');
        item(button,'small',part.kind);
        item(button,'span',nodeTitle(part));
        button.onclick = () => followPart(part);
      }
      if (!fragment.childNodes.length) item(fragment,'p','No matching connections.');
      list.append(fragment);
      list.scrollTop=0;
    };
    within.oninput=draw;
    neighbors.ontoggle=()=>{ if (neighbors.open) draw(); };
    if (neighbors.open) draw();
    else list.replaceChildren();
  }
  function drawCombined(node,wire) {
    meshWidth = viewport.clientWidth;
    const slice = search ? searchSlice(search,enabled) : networkSlice(model,page,extra);
    byId('meshNav').classList.toggle('searching',!!search);
    neighbors.hidden = !search;
    if (search) showNeighbors(slice);
    paths.classList.toggle('searched',!!search);
    if (search?.story) {
      byId('atlasTitle').textContent=search.story.kind;
      byId('networkHelp').textContent='Tap a card to highlight its links and read the evidence. Drag to rearrange.';
    }
    else if (search) byId('networkHelp').textContent =
      'Tap a node to explore its evidence. Shared reports or posts alone do not establish who used a file.';
    const buttons = new Map();
    const total = Math.max(1,...[...model.layers.values()].map(list=>list.length));
    byId('prevSet').disabled = page===0;
    byId('nextSet').disabled = page>=total-1;
    byId('setNumber').textContent = 'Set '+(page+1)+' / '+total.toLocaleString();
    const active = record=>enabled.has(record.type);
    function inspect(key) {
      selectedKey = key;
      const data = slice.nodes.get(key);
      const recordsHere = data ? [...data.records].filter(active) : [];
      const nearby = data && !search ? [...model.incident.get(key)].filter(r=>active(r) && !slice.shown.has(r)) : [];
      const current = new Set(recordsHere);
      const direct=directLinks(key,recordsHere);
      for (const [id,button] of buttons) {
        button.classList.toggle('chosen',key===id);
        button.setAttribute('aria-pressed',String(id===key));
        button.classList.toggle('muted',current.size>0 && id!==key && !direct.has(id));
      }
      for (const {line,index} of links) {
        const lit = (index.a===key || index.b===key) && [...index.types].some(t=>enabled.has(t));
        line.classList.toggle('muted',current.size>0 && !lit);
        line.classList.toggle('lit',lit);
      }
      byId('selection').hidden = !current.size;
      if (!current.size) { selectedKey=''; return; }
      const info = byId('expanded');
      info.replaceChildren();
      item(info,'b',data.id ? display(data.id) : data.title);
      if (search && data.bucket) {
        neighbors.open = true;
        byId('within').value = data.bucket;
        byId('within').oninput();
        neighbors.scrollIntoView({block:'start'});
        byId('selection').hidden = true;
        return;
      }
      const fullRecords=search ? search.records : model.incident.get(key);
      const matches=data.id || data.kind==='Product' || data.kind==='CVE' ? null :
        directLinks(key,fullRecords ? [...fullRecords].filter(active) : recordsHere);
      if (matches?.size) item(info,'small',matches.size+' matching '+(matches.size===1?'entry':'entries')+' across the active filters');
      if (data.link && !data.id) {
        const link=item(info,'a','Open original source ↗');
        link.href=data.link;
        link.target='_blank';
        link.rel='noopener noreferrer';
      }
      if (data.id && direct.size) {
        const labels=[...direct.values()].filter(p=>!p.id && !p.bucket).map(p=>p.title);
        if (labels.length) item(info,'small','Listed with '+labels.slice(0,3).join(' · ')+(labels.length>3?' +'+(labels.length-3):''));
      }
      const limit=search?.story ? 1 : 5;
      for (const record of recordsHere.slice(0,limit)) {
        const badge = item(info,'span',layerInfo[record.type][0]+' · '+(data.kind==='Product'?search.story.metric:record.summary));
        badge.style.borderColor = layerInfo[record.type][1];
      }
      if (recordsHere.length>5 && !search?.story) item(info,'span',(recordsHere.length-5)+' more links in this view');
      const grow = byId('grow');
      if (search) {
        grow.hidden = data.key===search.root.key || !(data.id || topics.has(data.title));
        grow.textContent='Center here';
        grow.onclick=()=>followPart(data);
      } else {
        grow.hidden = !nearby.length || slice.nodes.size>=32;
        grow.textContent = 'Expand ('+Math.min(2,nearby.length)+')';
        grow.onclick = () => {
          extra.push(...nearby.slice(0,2));
          drawNetwork([],null,true);
        };
      }
      const reportMember=data.link && data.key!==search?.root.key && data.kind!=='CVE';
      byId('details').textContent=reportMember?'View report on globe →':matches?.size?'See matches ('+matches.size+')':data.kind==='Product'?'View on globe →':data.kind==='CVE'?'Check CISA catalog →':'View evidence →';
      byId('details').onclick = () => {
        if (reportMember) return followPart(search.root);
        if (matches?.size) return showMatches(data,matches);
        if (data.kind==='CVE' || data.kind==='Product') return followPart(data);
        if (data.id) return visit(data.id.key);
        if (data.kind==='Study' || data.kind==='Label') {
          if (topics.has(data.title)) return visit('',true,data.title);
        }
        visit(recordsHere[0].row.key);
      };
    }
    for (const [key,part] of slice.nodes) {
      const title = part.id ? display(part.id) : part.title;
      const text = part.id && title.length>20 ? title.replace(/^hxxps?:\/\//,'').slice(0,10)+'…'+title.slice(-6) : title;
      const type = part.id ? 'indicator' : part.kind==='Publisher' ? 'publisher' :
        part.kind==='Study' || part.kind==='Label' ? 'label' : 'related';
      const button = node(paths,type,text,part.kind,key);
      if (search?.root.key===key) {
        button.classList.add('searchRoot');
        button.querySelector('small').textContent='Selected · '+part.kind;
      }
      button.title = title;
      button.setAttribute('aria-label',part.kind+' · '+title);
      button.onpointermove = button.onpointerleave = button.onfocus = button.onblur = null;
      button.onclick = () => inspect(selectedKey===key ? '' : key);
      buttons.set(key,button);
    }
    const story=search?.story;
    if (story && !slice.grouped && story.rows.size<=4 && buttons.size) {
      const stacked=viewport.clientWidth<640;
      paths.classList.add('evidenceLanes');
      paths.classList.toggle('stacked',stacked);
      paths.style.setProperty('--columns',story.hubs.length+1);
      let entry=0;
      for (const [key,button] of buttons) {
        const hub=story.hubs.findIndex(h=>h.key===key);
        if (hub<0) {
          entry++;
          button.style.gridArea=stacked?(entry+1)+' / 1':entry+' / 2';
        } else {
          button.classList.add('sourceHub');
          if (hub) button.classList.add('farHub');
          button.style.gridArea=stacked?(hub?story.rows.size+2:1)+' / 1':
            '1 / '+(hub?3:1)+' / span '+story.rows.size;
          button.querySelector('small').textContent=story.hubs[hub].publisher || story.hubs[hub].kind;
        }
      }
    } else arrangeMesh(buttons,slice.lines);
    for (const edge of slice.lines.values()) wire(buttons.get(edge.a),buttons.get(edge.b),edge);
    refreshLayers = (toggled=false) => {
      for (const button of byId('layers').children)
        button.setAttribute('aria-pressed',String(enabled.has(button.dataset.layer)));
      byId('layerCount').textContent = enabled.size + ' of ' + graphModel().layers.size + ' on';
      byId('toggleLayers').textContent = enabled.size===graphModel().layers.size ? 'Hide all' : 'Show all';
      let count=0, visible=0;
      for (const [key,button] of buttons) {
        const show = [...slice.nodes.get(key).records].some(active);
        button.style.visibility = show ? '' : 'hidden';
        if (show) count++;
      }
      for (const {line,index} of links) {
        const types = [...index.types].filter(t=>enabled.has(t));
        line.style.visibility = types.length ? '' : 'hidden';
        if (types.length) {
          line.style.stroke = layerInfo[types[0]][1];
          line.style.strokeWidth = types.length>1 ? '4' : '2.5';
          visible++;
        }
      }
      byId('atlasCount').textContent = count+' nodes · '+visible+' links';
      paths.hidden = !count;
      if (count && toggled) {
        const bounds = viewport.getBoundingClientRect();
        const rects = [...buttons.values()].filter(b=>b.style.visibility!=='hidden').map(b=>b.getBoundingClientRect());
        if (!rects.some(r=>r.top>=bounds.top && r.bottom<=bounds.bottom && r.left>=bounds.left && r.right<=bounds.right)) {
          panY += bounds.top+16-rects[0].top;
          panX += (bounds.left+bounds.right-rects[0].left-rects[0].right)/2;
          paint();
        }
      }
      byId('emptyMesh').hidden = !!count;
      inspect(selectedKey);
      tracePaths();
    };
    refreshLayers();
    const root = search && buttons.get(search.root.key);
    if (root && zoom===1 && !panX && !panY && root.offsetTop+root.offsetHeight>viewport.clientHeight) {
      panY = viewport.clientHeight/2-root.offsetTop-root.offsetHeight/2;
      paint();
    }
  }
  function drawNetwork(rows, expansion = null,keep=false) {
    if (!expansion && !keep) {
      initialRows = rows;
      positions.clear();
      zoom = 1;
      panX = panY = 0;
      paint();
    }
    byId('selection').hidden = !expansion;
    if (!expansion) byId('details').onclick = null;
    paths.classList.remove('evidenceLanes','stacked');
    paths.replaceChildren();
    links = [];
    const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('aria-hidden','true');
    paths.append(svg);
    function lane(heading) {
      const column = item(paths,'div','');
      item(column,'small',heading);
      return item(column,'div','');
    }

    const sources = new Map(), labels = new Map();
    const nodes = new Map();
    function emphasize(node) {
      const routes = nodes.get(node);
      const overlaps = set=>!routes || [...set].some(i=>routes.has(i));
      for (const [other,set] of nodes) other.classList.toggle('muted',!overlaps(set));
      for (const {line,index} of links) {
        line.classList.toggle('muted',!!routes && !routes.has(index));
        line.classList.toggle('lit',!!routes && routes.has(index));
      }
    }
    function node(lane,type,title,caption,key=title) {
      const button = item(lane,'button','');
      button.className = type;
      button.dataset.key = type+':'+key;
      const pos = positions.get(button.dataset.key) || {x:0,y:0};
      place(button,pos.x,pos.y);
      nodes.set(button,new Set());
      item(button,'small',caption);
      item(button,'b',title);
      button.onpointermove = event => {
        if (event.pointerType==='mouse' && (event.movementX || event.movementY)) emphasize(button);
      };
      button.onpointerleave = () => emphasize(document.activeElement);
      button.onfocus = () => { if (button.matches(':focus-visible')) emphasize(button); };
      button.onblur = () => emphasize(null);
      return button;
    }
    function wire(from,to,index) {
      nodes.get(from).add(index);
      nodes.get(to).add(index);
      const line = document.createElementNS(svg.namespaceURI,'path');
      line.setAttribute('class',to.className);
      svg.append(line);
      links.push({from,to,index,line});
    }
    if (combined()) {
      drawCombined(node,wire);
      return;
    }
    const group = selectedGroup();
    if (group) {
      lastSize = routeSize();
      offset -= offset%lastSize;
      const end = Math.min(offset+lastSize,edges.length);
      const range = end===offset+1 ? String(end) : (offset+1)+'–'+end;
      byId('routePage').textContent = range+' of '+edges.length.toLocaleString();
      routeJump.max = Math.ceil(edges.length/lastSize);
      routeJump.value = 1+offset/lastSize;
      routeJump.hidden = edges.length<=lastSize*5;
      byId('routePrev').disabled = offset===0;
      byId('routeNext').disabled = end===edges.length;
      byId('routeNav').hidden = edges.length<=lastSize;
      byId('atlasCount').textContent = group.route;
      for (let i=offset;i<end;i++) {
        const row = edges[i].row;
        const route = item(paths,'section','');
        route.className = 'routeRow';
        route.setAttribute('aria-label','Connection '+(i+1));
        let previous;
        for (const part of connectionPath(group.type,row,group.evidence.get(row.key))) {
          const full = part.title || display(part.id);
          const short = !part.title && full.length>30 ? full.slice(0,14)+'…'+full.slice(-9) : full;
          const button = node(route,part.type,short,part.caption,i+'-'+route.childElementCount);
          if (part.tint) button.classList.add('step-'+part.tint);
          button.title = full;
          button.setAttribute('aria-label',part.caption+' · '+full+' · See evidence');
          button.onclick = () => visit(part.id.key);
          if (previous) wire(previous,button,i);
          previous = button;
        }
      }
      tracePaths();
      return;
    }
    const left = lane('Publishers'), middle = lane('Indicators'), right = lane('Reports & labels');
    function expand(button,id,topic) {
      const title = topic || display(id);
      const tag = topic || lookup(id).flatMap(topicsFor)[0]?.name;
      const direct = id ? graphEdges(id,lookup(id),hosts).filter(e=>e.row) : [];
      const batchSize = viewport.clientWidth<420 ? 2 : 3;
      const added = tag && !direct.length ?
        expandReport(rows,topics.get(tag).rows.values(),lookup,batchSize) : [];
      const next = [...rows];
      const anchor = rows.findIndex(r=>id ? r.id.key===id.key : r.labels.some(t=>t.name===topic));
      next.splice(anchor+1,0,...added);
      const count = direct.length ? Math.min(direct.length,batchSize) : added.length;
      const message = direct.length ? 'Showing '+count+' of '+direct.length+' host or post links' :
        added.length ? '+'+count+' other entries in '+tag :
        rows.length>=12 ? 'Network limit reached. Reset or view all evidence.' : 'All available connections shown';
      byId('expanded').textContent = title+' · '+message;
      byId('details').onclick = () => topic ? visit('',true,topic) : visit(id.key);
      drawNetwork(next,{key:button.dataset.key,id,related:direct.slice(0,batchSize)});
    }
    for (const {index,id,sources:publishers,labels:tags} of rows) {
      const full = display(id);
      const compact = viewport.clientWidth<420;
      const short = full.length>24 ? full.slice(0,compact?5:8)+'…'+full.slice(compact?-4:-7) : full;
      const button = node(middle,'indicator',short,id.kind,id.key);
      button.title = full;
      button.setAttribute('aria-label',id.kind+' '+full+' · '+publishers.join(', '));
      item(button,'span',publishers.join(' · '));
      button.onclick = () => expand(button,id);
      if (expansion?.id?.key===id.key) {
        for (const edge of expansion.related) {
          const title = display(edge.row);
          const peer = node(right,'related',title.length>24 ? title.slice(0,9)+'…'+title.slice(-7) : title,edge.label,edge.type+edge.row.key);
          peer.title = title;
          peer.onclick = () => visit(edge.row.key);
          wire(button,peer,index);
        }
      }
      for (const publisher of publishers) {
        if (!sources.has(publisher)) {
          const source = node(left,'publisher',publisher,'Listed by');
          source.onclick = () => { source.focus(); emphasize(source); };
          sources.set(publisher,source);
        }
        wire(sources.get(publisher),button,index);
      }
      for (const tag of tags) {
        if (!labels.has(tag.name)) {
          const ransom = tag.kind==='Ransomware research';
          const title = ransom ? tag.name.split(' · ')[0] : tag.name;
          const target = node(right,ransom?'ransom':'label',title,ransom?'Ransomware study':tag.kind,tag.name);
          target.title = tag.name;
          target.onclick = () => expand(target,null,tag.name);
          labels.set(tag.name,target);
        }
        wire(button,labels.get(tag.name),index);
      }
    }
    byId('atlasCount').textContent = rows.length+' indicators · '+labels.size+' reports or labels';
    if (expansion) {
      const chosen = [...nodes.keys()].find(n=>n.dataset.key===expansion.key);
      chosen.classList.add('chosen');
      chosen.focus({preventScroll:true});
      // Keep labels readable on phones. Fit remains available for a full overview.
      fit(0.92);
      const rect = chosen.getBoundingClientRect(), frame = viewport.getBoundingClientRect();
      if (rect.top<frame.top || rect.bottom>frame.bottom) {
        panY += frame.top+(frame.height-rect.height)/2-rect.top;
        paint();
      }
    }
    tracePaths();
  }
  function wires() {
    const svg = canvas.querySelector('svg');
    if (!svg || !canvas.clientWidth) return;
    svg.replaceChildren();
    const origin = canvas.querySelector('.origin');
    const stacked = canvas.clientWidth < 560;
    const x = stacked ? origin.offsetLeft : origin.offsetLeft+origin.offsetWidth;
    const y = origin.offsetTop+origin.offsetHeight/2;
    for (const node of canvas.querySelectorAll('.branch')) {
      const endX = node.offsetLeft, endY = node.offsetTop+node.offsetHeight/2;
      const mid = (x+endX)/2;
      const path = document.createElementNS(svg.namespaceURI,'path');
      path.setAttribute('d',stacked ?
        'M '+x+' '+y+' H 26 Q 14 '+y+' 14 '+(y+12)+' V '+(endY-12)+' Q 14 '+endY+' 26 '+endY+' H '+endX :
        'M '+x+' '+y+' C '+mid+' '+y+' '+mid+' '+endY+' '+endX+' '+endY);
      path.setAttribute('class',node.dataset.type);
      svg.appendChild(path);
    }
  }
  new ResizeObserver(wires).observe(canvas);
  function drawMap() {
    const shown = filter==='all' ? edges : edges.filter(e=>e.type===filter);
    const back = byId('mapBack');
    back.disabled = !trail.length;
    byId('mapExample').hidden = combined() || !examples.length || featured>=0 || !!selectedGroup();
    byId('mapExample').textContent = center ? 'Another example' : 'Explore an example';
    for (const btn of map.querySelectorAll('[data-mode]')) {
      const mode = btn.dataset.mode;
      btn.disabled = !edges.some(e=>mode==='all'||e.type===mode);
      btn.setAttribute('aria-pressed',String(filter===mode));
    }
    byId('mapFilters').hidden = !edges.length || !!activeTopic;
    canvas.replaceChildren();
    canvas.hidden = !shown.length;
    pager.hidden = shown.length <= limit;
    byId('mapHint').textContent = !center ? 'Search above or explore a connection from the loaded reports.' :
      !shown.length ? 'No connections in the loaded reports.' :
      activeTopic ? topics.get(activeTopic).note :
      edges.some(e=>e.type==='topic') ? 'Follow a report or label to see other entries. A link alone cannot identify who used a file.' :
      'Choose a branch to follow it. A shared post does not prove file delivery or common ownership.';
    const rows = featured>=0 && overview ? networkRows(picks,featured,lookup) : [];
    byId('pickLabel').textContent = featured<0 ? 'Highlights' : 'Featured connection '+(featured+1)+' of '+highlightCount();
    const group = selectedGroup();
    const mesh = combined();
    const wide = mesh || !!group || (rows.length>1 && rows[0].labels.length>0);
    paths.classList.toggle('routesView',!!group);
    paths.classList.toggle('mesh',mesh);
    paths.hidden = false;
    byId('emptyMesh').hidden = true;
    byId('layerBox').hidden = !mesh;
    byId('grow').hidden = true;
    byId('combined').hidden = mesh || !model;
    map.classList.toggle('combined',mesh);
    byId('routeNav').hidden = true;
    byId('atlasTitle').textContent = mesh ? 'Combined network' : group?.name || 'Connection network';
    byId('details').textContent='View evidence →';
    byId('networkHelp').textContent = group ? group.note+' Tap a node to see evidence.' : networkHelp;
    if (mesh) byId('networkHelp').textContent = 'One example per type in each set. Tap a node to see matching evidence or expand nearby links. Shared reporting alone cannot identify an operator.';
    byId('network').classList.toggle('filtered',!!group);
    byId('shortcuts').hidden = mesh || !wide || !!group || !correlations.length;
    connectionType.options[0].textContent = mesh ? 'All types together' : group || wide ? 'Featured network' : 'Choose a connection…';
    byId('spotlight').hidden = mesh || !!group || !picks.length;
    modeButton.hidden = picks.filter(p=>p.hasTopic).length<2;
    modeButton.textContent = group || mesh ? 'Featured network' : wide ? 'Focus view' : 'Network';
    atlas.hidden = !wide;
    byId('mapHint').hidden = wide;
    result.hidden = wide;
    byId('routes').hidden = wide || !byId('routes').childElementCount;
    if (wide) {
      canvas.hidden = pager.hidden = byId('mapFilters').hidden = true;
      drawNetwork(rows);
      return;
    }
    if (!shown.length) return;
    const svg = document.createElementNS('http://www.w3.org/2000/svg','svg');
    svg.setAttribute('aria-hidden','true');
    canvas.append(svg);
    const origin = item(canvas,'div','');
    origin.className = 'origin';
    origin.dataset.kind = center.kind;
    item(origin,'small',center.kind+' · Selected');
    item(origin,'code',display(center));
    item(origin,'span',edges.length+' connection'+(edges.length===1?'':'s'));
    const column = item(canvas,'div','');
    column.className = 'branches';
    for (const edge of shown.slice(offset,offset+limit)) {
      const node = item(column,'button','');
      node.className = 'branch';
      node.dataset.type = edge.type;
      if (edge.row) node.dataset.kind = edge.row.kind;
      const title = edge.row ? display(edge.row) : edge.name;
      item(node,'small',edge.label + (edge.row ? ' · '+edge.row.kind : ''));
      item(node,'code',title);
      node.title = title;
      node.onclick = () => {
        if (edge.row) return visit(edge.row.key);
        if (edge.type === 'topic') return visit('',true,edge.name);
        const card = result.querySelectorAll('article')[edge.index];
        card.tabIndex = -1;
        card.focus();
        card.scrollIntoView({block:'center'});
      };
    }
    byId('pageLabel').textContent = (offset+1)+'–'+Math.min(offset+limit,shown.length)+' of '+shown.length;
    byId('earlier').disabled = !offset;
    byId('later').disabled = offset+limit >= shown.length;
    wires();
  }
  for (const btn of map.querySelectorAll('[data-mode]')) btn.onclick = () => {
    filter = btn.dataset.mode;
    offset = 0;
    drawMap();
  };
  byId('earlier').onclick = () => { offset -= limit; drawMap(); };
  byId('later').onclick = () => { offset += limit; drawMap(); };


  function connections(parent, rows, label) {
    if (!rows.length) return;
    const panel = item(parent,'details','');
    panel.className = 'connections';
    item(panel,'summary',label + ' · ' + rows.length);
    item(panel,'p', 'Select a value to check it locally. Shared reporting alone does not prove a file came from a URL.');
    const draw = () => {
      for (const row of rows.splice(0,6)) {
        const other = new Set(lookup(row).map(hit=>hit.publisher));
        const safe = row.key.replace(/^http/,'hxxp').replaceAll('.','[.]');
        const button = item(panel,'button','');
        item(button,'small',row.kind+' · '+other.size+' source'+(other.size===1?'':'s'));
        item(button,'span',safe);
        button.onclick = () => {
          visit(row.key);
        };
      }
      if (rows.length) {
        const more = item(panel,'button','Show more');
        more.onclick = () => { more.remove(); draw(); };
      }
    };
    draw();
  }
  const item = (parent, tag, value) => {
    const node = document.createElement(tag);
    node.textContent = value;
    parent.append(node);
    return node;
  };
  function showEvidence(id) {
    const panel = byId('routes');
    const linked = new Set();
    const hostNotes = [];
    for (const group of correlations) {
      const proof = group.evidence.get(id.key);
      if (!proof) {
        if (id.host && ['reused','listed'].includes(group.type) && group.rows.has(id.host.key)) {
          hostNotes.push(group.evidence.get(id.host.key).summary);
        }
        continue;
      }
      if (group.name==='Files mentioned with URLs or IPs' && linked.has(proof.path[0].key)) continue;
      panel.hidden = false;
      const line = item(panel,'div','');
      const label = item(line,'button',group.name);
      label.onclick = () => visit('',true,group.name);
      item(line,'span',proof.summary);
      if (proof.post) {
        line.className = 'proofChain';
        const post = item(line,'a','File and URL mentioned together ↗');
        post.href = proof.post;
        post.target = '_blank';
        post.rel = 'noopener noreferrer';
      }
      if (proof.days) {
        const dates = item(line,'div','');
        dates.className = 'mentions';
        for (const day of proof.days) {
          const t = item(dates,'time',new Date(day+'T00:00:00Z').toLocaleDateString('en-US',
            {month:'short',day:'numeric',timeZone:'UTC'}));
          t.dateTime = day;
        }
      }
      for (const row of proof.path) {
        if (linked.has(row.key)) continue;
        linked.add(row.key);
        const next = item(line,'button',row.kind+' · '+display(row));
        next.title = display(row);
        next.onclick = () => visit(row.key);
      }
      if (proof.post) item(line,'small','The post does not confirm that this URL delivered the file.');
    }
    if (hostNotes.length) {
      const line = item(panel,'div','');
      const host = item(line,'button','Host only · '+display(id.host));
      host.onclick = () => visit(id.host.key);
      item(line,'span',hostNotes.join(' · '));
    }
  }
  function render(topic = '',pick = -1) {
    byId('routes').replaceChildren();
    byId('routes').hidden = true;
    featured = pick;
    map.classList.toggle('featured',pick>=0);
    const controls = [byId('mapHint'),byId('mapFilters')];
    if (pick>=0) pager.after(...controls);
    else canvas.before(...controls);
    byId('spotlight').hidden = !picks.length;
    const featuredProof = correlations.find(g=>g.name==='Shared across studies')?.evidence.get(picks[pick]?.key);
    byId('pickReason').textContent = featuredProof ? 'Same entry in '+featuredProof.summary : picks[pick]?.reason || '';
    byId('nextPick').hidden = picks.length===1 && pick===0;
    byId('nextPick').textContent = pick<0 ? 'Show highlights →' : 'Next highlight →';
    activeTopic = topic;
    picker.value = selectedGroup() ? '' : topic;
    connectionType.value = selectedGroup() ? topic : '';
    result.replaceChildren();
    center = null;
    edges = [];
    filter = 'all';
    offset = 0;
    if (combined()) return drawMap();
    if (topic) {
      const {kind,rows,link,study,evidence} = topics.get(topic);
      center = {kind,key:topic};
      edges = [...rows.values()].map(row=>({type:'topic',row,label:evidence ? evidence.get(row.key).summary : study ? 'Listed in study' : research.has(topic) ? 'In this report' : 'Tagged entry'}));
      if (link) {
        const source = item(result,'a',study ? 'See the original research file ↗' : kind==='Ransomware research' ? 'Read the ESET study ↗' : 'View the publisher’s list ↗');
        source.href = link;
        source.target = '_blank';
        source.rel = 'noopener noreferrer';
      }
      return drawMap();
    }
    const selected = picks[pick]?.key || input.value.trim();
    if (!selected) return drawMap();
    const id = identify(selected);
    if (!id) {
      drawMap();
      item(result,'p','Enter one IPv4 address, IP with port, domain, HTTP or HTTPS URL, or 64-character SHA-256 hash.');
      return;
    }
    const direct = lookup(id);
    center = id;
    showEvidence(id);
    const related = id.host ? lookup(id.host) : [];
    edges = graphEdges(id,direct,hosts,related.length > 0);
    if (pick>=0) {
      // Keep the research and label branches visible even on the first mobile page.
      const order = e => e.label==='Ransomware research' ? 0 : e.type==='topic' ? 1 : 2;
      edges.sort((a,b)=>order(a)-order(b));
    }
    drawMap();
    item(result,'small',id.kind + ' · ' + (failed.length ? 'Partial coverage' : 'Selected reports'));
    item(result,'h2',direct.length ? 'Exact match' : related.length ? 'Host match only' : hosts.has(id.key) ? 'Host of reported URLs only' : 'No match in the loaded reports');
    if (direct.length) {
      const publishers = new Set(direct.map(hit=>hit.publisher));
      item(result,'p',[...publishers].join(' · ') + (publishers.size > 1 ? ' · Sources may share data.' : ''));
    }
    if (hosts.has(id.key)) connections(result,[...hosts.get(id.key).values()],'Reported URLs with this exact host');
    if (related.length) item(result,'p','A host listing alone does not identify this particular URL.');
    for (const hit of [...direct, ...related]) {
      const card = item(result,'article','');
      item(card,'small',(hit.kind === id.kind ? 'Exact' : 'Host only') + ' · ' + hit.publisher);
      item(card,'h3',hit.title);
      item(card,'p',hit.label + (hit.date ? ' · ' + hit.date : hit.stamp ? ' · Feed snapshot ' + hit.stamp : ''));
      if (hit.topics?.length) item(card,'p','Community tags · '+hit.topics.join(' · '));
      if (hit.members) connections(card,[...hit.members.values()].filter(r=>r.key!==hit.key),'In the same post');
      const link = item(card,'a',hit.members ? 'Original post ↗' : 'Source report ↗');
      link.href = hit.link;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
    }
    item(result,'p','A historical listing cannot confirm an infection. A missing match does not mean the item is safe.');
  }
  async function fetchReport([title,path,digest]) {
    const response = await fetch('https://raw.githubusercontent.com/' + path, {
      credentials:'omit', redirect:'error', cache:'no-store', referrerPolicy:'no-referrer',
      signal:AbortSignal.timeout(20000)
    });
    if (!response.ok) throw Error();
    const data = await response.arrayBuffer();
    const hash = new Uint8Array(await crypto.subtle.digest('SHA-256',data));
    if (Array.from(hash, x => x.toString(16).padStart(2,'0')).join('') !== digest) throw Error();
    const hashes = path.startsWith('eset/');
    const publisher = hashes ? 'ESET' : 'Infoblox';
    const link = 'https://github.com/' + path.replace(/^([^/]+\/[^/]+)\//,'$1/blob/');
    const rows=parseReport(new TextDecoder().decode(data), hashes);
    // Preserve the identity of every verified file, including unlabeled
    // studies. A source title describes a report, never an inferred actor.
    const study=hashes && research.has(title) ? null :
      {name:publisher+' · '+title,kind:'Research files',link};
    addRows(rows, {title,publisher,link,study});
    healthRow(publisher+' · '+title,'Verified file',rows.length.toLocaleString()+' entries');
  }
  async function fetchRolling(source) {
    const ip = source === 'scanner';
    const output = byId(source);
    try {
      async function read(name) {
        const response = await fetch('https://raw.githubusercontent.com/' + window.rolling[name], {
          credentials:'omit', redirect:'error', referrerPolicy:'no-referrer', cache:'no-store',
          signal:AbortSignal.timeout(20000)
        });
        if (!response.ok) throw Error();
        const text = await response.text();
        if (text.length > 8000000) throw Error();
        return text;
      }
      const text = await read(source);
      if (source === 'domains' || source === 'hashes') {
        const domains = source === 'domains';
        const meta = JSON.parse(await read(domains ? 'domainStats' : 'hashStats'));
        const {keys,date} = bulkKeys(source,text,meta);
        const hit = domains ?
          {publisher:'PhishDestroy', title:'Primary domain list', label:'Suspected phishing domain',
            link:'https://github.com/phishdestroy/destroylist'} :
          {publisher:'emth361h', title:'Honeypot file list', label:'File observed by a honeypot. Malware status unknown.',
            link:'https://github.com/emth361h/honeypot-iocs'};
        lists.push({keys,kind:domains?'Domain':'SHA-256',hit:{...hit,stamp:date}});
        output.textContent = keys.size.toLocaleString() + (domains?' domains':' hashes') + ' · Snapshot ' + date;
        return;
      }
      if (source === 'tweetfeed') {
        const {rows,latest} = communityRows(text);
        addRows(rows,{});
        output.textContent = rows.length.toLocaleString() + ' mentions · Latest post ' + new Date(latest).toISOString().slice(0,10);
        return;
      }
      const {rows, stamp} = parseRolling(source,text);
      addRows(rows, {stamp, title:ip ? 'Scanner List' : 'Phishing watch',
        publisher:ip ? 'Zen Morro' : 'Phishunt',
        link:ip ? 'https://github.com/zenmorro/Scanner-List' : 'https://phishunt.io/tos/'});
      output.textContent = rows.length.toLocaleString() + (ip ? ' IPv4 addresses · Updated ' : ' URLs · Latest report ') + stamp;
    } catch {
      output.dataset.error = 'true';
      output.textContent = 'Unavailable, invalid or older than 48 hours. Excluded from results.';
      throw Error();
    }
  }
  function addRows(rows, source) {
    for (const row of rows) {
      if (!records.has(row.key)) {
        records.set(row.key,[]);
        counts.set(row.kind,(counts.get(row.kind) || 0)+1);
      }
      if (row.host) {
        if (!hosts.has(row.host.key)) hosts.set(row.host.key,new Map());
        hosts.get(row.host.key).set(row.key,row);
      }
      records.get(row.key).push({...row,...source});
    }
  }
  function showHighlights() {
    const summary = byId('connections');
    const cards = item(summary,'div','');
    cards.className = 'signals';
    for (const group of correlations) {
      const button = item(cards,'button','');
      item(button,'small',group.route);
      item(button,'strong',group.rows.size.toLocaleString());
      item(button,'span',group.name);
      button.onclick = () => visit('',true,group.name);
    }
    const findings = highlights(records,hosts,topics.get('Shared across studies')?.rows,lookup);
    if (!findings.length) {
      item(summary,'p','No shared entries found. Try a lookup or browse a study below.');
      return;
    }
    const heading = item(summary,'h3','Explore connections');
    heading.className = 'findLabel';
    const filters = item(summary,'div','');
    filters.className = 'breakdown';
    filters.setAttribute('role','group');
    filters.setAttribute('aria-label','Filter findings by indicator type');
    const bar = item(summary,'div','');
    bar.className = 'splitBar';
    bar.setAttribute('aria-hidden','true');
    const list = item(summary,'div','');
    list.className = 'findings';
    const more = item(summary,'button','Show more');
    more.className = 'moreFinds';
    let end = 0, selection = findings;
    function filter(kind, rows, color) {
      if (!rows.length) return;
      const button = item(filters,'button',kind+' · '+rows.length.toLocaleString());
      button.setAttribute('aria-pressed',String(rows===findings));
      if (color) {
        button.style.setProperty('--dot',color);
        const segment = item(bar,'span','');
        segment.style.flexGrow = rows.length;
        segment.style.background = color;
      }
      button.onclick = () => {
        for (const child of filters.children) child.setAttribute('aria-pressed',String(button===child));
        selection = rows;
        end = 0;
        list.replaceChildren();
        next();
      };
    }
    filter('All',findings);
    for (const [kind,color] of Object.entries({Domain:'#8cead4',URL:'#84c6ff',IPv4:'#ffbf86','SHA-256':'#d4afff'}))
      filter(kind,findings.filter(f=>f.row.kind===kind),color);
    function next() {
      heading.textContent = selection[0].date ? 'Latest reported connections' : 'Connections to explore';
      const batch = selection.slice(end,end+3);
      for (const {row,date,text} of batch) {
        const button = item(list,'button','');
        item(button,'small',row.kind);
        const body = item(button,'span','');
        item(body,'code',display(row));
        item(body,'span',text);
        item(button,'time',date ? new Date(date+'T00:00:00Z').toLocaleDateString('en-US',
          {timeZone:'UTC',month:'short',day:'numeric',year:'numeric'}) : 'Undated');
        button.onclick = () => visit(row.key);
      }
      if (end) list.children[end].focus();
      end += batch.length;
      more.hidden = end>=selection.length;
    }
    more.onclick = next;
    next();
    item(summary,'p','Dates show the newest dated report for each entry. Shared mentions alone don’t prove a download or infection.');
  }
  byId('jumpFinds').onclick = () => { byId('more').tabIndex=-1; byId('more').focus(); byId('more').scrollIntoView(); };
  byId('jump').onclick = () => {
    if (combined() && search?.story) byId('newSearch').click();
    const target = combined() ? graphQuery : input;
    target.focus({preventScroll:true});
    target.scrollIntoView({block:'center'});
  };
  byId('restart').onclick = () => {
    history.replaceState(history.state,'','#edit-sources');
    location.reload();
  };
  const home = byId('homeReports');
  if (home) {
    byId('closeReports').onclick = () => {
      home.hidden = true;
      byId('startExplorer').focus({preventScroll:true});
      document.querySelector('.hero').scrollIntoView({block:'start'});
    };
    for (const link of [byId('startExplorer'),byId('startGlobe')]) {
      link.onclick = event => {
        if (event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        home.hidden = false;
        if (link===byId('startExplorer') && restored && !started) {
          loadButton.click();
          home.scrollIntoView({block:'start'});
          return;
        }
        const target = !byId('reportGlobe').hidden ? byId('orbitName') :
          !byId('search').hidden ? byId('findTitle') : loadButton;
        target.focus({preventScroll:true});
        home.scrollIntoView({block:'start'});
      };
    }
  }
  let globe;
  const advisoryList=advisoryTopics();
  const trace=document.querySelector('.tracePreview');
  if (trace) {
    const byFlaw=new Map();
    for (const topic of advisoryList) for (const id of topic.rows.keys()) {
      if (!byFlaw.has(id)) byFlaw.set(id,new Set());
      byFlaw.get(id).add(topic.name);
    }
    const shared=[...byFlaw].filter(([,names])=>names.size>1);
    if (shared.length) {
      const route=trace.querySelector('a'), next=trace.querySelector('button');
      let cursor=0;
      const showTrace=()=>{
        const [id,names]=shared[cursor];
        const [first,last]=[...names];
        route.firstElementChild.textContent=first;
        route.lastElementChild.textContent=last;
        route.querySelector('b').textContent=id;
        route.setAttribute('aria-label','See reports for '+first+' and '+last+' citing '+id+' on the globe');
        route.href='ioc.html#cve-links?'+new URLSearchParams({id,report:first});
        route.onclick=e=>{
          if (e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
          e.preventDefault();
          openAdvisories(id,first);
        };
      };
      next.hidden=shared.length<2;
      next.onclick=()=>{
        cursor=(cursor+1)%shared.length;
        showTrace();
        if (!matchMedia('(prefers-reduced-motion: reduce)').matches)
          route.animate([{opacity:.4,transform:'translateY(5px)'},{opacity:1,transform:'none'}],{duration:270,easing:'ease-out'});
      };
      showTrace();
      trace.hidden=false;
    }
  }
  const newCount=advisoryList.reduce((n,t)=>n+t.fresh.size,0);
  if (newCount) {
    byId('startAdvisories').textContent='View '+newCount+' new CVE links →';
    if (home) {
      const feature=byId('featuredPair');
      if (feature) {
        const items=advisoryList.filter(t=>t.fresh.size);
        const wrap=feature.parentElement, next=wrap.querySelector('button');
        let position=0;
        const showPair=()=>{
          const topic=items[position];
          const key=[...topic.fresh].sort((a,b)=>topic.rows.get(b).added.localeCompare(topic.rows.get(a).added))[0];
          feature.href='ioc.html#cve-links?'+new URLSearchParams({id:key,report:topic.name});
          feature.querySelector('b').textContent=topic.name+'  →  '+key;
          feature.onclick=event=>{
            if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            openAdvisories(key,topic.name);
          };
        };
        showPair();
        wrap.hidden=false;
        next.hidden=items.length<2;
        next.onclick=()=>{
          position=(position+1)%items.length;
          showPair();
          if (!matchMedia('(prefers-reduced-motion: reduce)').matches)
            feature.querySelector('b').animate([{opacity:.25,transform:'translateX(8px)'},{opacity:1,transform:'none'}],{duration:260,easing:'ease-out'});
        };
      }
      const link=byId('startGlobe');
      link.textContent=newCount+' new links · 7 days →';
      link.href='ioc.html#cve-links';
      link.onclick=event=>{
        if (event.ctrlKey || event.metaKey || event.shiftKey) return;
        event.preventDefault();
        openAdvisories();
      };
    }
    byId('orbitCves').textContent='CVE links · '+newCount+' new';
    byId('advisoryNote').textContent='Gold lines show links added to SwiftIOC in the last 7 days. The activity may be older.';
  }
  function showGlobe() {
    const indicators=globeTopics(topics);
    if (globe) {
      globe.load(indicators);
      return true;
    }
    const advisories=advisoryList;
    const locate=locationReader(), mapButton=byId('orbitGeo');
    let mapped=locationReports(indicators,records), geo=false, pageToken=0;
    mapButton.hidden=!mapped.length;
    mapButton.onclick=()=>{
      mode(false,false,true);
      if (overview) world.autoplay();
    };
    let options, cves=false, discovering=false, lastReport=0, lastOffset=0, lastFind=0;
    let overview=false,batchSize=5,batchIndex=0;
    let stops=[],stopIndex=0,loadingMap=false;
    // Retain resolved addresses in this tab so loops never refetch successful lookups.
    const estimates=new Map();
    const shared=new Set();
    const panel = byId('reportGlobe'), sphere = byId('sphere'), menu = byId('orbitPick');
    const nodes = byId('satellites');
    const ordered = new Map(), fileReports = new Set();
    function reportRows(topic) {
      if (!ordered.has(topic)) {
        const priority=r=>topic.fresh?.has(r.key)?4:r.reference?3:Number(shared.has(r.key));
        const items=[...topic.rows.values()].sort((a,b)=>priority(b)-priority(a));
        if (items.every(row=>row.kind==='SHA-256')) fileReports.add(topic);
        ordered.set(topic,items);
      }
      return ordered.get(topic);
    }
    const short = row => {
      const value = display(row);
      return value.length>15 ? value.slice(0,6)+'…'+value.slice(-5) : value;
    };
    if (typeof createWorld!=='function') return false;
    function preview(node) {
      const group=node.hub?node:node.group;
      const topic=options[group.storyIndex ?? group.index];
      const title=node.hub?(group.part?nodeTitle(group.part):topic.name):display(node.row);
      if (geo) return [title,node.hub?'Report · '+topic.kind:node.row.place.label+' · '+topic.name];
      const context=node.row?.reason || topic.metric || topic.source || topic.kind;
      const report=group.part?nodeTitle(group.part):topic.name;
      const detail=node.hub && report!==topic.name?topic.name+' · '+context:context;
      return [title,node.hub?detail:(topic.hubs?.length>1?topic.name:report)+' · '+context];
    }
    function advance() {
      if (overview) {
        if (loadingMap) return;
        if (stopIndex+1<stops.length) highlight(stopIndex+1);
        else if (mapped.length<=batchSize) highlight(0);
        else showOverview(batchIndex+1,true);
        return;
      }
      change(current+1,0,false,false);
      if (sphere.animate && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
        for (const section of [byId('tourCaption'),panel.querySelector('.orbitHeading'),byId('finding'),nodes]) {
          section.animate([{opacity:.2,transform:'translateY(5px)'},{opacity:1,transform:'none'}],
            {duration:380,easing:'ease-out'});
        }
      }
    }
    const world = createWorld(sphere,node=>select(node),{preview,advance,
      touring:()=>overview || (discovering && options.length>1),
      mapTour:()=>overview,waiting:()=>overview && loadingMap,
      resume:()=>{ if (overview && !loadingMap) highlight(stopIndex); },
      minus:byId('worldMinus'),plus:byId('worldPlus'),
      reset:byId('worldReset'),scale:byId('worldScale')});
    if (!world) return false;
    let current = 0, rows, offset;

    function openGraph(query) {
      if (!combined()) render('@combined');
      runSearch(query);
      byId('mapTitle').focus({preventScroll:true});
    }
    let groups, selection=null;
    const card=byId('orbitCard'), summary=byId('worldSummary');
    function peerButtons(evidence,linked,topic,key) {
      if (linked.length>1) {
        const shown=groups.filter(g=>g.members.has(key)).length;
        item(evidence,'small',shown+' of '+linked.length+' reports highlighted · Choose a name to switch reports.');
        const peers=item(evidence,'div','');
        peers.className='reportPeers';
        for (const peer of linked) {
          const button=item(peers,'button',peer.name);
          button.setAttribute('aria-pressed',String(peer===topic));
          button.onclick=()=>{
            if (peer===topic) return;
            world.pause();
            const position=reportRows(peer).findIndex(r=>r.key===key);
            change(options.indexOf(peer),Math.floor(position/4)*4,false);
            select({row:peer.rows.get(key),group:groups[0]});
            const selected=evidence.querySelector('[aria-pressed=true]');
            selected?.focus({preventScroll:true});
            selected?.scrollIntoView({block:'nearest'});
          };
        }
      }
    }
    function evidenceCard(node,topic) {
      const key=node.row?.key;
      const linked=node.hub ? [topic] : [topic,...options.filter(t=>t!==topic && t.rows.has(key))];
      byId('orbitType').textContent=node.hub ? topic.kind : linked.length+(linked.length===1?' cited advisory':' cited advisories');
      byId('orbitValue').textContent=node.hub ? topic.name : key;
      const evidence=byId('orbitEvidence');
      evidence.replaceChildren();
      peerButtons(evidence,linked,topic,key);
      for (const report of linked) {
        const row=node.hub ? report.rows.values().next().value : report.rows.get(key);
        const block=item(evidence,'div','');
        if (linked.length>1) item(block,'b',report.name);
        if (!node.hub && row.added) item(block,'small','Added to SwiftIOC '+row.added);
        if (report.archiveYear) item(block,'small','Historical advisory · First issued '+report.archiveYear);
        item(block,'span',report.evidence);
        const primary={source:report.source,link:node.hub?report.url:row.link};
        for (const citation of [primary,...(node.hub?[]:row.also || [])]) {
          const link=item(block,'a',report.name+' · '+citation.source+' ↗');
          link.href=citation.link;
          link.target='_blank';
          link.rel='noopener noreferrer';
        }
      }
      if (linked.length>1) item(evidence,'small','These sources cite the same flaw. This does not establish a link between groups.');
      const check=byId('orbitCheck');
      check.hidden=node.hub;
      check.dataset.id=key || '';
    }
    function showCluster(cluster,inspecting) {
      world(groups,cluster);
      world.expand(cluster,inspecting);
      byId('orbitOpen').hidden=true;
      byId('orbitType').textContent=cluster.members.length+' nearby IPs · '+cluster.hubs.length+
        (cluster.hubs.length===1?' report':' reports');
      const places=[...new Set(cluster.members.map(m=>m.row.place.label))];
      byId('orbitValue').textContent=places.slice(0,2).join(' · ')+(places.length>2?' +'+(places.length-2):'');
      byId('orbitEvidence').textContent='Choose an IP to see its links. Nearby addresses may be unrelated.';
      const list=byId('clusterList');
      list.replaceChildren();
      list.hidden=false;
      list.scrollTop=0;
      for (const member of cluster.members) {
        const row=member.row;
        const matches=cluster.hubs.filter(h=>h.mapRows.some(r=>r.key===row.key));
        const button=item(list,'button','');
        item(button,'code',display(row));
        item(button,'small',row.place.label);
        for (const h of matches) {
          const topic=options[h.index];
          const names=topic.members instanceof Map?[...topic.members]
            .filter(([,kind])=>kind==='Malware' || kind==='Reported actor').map(([name])=>name):[];
          const report=item(button,'span',[topic.name,...names].join(' · '));
          report.style.setProperty('--report',h.color);
        }
        button.onclick=()=>{
          select(member);
          world.center(row.place);
          byId('orbitOpen').focus({preventScroll:true});
        };
      }
    }
    function select(node,recenter=false,inspecting=false) {
      byId('clusterList').hidden=true;
      selection=node;
      if (!home && location.hash.startsWith('#cve-links?') && (!cves || !node?.row))
        history.replaceState(history.state,'',cves?'#cve-links':location.pathname+location.search);
      if (overview) {
        for (const button of byId('geoContext').querySelectorAll('.spotlight')) button.classList.remove('spotlight');
        byId('tourCaption').hidden=true;
        trace.disabled=true;
        byId('mapStep').textContent='Highlights';
      }
      if (!node) world(groups,null,recenter);
      card.hidden=!node;
      summary.hidden=!!node;
      byId('orbitOpen').hidden=cves;
      byId('orbitCheck').hidden=true;
      if (node?.cluster) showCluster(node,inspecting);
      else if (node) {
        let group=node.hub ? node : node.group;
        const index=group.storyIndex ?? group.index;
        const topic=options[index];
        if (!geo && !discovering && node.row && shared.has(node.row.key)) {
          const at=reportRows(topic).findIndex(row=>row.key===node.row.key);
          if (at>=0) {
            arrangeReports(index,Math.floor(at/4)*4,node.row.key);
            group=groups[0];
          }
        }
        if (discovering && node.row && !group.rows.some(r=>r.key===node.row.key)) {
          const orderedRows=reportRows(topic);
          const at=orderedRows.findIndex(r=>r.key===node.row.key);
          const start=Math.max(0,Math.floor(at/4)*4);
          showReport({...group,offset:start,rows:orderedRows.slice(start,start+4)});
        } else if (!overview && (current!==index || group.offset!==offset)) showReport(group);
        if (discovering) {
          const degree=world(groups,node,recenter);
          const flaw=node.row?.kind==='CVE';
          byId('orbitType').textContent=node.hub?group.part.kind:node.row.kind;
          byId('orbitValue').textContent=node.hub?nodeTitle(group.part):display(node.row);
          byId('orbitEvidence').textContent=(node.hub || topic.hubs.length>1?topic.name:nodeTitle(group.part))+' · '+(node.row?.reason ||
            (flaw?'Added by CISA '+node.row.date:topic.metric))+' · '+degree+(degree===1?' link on globe':' links on globe');
          byId('orbitOpen').textContent=flaw?'Check CISA catalog →':'See in graph →';
          byId('orbitOpen').onclick=()=>flaw?showFlaw(node.row.key):openFinding(topic,node.hub?group.part.key:node.row.reference?node.row.kind+':'+node.row.key:graphEntry(node.row).key);
        } else if (cves) {
          world(groups,node,recenter);
          evidenceCard(node,topic);
          if (!home && node.row) history.replaceState(history.state,'','#cve-links?'+new URLSearchParams({id:node.row.key,report:topic.name}));
        } else {
          const hits=node.hub ? [] : lookup(node.row);
          const sources=[...new Set(hits.map(hit=>hit.publisher))].join(', ');
          const reports=node.hub ? [] : options.filter(t=>t.rows.has(node.row.key));
          const total=node.hub ? topic.rows.size : reports.length;
          const count=world(groups,{...node,total},recenter);
          const unit=node.hub ? 'indicator' : 'report';
          const label=node.hub ? topic.kind : (geo?node.row.place.label:node.row.kind)+' · '+sources;
          byId('orbitType').textContent=label;
          byId('orbitValue').textContent=node.hub ? topic.name : display(node.row);
          const context=node.hub ? [...new Set(group.rows.map(r=>r.publisher))].filter(Boolean).join(', ') :
            reports.slice(0,2).map(t=>t.name).join(' · ')+(total>2?' +'+(total-2):'');
          byId('orbitEvidence').textContent=count+' of '+total.toLocaleString()+' '+unit+
            (total===1?'':'s')+' highlighted'+(context?' · '+context:'');
          if (geo) byId('orbitEvidence').textContent=node.hub ? 'Report · '+topic.name :
            'Listed in '+reports.map(t=>t.name).join(' · ')+'. IP locations can change.';
          if (!geo && !node.hub && reports.length>1) {
            const evidence=byId('orbitEvidence');
            evidence.replaceChildren();
            peerButtons(evidence,reports,topic,node.row.key);
            item(evidence,'small','The same entry appears in these reports. Sources may share data.');
          }
          const scanner=geo && node.hub && topic.kind==='Reported scanning';
          byId('orbitOpen').onclick=()=>openGraph(scanner?group.rows[0].key:node.hub?topic.name:node.row.key);
          byId('orbitOpen').textContent=scanner?'Explore first IP →':geo?'See connections →':
            total>count ? 'View all '+total.toLocaleString()+' '+unit+'s →' : 'See connections →';
        }
      }
      for (const [i,button] of [...nodes.children].entries()) {
        button.setAttribute('aria-pressed',String(node?.row?.key===rows[offset+i].key));
        button.classList.toggle('linked',node?.cluster ? node.members.some(m=>m.row.key===rows[offset+i].key) :
          !!node?.hub && (!overview || node.rows.some(row=>row.key===rows[i].key)));
      }
      if (overview) for (const button of byId('geoContext').querySelectorAll('[data-report]')) {
        const index=Number(button.dataset.report);
        button.setAttribute('aria-pressed',String(node?.cluster ? node.hubs.some(h=>h.index===index) :
          !!node?.hub && node.index===index));
      }
    }
    function clearCard() {
      const cluster=selection?.cluster;
      select(null);
      if (cluster) world.reset();
      sphere.focus({preventScroll:true});
    }
    byId('orbitClear').onclick=clearCard;
    panel.addEventListener('keydown',e=>{
      if (e.key==='Escape' && selection) clearCard();
    });
    function showReport(group) {
      current=group.storyIndex ?? group.index;
      const topic=options[current];
      menu.value=String(current);
      rows=reportRows(topic);
      offset=group.offset;
      byId('orbitName').textContent=topic.name;
      const publisher=discovering ? '' : topic.source || rows[0].publisher;
      const kind=byId('orbitKind');
      kind.textContent=topic.kind;
      const link=cves ? topic.url : topic.link;
      if (link && publisher) {
        const source=item(kind,'a',publisher+' ↗');
        source.href=link;
        source.target='_blank';
        source.rel='noopener noreferrer';
      } else if (publisher) kind.append(' · '+publisher);
      byId('orbitPosition').textContent=(current+1)+' / '+options.length;
      panel.dataset.tone=topic.kind.startsWith('Ransomware') ? 'warm' : 'violet';
      const hub=byId('hub');
      hub.hidden=cves && !topics.has(topic.related);
      hub.textContent=cves ? 'Separate IOC report →' : 'Open connection graph →';
      hub.setAttribute('aria-label','Explore indicator connections for '+topic.name);
      hub.onclick=()=>openGraph(cves ? topic.related : topic.name);
      if (geo && topic.kind==='Reported scanning') {
        hub.textContent='Explore first IP →';
        hub.onclick=()=>openGraph(group.rows[0].key);
      }
      byId('finding').hidden=!discovering;
      const caption=byId('tourCaption');
      caption.hidden=!discovering;
      if (discovering) {
        lastFind=current;
        const brief=topic.brief;
        caption.replaceChildren();
        item(caption,'b',[topic.fresh?.size?'New since your check':'',brief.reason,brief.date].filter(Boolean).join(' · '));
        item(caption,'span',brief.text);
        byId('matchMetric').textContent=(topic.fresh?topic.fresh.size+' new · ':'')+topic.metric;
        byId('matchNote').textContent=topic.note;
        byId('matchDates').open=false;
        byId('matchDates').querySelector('summary').textContent=topic.type==='advisory'?'Sources for this connection':rows.length>4?'Timeline & sources for this page':'Timeline & sources';
        timeline(topic,group.rows);
        hub.textContent='See in graph →';
        hub.onclick=()=>openFinding(topic);
      }
      const page=byId('orbitPage'), total=Math.ceil(rows.length/4);
      page.max=String(total);
      page.value=String(offset/4+1);
      byId('orbitTotal').textContent='of '+total.toLocaleString();
      byId('orbitPaging').hidden=total===1;
      byId('orbitLess').disabled=offset===0;
      byId('orbitMore').disabled=offset+4>=rows.length;
      const fileList=fileReports.has(topic);
      byId('orbitListTitle').textContent=geo?'IP addresses · estimated locations':topic.type==='advisory'?'References & indicators':topic.type==='products'?'Flaws added by CISA':cves?'Reported CVEs':fileList?'File hashes · SHA-256':'Indicators';
      const first=(offset+1).toLocaleString();
      const range=group.rows.length===1 ? first : first+'–'+(offset+group.rows.length).toLocaleString();
      byId('orbitRange').textContent=range+' of '+rows.length.toLocaleString();
      nodes.replaceChildren();
      for (const [i,row] of group.rows.entries()) {
        const button=item(nodes,'button','');
        const value=display(row);
        item(button,'small',String(offset+i+1).padStart(2,'0'));
        const label=item(button,'span','');
        const code=item(label,'code','');
        if (fileList) {
          code.append(value.slice(0,12));
          item(code,'span',value.slice(12,22));
          code.append('…');
          item(code,'span',value.slice(-18,-8));
          code.append(value.slice(-8));
        } else code.textContent=value;
        if (geo) {
          item(label,'small',row.place?.label || row.status || 'Checking location…');
          button.disabled=!row.place;
        } else if (!fileList && !cves) item(label,'small',row.kind==='CVE'&&row.date?row.date:row.kind);
        if (topic.fresh?.has(row.key)) {
          button.classList.add('newConnection');
          item(label,'em',cves?'New link':'New');
        }
        if (shared.has(row.key)) item(label,'em','In multiple reports');
        button.setAttribute('aria-label',row.kind+' '+value+(geo?' '+(row.place?.label || row.status || 'Checking location'):'')+(topic.fresh?.has(row.key)?(cves?', new to SwiftIOC':', new since last visit'):'')+(shared.has(row.key)?', in multiple reports':''));
        button.title=value;
        button.onclick=()=>{
          select(selection?.row?.key===row.key ? null : {row,group});
          if (geo && selection) world.center(row.place);
          if (!card.hidden && card.getBoundingClientRect().top<0) card.scrollIntoView({block:'nearest'});
        };
      }
    }
    async function resolvePlaces(page,token) {
      // Resolve each location tile once, with at most four downloads in flight.
      const results=[],tiles=new Map();
      for (const [i,row] of page.entries()) {
        const prefix=row.key.split('.')[0];
        if (!tiles.has(prefix)) tiles.set(prefix,[]);
        tiles.get(prefix).push(i);
      }
      const pending=tiles.values();
      async function worker() {
        for (const indices of pending) {
          if (token!==pageToken) return;
          const batch=await Promise.allSettled(indices.map(async i=>{
            const {key}=page[i];
            if (!estimates.has(key)) estimates.set(key,await locate(key));
            return estimates.get(key);
          }));
          indices.forEach((i,k)=>{ results[i]=batch[k]; });
        }
      }
      await Promise.all(Array.from({length:Math.min(4,tiles.size)},worker));
      if (token!==pageToken) return;
      let failures=0;
      results.forEach((result,i)=>{
        if (result.status==='rejected') {
          failures++;
          page[i].status='Lookup unavailable';
        } else {
          if (result.value) byId('geoMonth').textContent=result.value.month;
          page[i].place=result.value?.place;
          page[i].status='No location estimate';
        }
      });
      return failures;
    }
    const stepBar=byId('mapSteps'), trace=byId('mapTrace');
    for (const [id,direction] of [['mapEarlier',-1],['mapLater',1]]) {
      byId(id).onclick=()=>{
        if (!overview || loadingMap || !stops.length) return;
        world.pause();
        const shown=!byId('tourCaption').hidden;
        const at=shown?stopIndex:direction>0?-1:stops.length;
        const target=mapStepTarget(at,stops.length,direction,batchIndex,Math.ceil(mapped.length/batchSize));
        if (target.batch!==batchIndex) return showOverview(target.batch,false,target.index);
        highlight(target.index<0?stops.length-1:target.index);
      };
    }
    function clusterCaption(stop,caption) {
      const {cluster,addresses,links,shared}=stop;
      const story=byId('zoomStory');
      const brief=clusterBrief(stop,mapped);
      story.replaceChildren();
      item(story,'strong',brief.summary);
      item(story,'span',brief.detail);
      const places=[...new Set(addresses.map(r=>r.place.label))];
      item(caption,'b',addresses.length+' nearby IPs · '+links.length+(links.length===1?' report':' reports')+
        (shared?' · '+shared+' shared across reports':''));
      item(caption,'strong',places.slice(0,2).join(' / ')+(places.length>2?' +'+(places.length-2):''));
      const list=item(caption,'div','');
      list.className='clusterTrail';
      for (const hub of links) {
        const report=mapped[hub.index];
        const names=report.members instanceof Map?[...report.members]
          .filter(([,kind])=>kind==='Malware' || kind==='Reported actor').map(([name])=>name):[];
        const count=addresses.filter(row=>hub.mapRows.includes(row)).length;
        const line=item(list,'div','');
        line.style.setProperty('--mark',hub.color);
        item(line,'span',[report.name,...names.slice(0,2)].join(' · '));
        item(line,'small',count+(count===1?' IP':' IPs'));
      }
      trace.textContent='Inspect IPs';
      trace.setAttribute('aria-label','Inspect '+addresses.length+' nearby IP addresses');
      trace.onclick=()=>select(cluster,false,true);
      world.spotlight(cluster,mapCenter(addresses.map(r=>r.place)));
    }
    function highlight(index) {
      stopIndex=index;
      const stop=stops[index];
      if (!stop) return;
      if (selection) select(null);
      const {row,group,links}=stop;
      const caption=byId('tourCaption');
      caption.hidden=false;
      caption.replaceChildren();
      const addresses=stop.addresses || (row?[row]:group.mapRows);
      byId('mapStep').textContent=(index+1)+' / '+stops.length;
      trace.disabled=false;
      for (const button of byId('geoContext').querySelectorAll('[data-report]'))
        button.classList.toggle('spotlight',links.some(g=>g.index===Number(button.dataset.report)));
      for (const [i,button] of [...nodes.children].entries())
        button.classList.toggle('linked',addresses.includes(rows[i]));
      if (stop.cluster) return clusterCaption(stop,caption);
      trace.textContent='See links →';
      const places=[...new Set(addresses.map(r=>r.place.label))];
      const report=row?null:mapped[group.index];
      const names=row?[]:[...(report.members instanceof Map?report.members:[])]
        .filter(([,kind])=>kind==='Malware' || kind==='Reported actor').map(([name])=>name);
      const title=row?'Shared IP · '+row.place.label:report.kind+' · '+addresses.length+' mapped IP'+(addresses.length===1?'':'s');
      item(caption,'b',title);
      item(caption,row?'code':'strong',row?display(row):report.name);
      const trail=item(caption,'div','');
      trail.className='mapTrail';
      if (row) {
        const publishers=links.map(g=>mapped[g.index].rows.get(row.key)?.publisher);
        const unique=publishers.every(Boolean) && new Set(publishers).size===links.length;
        for (const [i,g] of links.entries()) {
          const mark=item(trail,'span',unique?publishers[i]:mapped[g.index].name);
          mark.style.setProperty('--mark',g.color);
          mark.title=mapped[g.index].name;
        }
      } else {
        for (const place of places.slice(0,3)) item(trail,'span',place).style.setProperty('--mark',group.color);
        if (places.length>3) item(trail,'small','+'+(places.length-3)+' more');
        if (names.length) item(caption,'small','Also named in the report: '+names.slice(0,2).join(' and '));
      }
      const query=row?row.key:report.kind==='Reported scanning'?addresses[0].key:report.name;
      trace.onclick=()=>{
        openGraph(query);
        byId('mapTitle').scrollIntoView({block:'start'});
      };
      trace.setAttribute('aria-label','See links for '+(row?display(row):report.name));
      world.spotlight(row?{row}:{hub:true,index:group.index},mapCenter(addresses.map(r=>r.place)));
    }
    async function showOverview(number=0,automatic=false,requested=null) {
      const token=++pageToken;
      overview=true;
      const pages=Math.ceil(mapped.length/batchSize);
      byId('orbitSwitch').textContent='Combined IP map';
      const next=(number+pages)%pages;
      const start=next*batchSize;
      const {page,reportsShown}=mapBatch(mapped,start,batchSize,batchSize===6?3:4);
      loadingMap=true;
      if (requested!==null) stepBar.setAttribute('aria-busy','true');
      if (!automatic && requested===null) {
        stepBar.hidden=true;
        groups=[];
        nodes.replaceChildren();
        select(null);
        byId('tourCaption').hidden=true;
        summary.textContent='Matching IP locations…';
        byId('geoContext').replaceChildren();
      }
      const failures=await resolvePlaces(page,token);
      if (token!==pageToken) return;
      loadingMap=false;
      stepBar.removeAttribute('aria-busy');
      if (automatic && !world.playing()) return;
      batchIndex=next;
      current=start;
      menu.value='all';
      groups=[];
      nodes.replaceChildren();
      select(null);
      byId('orbitPrev').disabled=byId('orbitNext').disabled=pages===1;
      byId('orbitPrev').setAttribute('aria-label','Previous report set');
      byId('orbitNext').setAttribute('aria-label','Next report set');
      byId('orbitPosition').textContent=(batchIndex+1)+' / '+pages;
      byId('orbitKind').textContent='IP map · '+(start+1)+'–'+(start+reportsShown.length)+' of '+mapped.length+' reports';
      byId('orbitName').textContent='Connected reports';
      byId('orbitListTitle').textContent='IP addresses';
      byId('orbitRange').textContent='';
      for (const id of ['orbitPaging','finding','tourCaption','hub']) byId(id).hidden=true;
      const context=byId('geoContext');
      context.replaceChildren();
      context.classList.add('mapLegend');
      rows=page;
      offset=0;
      const points=page.filter(row=>row.place);
      const center=points.length?mapCenter(points.map(r=>r.place)):null;
      // The renderer uses array identity to detect new scenes.
      groups=[];
      for (const group of reportsShown) {
        group.mapRows=group.rows.filter(row=>row.place);
        if (group.mapRows.length) {
          group.origin=center;
          groups.push(group);
        }
        const topic=mapped[group.index];
        const line=item(context,'div','');
        line.style.setProperty('--report',group.color);
        const focus=item(line,'button',topic.name);
        focus.dataset.report=group.index;
        focus.disabled=!group.mapRows.length;
        focus.onclick=()=>{
          const active=selection?.hub && selection.index===group.index;
          select(active?null:{...group,hub:true});
          world.center(center);
          if (!active && sphere.getBoundingClientRect().bottom<120) sphere.scrollIntoView({block:'center'});
        };
        const single=item(line,'button',group.mapRows.length+' / '+topic.rows.size.toLocaleString()+' →');
        single.setAttribute('aria-label','Open '+topic.name+' individually');
        single.onclick=()=>change(group.index);
      }
      item(context,'small','Tap a report to highlight its links. Counts show mapped IPs out of all listed. Use → to open one report.');
      const links=groups.reduce((n,g)=>n+g.mapRows.length,0);
      const common=points.filter(row=>groups.filter(g=>g.mapRows.includes(row)).length>1).length;
      summary.textContent=points.length+' of '+page.length+' IPs mapped · '+links+(links===1?' link':' links')+
        ' · '+groups.length+(groups.length===1?' report':' reports')+(common?' · '+common+' shared IP'+(common===1?'':'s'):'');
      if (failures) item(summary,'button','Retry locations').onclick=()=>showOverview(batchIndex);
      byId('orbitRange').textContent='Sample · '+page.length;
      for (const row of page) {
        const matches=reportsShown.filter(g=>g.rows.includes(row));
        const button=item(nodes,'button','');
        const marks=item(button,'small','');
        for (const g of matches) item(marks,'i','◆').style.color=g.color;
        const label=item(button,'span','');
        item(label,'code',display(row));
        item(label,'small',(row.place?.label || row.status)+' · '+matches.map(g=>g.label).join(' + '));
        button.disabled=!row.place;
        button.onclick=()=>{
          const active=selection?.row?.key===row.key;
          select(active?null:{row,group:matches[0]});
          world.center(active?center:row.place);
          if (!active && sphere.getBoundingClientRect().bottom<120) sphere.scrollIntoView({block:'center'});
        };
      }
      select(null);
      stops=mapHighlights(groups,points,world.clusters(),mapped);
      stopIndex=0;
      stepBar.hidden=!stops.length;
      if (center && !automatic && requested===null) {
        const first=stops[0];
        world.center(world.playing() && first?.cluster ? mapCenter(first.addresses.map(r=>r.place)) : center);
      }
      if (stops.length && (requested!==null || world.playing())) highlight(requested===-1?stops.length-1:0);
    }
    async function showPlaces(index,start,token) {
      const topic=options[index];
      const page=reportRows(topic).slice(start,start+4).map(row=>({...row}));
      const title=topic.name.replace(/^(Cisco Talos|Huntress) · /,'').split(' · ')[0];
      const group={index,rows:page,offset:start,geo:true,short,color:'#83fce5',label:'Report · '+title.slice(0,18)};
      groups=[];
      showReport(group);
      select(null);
      summary.textContent='Looking up this page locally…';
      const context=byId('geoContext');
      context.replaceChildren();
      if (mapped.length>1) item(context,'button','← Combined IP map').onclick=()=>showOverview(Math.floor(index/batchSize));
      const names=[...(topic.members instanceof Map?topic.members:[])].filter(([,kind])=>kind==='Malware' || kind==='Reported actor');
      item(context,'b',topic.kind==='Community tag'?'Community tag · unverified':names.length?'Named in this report':topic.kind==='Reported scanning'?'Listed for scanning activity':'Reported together');
      for (const [name,kind] of names) item(context,'div',kind+' · '+name);
      item(context,'small','A shared listing does not prove who controlled an IP. Select a dot or address to check the evidence.');
      const failures=await resolvePlaces(page,token);
      if (token!==pageToken) return;
      group.mapRows=page.filter(r=>r.place);
      if (group.mapRows.length) {
        group.origin=group.mapRows[0].place;
        groups=[group];
      }
      showReport(group);
      select(null);
      if (group.origin) world.center(group.origin);
      summary.textContent=group.mapRows.length+' of '+page.length+' IPs mapped on this page.';
      if (failures) {
        const retry=item(summary,'button','Retry location lookup');
        retry.onclick=()=>change(index,start);
      }
    }
    function change(index,start=0,highlight=true,recenter=true) {
      if (overview) {
        overview=false;
        stepBar.hidden=true;
        stepBar.removeAttribute('aria-busy');
        loadingMap=false;
        if (geo) byId('orbitSwitch').textContent='Switch report';
        byId('geoContext').classList.remove('mapLegend');
        byId('orbitPrev').disabled=byId('orbitNext').disabled=options.length===1;
        byId('orbitPrev').setAttribute('aria-label','Previous report');
        byId('orbitNext').setAttribute('aria-label','Next report');
      }
      pageToken++;
      current=(index+options.length)%options.length;
      if (geo) return showPlaces(current,start,pageToken);
      if (discovering) {
        groups=discoverySet(options,current,start,reportRows,(sphere.clientWidth || panel.parentElement.clientWidth)<450?10:12);
        for (const group of groups) {
          const parts=nodeTitle(group.part).split(' · ');
          const label=/^(Cisco Talos|Huntress)$/.test(parts[0])?parts[1] || parts[0]:parts[0];
          group.label=label.length>18?label.slice(0,17)+'…':label;
          group.short=short;
        }
        const shown=new Set(groups.map(g=>g.storyIndex)).size;
        const entries=new Set(groups.flatMap(g=>g.mapRows.map(r=>r.key))).size;
        summary.textContent=shown+' of '+options.length+' discoveries · '+entries+' unique entries on globe';
        showReport(groups[0]);
        select(null,recenter);
        return;
      }
      arrangeReports(current,start);
      showReport(groups[0]);
      select(highlight ? {...groups[0],hub:true} : null,true);
    }
    function arrangeReports(first,start,key) {
      groups=reportWindow(options,first,key).map((index,i)=>{
        const report=options[index];
        const name=report.name.split(' · ')[0];
        const offset=i ? 0 : start;
        return {index,short,offset,fresh:cves?report.fresh:undefined,members:report.rows,label:name.length>16 ? name.slice(0,15)+'…' : name,
          color:report.kind.startsWith('Ransomware') ? '#ffb38c' : '#c4afff',
          rows:reportRows(report).slice(offset,offset+4)};
      });
      const keys=new Set(groups.flatMap(g=>g.rows.map(r=>r.key)));
      let links=0, overlap=0;
      for (const key of keys) {
        const count=groups.filter(g=>g.members.has(key)).length;
        links+=count;
        if (count>1) overlap++;
      }
      summary.textContent=(cves ? keys.size+' CVEs · '+groups.length+' advisories' :
        groups.length+' of '+options.length+' reports on globe')+' · '+
        links+' links'+(overlap ? ' · '+overlap+(cves?(overlap===1?' shared CVE':' shared CVEs'):' shared indicators') : '');
    }
    menu.onchange=()=>{
      world.pause();
      if (geo && menu.value==='all') return showOverview(Math.floor(current/batchSize));
      change(Number(menu.value));
    };
    function pageTo(number) {
      const last=Math.ceil(rows.length/4);
      if (Number.isInteger(number) && number>=1 && number<=last && number!==offset/4+1) {
        change(current,(number-1)*4,false);
      }
      byId('orbitPage').value=String(offset/4+1);
    }
    byId('orbitPage').onchange=e=>pageTo(e.target.valueAsNumber);
    byId('orbitPage').onkeydown=e=>{
      if (e.key==='Enter') pageTo(e.target.valueAsNumber);
    };
    byId('orbitLess').onclick=()=>pageTo(offset/4);
    byId('orbitMore').onclick=()=>pageTo(offset/4+2);
    for (const [name,direction] of [['orbitPrev',-1],['orbitNext',1]]) {
      byId(name).onclick = () => overview?showOverview(batchIndex+direction):change(current+direction);
    }
    function mode(useCves,find=false,locations=false) {
      geo=locations;
      mapButton.setAttribute('aria-pressed',String(geo));
      byId('geoNote').hidden=byId('geoContext').hidden=!geo;
      byId('networkNote').hidden=geo;
      if (options===indicators) { lastReport=current; lastOffset=offset; }
      cves=useCves;
      discovering=find;
      if (geo) {
        batchSize=sphere.clientWidth<450?6:9;
        mapped=mapOrder(mapped,batchSize);
      }
      options=geo?mapped:find?findings:cves ? advisories : indicators;
      byId('orbitFinds').hidden=!findings.length;
      byId('orbitFinds').setAttribute('aria-pressed',String(find));
      byId('orbitSwitch').textContent=find?'Discoveries':'Switch report';
      menu.setAttribute('aria-label',find?'Choose a discovery':'Choose a report');
      byId('orbitPrev').disabled=byId('orbitNext').disabled=options.length===1;
      panel.dataset.mode=geo?'geo':cves?'cves':'indicators';
      byId('orbitIocs').setAttribute('aria-pressed',String(!geo && !cves && !find));
      byId('orbitCves').setAttribute('aria-pressed',String(cves));
      byId('advisoryNote').hidden=!cves;
      menu.replaceChildren();
      shared.clear();
      if (find) {
        discoveryMenu(menu);
        change(lastFind,0,false);
        return;
      }
      if (geo && mapped.length>1) menu.add(new Option('Combined IP map','all'));
      const seen=new Set();
      for (const [i,topic] of options.entries()) {
        menu.add(new Option((cves && topic.fresh.size?'New · ':'')+topic.name,String(i)));
        for (const key of topic.rows.keys()) {
          if (seen.has(key)) shared.add(key);
          seen.add(key);
        }
      }
      if (geo && mapped.length>1) {
        return showOverview();
      }
      change(geo||cves?0:lastReport,geo||cves?0:lastOffset,false);
    }
    byId('orbitFinds').onclick=()=>mode(false,true);
    globe={
      discover(index) {
        if (index<0 || index>=findings.length) return;
        lastFind=index;
        mode(false,true);
        world.pause();
      },
      clearChanges() {
        ordered.clear();
        if (discovering) { discoveryMenu(menu); change(current); }
      },
      reorder(previous) {
        const visible=previous[lastFind];
        lastFind=Math.max(0,findings.indexOf(visible));
        if (discovering) {
          options=findings;
          discoveryMenu(menu);
          change(lastFind,0,false);
        }
      },
      refresh() {
        byId('orbitFinds').hidden=!findings.length;
        if (discovering) { discoveryMenu(menu); menu.value=String(current); }
      },
      load(next) {
        indicators.splice(0,indicators.length,...next);
        mapped=locationReports(indicators,records);
        mapButton.hidden=!mapped.length;
        byId('orbitIocs').disabled=!indicators.length;
        mode(!indicators.length && !findings.length,!!findings.length);
      },
      focus(key,report) {
        mode(true);
        const index=advisories.findIndex(t=>t.rows.has(key) && (!report || report===t.name));
        if (index<0) return;
        const position=reportRows(options[index]).findIndex(r=>r.key===key);
        change(index,Math.floor(position/4)*4,false);
        select({row:options[index].rows.get(key),group:groups[0]});
      }
    };
    byId('orbitIocs').disabled=!indicators.length;
    byId('orbitIocs').onclick=()=>mode(false);
    byId('orbitCves').onclick=()=>mode(true);
    mode(!indicators.length && !findings.length,!!findings.length);
    panel.hidden = false;
    byId('backGlobe').hidden = false;
    byId('backGlobe').onclick = () => {
      byId('orbitName').focus({preventScroll:true});
      panel.scrollIntoView({block:'start'});
    };
    return true;
  }
  function openAdvisories(key,report) {
    if (home) home.hidden=false;
    if (!globe && !showGlobe()) return;
    globe.focus(key,report);
    byId('orbitName').focus({preventScroll:true});
    byId('reportGlobe').scrollIntoView({block:'start'});
  }
  if (typeof createWorld==='function') {
    byId('startAdvisories').hidden=false;
    byId('startAdvisories').onclick=()=>openAdvisories();
    if (!home) {
      const followCitation=()=>{
        const match=advisorySelection(location.hash,advisoryList);
        if (match) openAdvisories(match.key,match.report);
      };
      window.addEventListener('hashchange',followCitation);
      followCitation();
    }
    window.swiftAdvisories={
      includes:key=>advisoryList.some(t=>t.rows.has(key)),
      open:openAdvisories
    };
  }
  const studies = byId('studies');
  const studyStatus = byId('studyStatus');
  async function readStudyFile(url,digest) {
    const response = await fetch(url,{credentials:'omit',redirect:'error',cache:'no-store',
      referrerPolicy:'no-referrer',signal:AbortSignal.timeout(15000)});
    if (!response.ok || +response.headers.get('content-length')>500000) throw Error();
    const bytes=await response.arrayBuffer();
    if (bytes.byteLength>500000) throw Error();
    if (digest) {
      const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
      if (Array.from(hash,x=>x.toString(16).padStart(2,'0')).join('')!==digest) throw Error();
    }
    const text=new TextDecoder().decode(bytes);
    return text;
  }
  async function loadStudies() {
    const messages = [];
    const deadline = Date.now()+45000;
    for (const source of ['talos','huntress']) {
      const publisher = source==='talos' ? 'Cisco Talos' : 'Huntress';
      const repo = window.rolling[source];
      try {
        if (Date.now()>deadline) throw Error();
        const tree = JSON.parse(await readStudyFile('https://api.github.com/repos/'+repo+'/git/trees/HEAD?recursive=1'));
        const paths = studyFiles(source,tree);
        const archive=source==='talos'?archives:huntressArchives;
        const missing=[...archive.keys()].filter(path=>!paths.includes(path));
        failed.push(...missing);
        const expected=paths.length+missing.length;
        let loaded = 0;
        for (const path of paths) {
          byId('progress').textContent = 'Checking '+publisher+' research…';
          try {
            if (Date.now()>deadline) throw Error();
            const revision = repo+'/'+tree.sha+'/'+path;
            const text = await readStudyFile('https://raw.githubusercontent.com/'+revision);
            const {title,rows,members} = studyRows(source,text);
            const link = 'https://github.com/'+repo+'/blob/'+tree.sha+'/'+path;
            const month = source==='talos' ? path.slice(0,7).replace('/','-') : path.slice(5,12);
            const name = archive.has(path) ? archive.get(path)+' · '+publisher :
              publisher+' · '+path.split('/').pop().split('.')[0].replace(/^\d{8}_/,'').replace(/[-_]/g,' ')+' · '+month;
            const kind = archive.has(path) ? 'Ransomware research' : 'Recent studies';
            addRows(rows,{publisher,title,link,month,study:{name,kind,link,members,featured:archive.has(path)},label:'Listed in this report · '+month});
            loaded++;
          } catch { failed.push(path); }
        }
        if (!paths.length) throw Error();
        healthRow(publisher,loaded===expected?'Loaded':'Partial',loaded+' of '+expected+' studies · historical and recent',loaded!==expected);
        messages.push(publisher+' · '+loaded+' of '+expected+' studies');
      } catch {
        healthRow(publisher,'Unavailable','Study index excluded',true);
        failed.push(publisher);
        messages.push(publisher+' unavailable');
      }
    }
    const root='WithSecureLabs/iocs', rev='1a8384468dd292c6d2c5114c32e42dc0da1f5ae1';
    let loaded=0;
    byId('progress').textContent='Checking WithSecure Labs research…';
    for (const [path,digest] of withSecureFiles) {
      try {
        if (Date.now()>deadline) throw Error();
        const text=await readStudyFile('https://raw.githubusercontent.com/'+root+'/'+rev+'/'+path,digest);
        const link='https://github.com/'+root+'/blob/'+rev+'/'+path;
        for (const [title,rows] of componentRows(text)) {
          const name=title+' · WithSecure Labs';
          addRows(rows.values(),{title,link,publisher:'WithSecure Labs',label:title+' · File in research',
            study:{name,kind:'Malware research',link,featured:true}});
        }
        loaded++;
      } catch { failed.push(path); }
    }
    const detail=loaded+' of '+withSecureFiles.length+' files';
    healthRow('WithSecure Labs',loaded===withSecureFiles.length?'Verified':'Incomplete',detail,loaded!==withSecureFiles.length);
    messages.push('WithSecure Labs · '+detail);
    return messages.join(' / ');
  }
  function healthRow(name,state,detail,warn=false) {
    const row=item(byId('healthGrid'),'div','');
    row.classList.toggle('warn',warn);
    item(row,'b',name);
    item(row,'span',state);
    item(row,'small',detail);
  }
  function showHealth() {
    const feeds={scanner:'Zen Morro',domains:'PhishDestroy',hashes:'Honeypot files',tweetfeed:'TweetFeed',phishunt:'Phishunt'};
    for (const [id,name] of Object.entries(feeds)) {
      const off=(id==='tweetfeed'&&!community.checked)||(id==='phishunt'&&!consent.checked);
      const bad=failed.includes(id);
      healthRow(name,off?'Off':bad?'Excluded':'Loaded',byId(id).textContent,bad);
    }
    if (!studies.checked) healthRow('Talos, Huntress & WithSecure','Off','Optional studies');
    byId('health').hidden=false;
    byId('healthTitle').textContent='Source health · '+(failed.length?failed.length+' unavailable':'All selected files loaded');
  }
  const comparisonKey='swiftIOC.connections.v1';
  async function compareFindings() {
    const note=byId('changeNote'), button=byId('compareLocal'), next=byId('nextNew');
    byId('changes').hidden=false;
    const scope=selected().join(',');
    const autoCurrent=()=>{
      const saved=readChoices(localStorage.getItem(preferenceKey));
      return restored?.auto && saved?.auto && saved.until===restored.until && saved.ids.join(',')===scope;
    };
    const prompt='Highlight new connections on your next complete load with the same sources. Save fingerprints here for 30-day card comparisons and up to 90 days between globe checks.';
    async function save(previous,automaticBaseline=false) {
      button.disabled=true;
      try {
        const rows=await snapshotStories(findings);
        const sample=await statSnapshot(stats);
        if (automaticBaseline && (!autoCurrent() || previousLoad()?.time!==previous?.time)) return;
        if (previous && localStorage.getItem(comparisonKey)===null) {
          note.textContent=prompt;
          button.dataset.saved='';
          button.textContent='Remember connections';
          return;
        }
        const now=Date.now();
        const same=previous?.scope===scope && previous.statVersion===sourceVersion;
        const checks=statHistory(same?previous.checks:[],sample,now);
        localStorage.setItem(comparisonKey,JSON.stringify({scope,time:now,ids:rows.map(r=>r.id),
          statVersion:sourceVersion,checks}));
        showReportStats(checks);
        button.dataset.saved='yes';
        button.textContent=restored?.auto?'Stop auto-load & clear history':'Clear history';
        if (!previous || previous.scope!==scope) {
          note.textContent='Saved this visit. Load the same sources again to see new connections.';
          return;
        }
        const count=markChanges(rows,previous.ids);
        note.textContent=count+' new connections since '+new Date(previous.time).toLocaleString();
        prioritizeChanges(findings);
        const changed=findings.filter(f=>f.fresh?.size);
        if (count && typeof createWorld==='function') {
          byId('orbitUpdates').hidden=false;
          byId('orbitChangeCount').textContent=count.toLocaleString()+' new '+(count===1?'connection':'connections')+' since your last check';
          byId('orbitChangeNext').hidden=changed.length<2;
          byId('orbitChangeNext').onclick=()=>{
            const current=Number(byId('orbitPick').value);
            const inFindings=byId('orbitFinds').getAttribute('aria-pressed')==='true';
            globe?.discover(inFindings && current<changed.length ? (current+1)%changed.length : 0);
          };
        }
        let cursor=0;
        next.hidden=!count;
        next.onclick=()=>{
          const story=changed[cursor++%changed.length];
          const index=findings.indexOf(story);
          globe?.discover(index);
          openFinding(story);
        };
      } catch {
        note.textContent='Could not save this comparison. Check your browser storage settings.';
      } finally { button.disabled=false; }
    }
    const previousLoad=()=>{
      const raw=JSON.parse(localStorage.getItem(comparisonKey));
      if (raw && Array.isArray(raw.ids) && Number.isSafeInteger(raw.time) &&
          raw.time<=Date.now() && Date.now()-raw.time<preferenceLifetime) return raw;
      if (raw) localStorage.removeItem(comparisonKey);
      return null;
    };
    try {
      const previous=previousLoad();
      note.textContent=prompt;
      button.onclick=()=>{
        try {
          if (button.dataset.saved==='yes') {
            if (restored?.auto) stopAuto();
            localStorage.removeItem(comparisonKey);
            showReportStats();
            button.dataset.saved='';
            button.textContent='Remember connections';
            note.textContent='History cleared. '+prompt;
            byId('orbitUpdates').hidden=true;
            for (const story of findings) delete story.fresh;
            discoveryMenu(graphFind,true);
            graphFind.value=search?.story ? String(findings.indexOf(search.story)) : '';
            globe?.clearChanges();
            next.hidden=true;
            button.disabled=!!failed.length;
          } else save(null);
        } catch { note.textContent='Unable to clear history. Check browser storage.'; }
      };
      if (previous) {
        button.dataset.saved='yes';
        button.textContent=restored?.auto?'Stop auto-load & clear history':'Clear history';
      }
      if (failed.length) {
        note.textContent='Comparison skipped because some sources were unavailable.';
        button.disabled=!previous;
      } else if (previous?.scope!==scope && autoCurrent()) await save(previous,true);
      else if (previous && previous.scope===scope) await save(previous);
      else if (previous) {
        note.textContent='Sources changed. Clear history to start a new comparison, or load your previous sources.';
      }
    } catch {
      note.textContent='Local history unavailable in this browser.';
      button.disabled=true;
    }
  }
  const consent = byId('consent');
  const community = byId('community');
  const options = [studies,community,consent];
  const auto=byId('autoLoad'), lastKey='swiftIOC.lastHomeLoad';
  const remember=byId('rememberSources'), notice=byId('sourceNotice');
  const savedBar=byId('savedSources'), choices=byId('sourceChoices');
  const selected=()=>options.filter(o=>o.checked).map(o=>o.id);
  let restored, started=false;
  function updateShortcut() {
    const names=selected().map(id=>sourceNames[id]).join(' · ') || 'Base reports';
    byId('clearChoices').hidden=!restored || started;
    byId('savedNames').textContent=names;
    byId('savedUntil').textContent=restored?'Saved until '+new Date(restored.until).toLocaleDateString(undefined,{dateStyle:'medium'}):'';
    if (!home) return;
    byId('stopAuto').hidden=!restored?.auto;
    byId('autoEdit').hidden=!started;
    const quick=!!restored && !started;
    byId('quickSources').hidden=!quick;
    byId('quickNames').textContent=quick?names:'';
    byId('startExplorer').textContent=started?'Return to reports →':quick?'Load saved sources →':'Explore reports →';
  }
  function updateLoadLabel() {
    const n=selected().length;
    loadButton.textContent=n ? 'Load reports + '+n+' extra'+(n===1?'':'s')+' →' : 'Load reports →';
  }
  function restoreChoices() {
    restored=null;
    try {
      const raw=localStorage.getItem(preferenceKey);
      restored=readChoices(raw);
      if (raw && !restored) localStorage.removeItem(preferenceKey);
      if (!restored?.auto) localStorage.removeItem(lastKey);
    } catch {
      auto.disabled=remember.disabled=true;
      notice.textContent='Browser storage is unavailable. Choices apply to this visit only.';
    }
    for (const option of options) option.checked=!!restored?.ids.includes(option.id);
    remember.checked=!!restored;
    auto.checked=!!restored?.auto;
    savedBar.hidden=!restored;
    choices.hidden=!!restored;
    updateShortcut();
    updateLoadLabel();
  }
  function saveChoices() {
    const ids=selected();
    notice.textContent='';
    try {
      if (!auto.checked) localStorage.removeItem(lastKey);
      if (!remember.checked || (!ids.length && !auto.checked)) {
        localStorage.removeItem(preferenceKey);
        restored=null;
        if (!remember.checked) notice.textContent='Choices won’t be remembered on this browser.';
        return;
      }
      const next={version:sourceVersion,until:Date.now()+preferenceLifetime,ids,auto:auto.checked};
      localStorage.setItem(preferenceKey,JSON.stringify(next));
      restored=next;
      notice.textContent='Saved for 90 days. Turn off Remember choices to clear them.';
    } catch {
      restored=null;
      auto.checked=remember.checked=false;
      notice.textContent='Could not update saved choices. Check your browser storage settings.';
    } finally {
      updateShortcut();
    }
  }
  function editSources() {
    savedBar.hidden=true;
    choices.hidden=false;
    studies.focus();
  }
  byId('editSources').onclick=editSources;
  byId('clearChoices').onclick=byId('forgetSources').onclick=()=>{
    auto.checked=remember.checked=false;
    for (const option of options) option.checked=false;
    saveChoices();
    updateLoadLabel();
    editSources();
  };
  auto.onchange=()=>{
    if (auto.checked) remember.checked=true;
    saveChoices();
  };
  remember.onchange=()=>{
    if (!remember.checked) auto.checked=false;
    saveChoices();
  };
  function stopAuto() {
    const current=readChoices(localStorage.getItem(preferenceKey));
    if (current?.auto) {
      if (current.ids.length) localStorage.setItem(preferenceKey,JSON.stringify({...current,auto:false}));
      else localStorage.removeItem(preferenceKey);
    }
    localStorage.removeItem(lastKey);
    auto.checked=false;
    if (restored) restored.auto=false;
    if (!started) restoreChoices();
    else updateShortcut();
    if (home) byId('autoStatus').textContent='Automatic loading is off for future visits.';
    if (byId('compareLocal').dataset.saved==='yes') byId('compareLocal').textContent='Clear history';
  }
  if (home) byId('stopAuto').onclick=()=>{
    try { stopAuto(); } catch { byId('autoStatus').textContent='Unable to update browser settings.'; }
  };
  for (const option of options) option.onchange=()=>{
    updateLoadLabel();
    if (remember.checked) saveChoices();
  };
  function reviewSources() {
    if (home) home.hidden=false;
    if (restored) restoreChoices();
    editSources();
    choices.scrollIntoView({block:'center'});
  }
  restoreChoices();
  if (home) byId('reviewSources').onclick=reviewSources;
  if (location.hash==='#edit-sources') {
    history.replaceState(history.state,'',location.pathname+location.search);
    reviewSources();
  }
  loadButton.hidden = false;
  loadButton.onclick = () => loadReports(false);
  async function loadReports(automatic) {
    if (started) return;
    // Recheck before any requests, including after expiry or revocation in another tab.
    if (restored) {
      let latest;
      try { latest=readChoices(localStorage.getItem(preferenceKey)); } catch { latest=null; }
      if (latest?.until!==restored.until || latest.auto!==restored.auto || latest.ids.join()!==selected().join()) {
        restoreChoices();
        notice.textContent='Saved choices changed or expired. Review the sources before loading.';
        editSources();
        return;
      }
    }
    started=true;
    auto.disabled=true;
    if (home && restored?.auto) {
      home.hidden=false;
      byId('autoStatus').textContent='Loading saved reports…';
    }
    updateShortcut();
    remember.disabled=byId('editSources').disabled=byId('forgetSources').disabled=true;
    loadButton.disabled = true;
    const status = byId('progress');
    const queue = ['scanner','domains','hashes', ...reports];
    if (community.checked) queue.splice(1,0,'tweetfeed');
    else byId('tweetfeed').textContent = 'Not included. Reload to change your selection.';
    community.disabled = true;
    if (consent.checked) queue.splice(1,0,'phishunt');
    else byId('phishunt').textContent = 'Not included. Reload to change your selection.';
    consent.disabled = true;
    studies.disabled = true;
    const total = queue.length;
    let done = 0;
    status.textContent = 'Loading the selected reports…';
    status.tabIndex=-1;
    if (!automatic) status.focus({preventScroll:true});
    async function worker() {
      while (queue.length) {
        const report = queue.shift();
        try {
          if (typeof report === 'string') await fetchRolling(report);
          else await fetchReport(report);
        } catch {
          if (typeof report!=='string') healthRow(report[0],'Excluded','Unavailable or failed verification',true);
          failed.push(typeof report === 'string' ? report : report[0]);
        }
        status.textContent = 'Checked ' + (++done) + ' of ' + total + ' files';
      }
    }
    await Promise.all([worker(),worker()]);
    const baseLoaded = total - failed.length;
    if (studies.checked) {
      status.textContent = 'Checking optional research…';
      studyStatus.textContent = await loadStudies();
    }
    loadButton.hidden = true;
    showHealth();
    status.textContent = baseLoaded + ' of ' + total + ' base sources or reports loaded' +
      (failed.length ? ' · Unavailable or invalid: ' + failed.join(', ') : '');
    let unique = records.size;
    for (const {keys,kind} of lists) {
      let extra = keys.size;
      for (const key of records.keys()) if (keys.has(key)) extra--;
      unique += extra;
      counts.set(kind,(counts.get(kind)||0)+extra);
    }
    if (home && restored?.auto) byId('autoStatus').textContent=!unique?'Could not load reports.':
      failed.length?'Some sources were unavailable.':'Saved reports loaded.';
    if (!unique) {
      loadButton.hidden = false;
      loadButton.disabled = false;
      loadButton.textContent = 'Reload and try again';
      loadButton.onclick = byId('restart').onclick;
      return;
    }
    byId('setup').hidden = true;
    byId('sources').open = false;
    if (studyStatus.textContent) status.textContent += ' · '+studyStatus.textContent;
    const urlHashes = new Set(), ipHashes = new Set();
    const posts = new Set();
    const matchedHosts = [];
    for (const urls of hosts.values()) {
      const host = urls.values().next().value.host;
      if (lookup(host).length) matchedHosts.push(host.key);
    }
    for (const hits of records.values()) for (const hit of hits) {
      for (const topic of topicsFor(hit)) {
        if (!topics.has(topic.name)) {
          const note = topic===hit.study ? 'These items appear in one report. Inclusion alone does not identify who used them or prove a connection between them.' : research.has(topic.name)
            ? 'ESET listed these files in the study. Tools can be shared across groups. Choose a file to check its sources.'
            : 'These entries share a reported label. Choose one to check the source. Labels are not verified attributions.';
          topics.set(topic.name,{...topic,study:topic===hit.study,note,rows:new Map()});
        }
        topics.get(topic.name).rows.set(hit.key,hit);
      }
      if (!hit.members || posts.has(hit.members)) continue;
      posts.add(hit.members);
      const members = [...hit.members.values()];
      const kinds = new Set(members.map(m=>m.kind));
      for (const member of members) if (member.kind === 'SHA-256') {
        if (kinds.has('URL')) urlHashes.add(member.key);
        if (kinds.has('IPv4')) ipHashes.add(member.key);
      }
    }
    stats=reportStats(records,lists);
    showReportStats();
    correlations = correlationIndex(records,hosts,lookup);
    for (const group of correlations) topics.set(group.name,group);
    const chips = {reports:'Shared studies',chains:'File + URL + host',publishers:'Shared sources',reused:'Shared hosts'};
    for (const group of correlations) {
      connectionType.append(new Option(group.name+' · '+group.rows.size.toLocaleString(),group.name));
      if (chips[group.type]) {
        const shortcut = item(byId('shortcuts'),'button',chips[group.type]+' · '+group.rows.size.toLocaleString());
        shortcut.onclick = () => visit('',true,group.name);
      }
    }
    byId('connectionPicker').hidden = !correlations.length;
    for (const kind of ['Ransomware research','Recent studies','Malware research','Infoblox label','Community tag','Research files']) {
      const group = document.createElement('optgroup');
      group.label = kind;
      for (const {name,rows,kind:category} of topics.values()) {
        if (kind === category) group.append(new Option(name+' · '+rows.size.toLocaleString(),name));
      }
      if (group.children.length) picker.append(group);
    }
    byId('topicPicker').hidden = picker.options.length<2;
    showHighlights();
    byId('search').hidden = false;
    for (const [kind,count] of [...counts].sort((a,b)=>b[1]-a[1])) {
      const box = item(byId('coverage'),'div','');
      item(box,'small',kind);
      item(box,'b',count.toLocaleString());
      const meter = item(box,'span','');
      meter.style.width = (100*count/unique)+'%';
    }
    const candidates = [...urlHashes,...ipHashes,...matchedHosts];
    if (!candidates.length) {
      for (const urls of hosts.values()) candidates.push(urls.values().next().value.key);
    }
    examples = [...new Set(candidates)].filter(key=>key.length<=4096).slice(0,1000);
    picks = featuredConnections(records,hosts,lookup);
    findings=discoveries(correlations,hosts,lookup,records);
    const links=advisoryFindings(topics,advisoryList);
    // Add reviewed links before ranking the combined tour.
    findings.push(...links);
    if (links.length) status.textContent+=' · '+links.length+(links.length===1?' report connection':' report connections')+' in Discoveries';
    await compareFindings();
    model = buildNetwork(correlations,picks,lookup);
    refreshFindings();
    renderOverlaps();
    byId('watch').hidden=false;
    setupLayers();
    graphSuggestions();
    if (findings.length) {
      activeTopic='@combined';
      applySearch(discoveryGraph(findings[0]),false);
    } else render('@combined');
    input.addEventListener('input',()=>{ trail.length = 0; render(); });
    byId('clear').onclick = () => { trail.length = 0; input.value = ''; render(); input.focus(); };
    if (showGlobe()) {
      if (automatic) return;
      byId('orbitName').focus({preventScroll:true});
      (home || byId('reportGlobe')).scrollIntoView({block:'start'});
      return;
    }
    if (automatic) return;
    const start = picks.length || combined() ? byId('mapTitle') : byId('findTitle');
    start.focus({preventScroll:true});
    (picks.length || combined() ? map : start).scrollIntoView({block:'start'});
  }
  // Only a foreground homepage visit may start a batch. Never poll or retry.
  if (home && restored?.auto && !location.hash && choices.hidden && window.top===window) {
    function startSaved() {
      if (document.visibilityState!=='visible') return;
      document.removeEventListener('visibilitychange',startSaved);
      if (started || !choices.hidden || location.hash || !restored?.auto) return;
      try {
        const saved=readChoices(localStorage.getItem(preferenceKey));
        if (!saved?.auto || saved.until!==restored.until || saved.ids.join()!==selected().join()) {
          restoreChoices();
          return;
        }
        const last=localStorage.getItem(lastKey);
        if (!autoEligible(saved,last===null?null:Number(last))) {
          byId('quickNames').textContent+=' · Automatic checks are limited to once a minute.';
          return;
        }
        localStorage.setItem(lastKey,String(Date.now()));
      } catch { return; }
      loadReports(true);
    }
    document.addEventListener('visibilitychange',startSaved);
    startSaved();
  }
}
