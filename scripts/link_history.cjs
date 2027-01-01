'use strict';

// Compare public pairs only. Keep a digest after a pair leaves the index so
// a temporary upstream outage cannot generate a fresh wave of "new" matches.
const {createHash}=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const digest=value=>createHash('sha256').update(value).digest('hex');
function track(topics,previous,today) {
  const history={}, recent={};
  const cutoff=new Date(Date.parse(today)-6*86400000).toISOString().slice(0,10);
  if (previous!==null) {
    if (previous?.version!==1 || !previous.pairs || !Object.keys(previous.pairs).length)
      throw Error('Invalid published link history');
    for (const [key,day] of Object.entries(previous.pairs)) {
      if (!/^[a-f0-9]{64}$/.test(key) || typeof day!=='string' || (day!=='' &&
        (!/^\d{4}-\d\d-\d\d$/.test(day) || day>today || new Date(day).toISOString().slice(0,10)!==day)))
        throw Error('Invalid link history entry');
      history[key]=day;
    }
  }
  for (const topic of topics) for (const id of topic.rows.keys()) {
    const pair=JSON.stringify([topic.name,id]);
    const key=digest(pair.toLowerCase());
    // Existing pairs predate tracking. Seed only individually dated additions.
    const day=history[key]??(previous?today:topic.reviewedOn || '');
    history[key]=day;
    if (day>=cutoff && day<=today) recent[pair]=day;
  }
  return {state:{version:1,pairs:history},recent};
}
async function main(){
  const folder=path.resolve('_site');
  const asset=path.join(folder,'advisories.js');
  const {advisoryTopics}=require(asset);
  const response=await fetch('https://harsim.ca/SwiftIOC-Automated-Threat-Intelligence-Collector/link-history.json',{
    redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000)
  });
  if (response.status!==200 && response.status!==404) throw Error('History unavailable');
  let previous=response.status===404?null:await response.json();
  // First deployment only. Read the old JSON literal as data, never execute
  // remote code. Existing pairs have no known first-seen date.
  if (!previous) {
    const old=await fetch(new URL('advisories.js',response.url),{redirect:'error',signal:AbortSignal.timeout(15000)});
    const literal=old.ok && (await old.text()).match(/^const attackIndex=(\[.*\]);$/m);
    if (literal) {
      const prior=advisoryTopics(JSON.parse(literal[1])).filter(t=>!t.reviewedOn);
      previous=track(prior,null,new Date().toISOString().slice(0,10)).state;
    }
  }
  const {state,recent}=track(advisoryTopics(),previous,new Date().toISOString().slice(0,10));
  fs.writeFileSync(path.join(folder,'link-history.json'),JSON.stringify(state));
  fs.appendFileSync(asset,'\nconst recentLinks='+JSON.stringify(recent)+';\n');
  const version=digest(fs.readFileSync(asset)).slice(0,16);
  for (const page of ['index.html','groups.html','ioc.html']) {
    const file=path.join(folder,page);
    fs.writeFileSync(file,fs.readFileSync(file,'utf8').replace(/advisories\.js\?v=[a-f0-9]+/,'advisories.js?v='+version));
  }
  console.log(Object.keys(recent).length+' connections added to SwiftIOC in the last seven days');
}
if (require.main===module) main().catch(error=>{console.error(error.message);process.exitCode=1;});
module.exports={track};
