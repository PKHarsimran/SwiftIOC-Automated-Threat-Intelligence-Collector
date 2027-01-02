'use strict';

// Manually reviewed advisory references. Neither a KEV flag nor a shared file
// authorizes a named relationship. Keep each claim scoped to its own source.
function advisoryTopics(index=typeof attackIndex==='undefined'?[]:attackIndex,
    recent=typeof recentLinks==='undefined'?{}:recentLinks,
    federal=typeof federalIndex==='undefined'?[]:federalIndex) {
  const cisa='https://www.cisa.gov/sites/default/files/';
  const advisory='https://www.cisa.gov/news-events/cybersecurity-advisories/';
  const entries=[
    {name:'Play',kind:'Ransomware group',source:'FBI / CISA · AA23-352A',
      evidence:'The advisory identifies these FortiOS and Exchange flaws as ways Play gained access.',
      url:advisory+'aa23-352a',
      refs:[['CVE-2018-13379'],['CVE-2020-12812'],['CVE-2022-41040'],['CVE-2022-41082']]},
    {name:'Hive',kind:'Ransomware group',source:'FBI / CISA · AA22-321A',
      evidence:'The agencies describe Hive using these flaws to access FortiOS or Exchange servers.',
      url:'https://www.ic3.gov/CSA/2022/221117.pdf',
      refs:[['CVE-2020-12812',2],['CVE-2021-31207',2],['CVE-2021-34473',2],['CVE-2021-34523',2],['CVE-2021-42321',6]]},
    {name:'Black Basta',kind:'Ransomware affiliates',source:'FBI / CISA · AA24-131A',
      evidence:'The advisory reports that Black Basta affiliates used these flaws to gain access or increase their permissions.',
      url:'https://www.ic3.gov/CSA/2024/240511.pdf',
      refs:[['CVE-2024-1709',5],['CVE-2020-1472',3],['CVE-2021-42278',3],['CVE-2021-42287',3]]},
    {name:'Cuba',kind:'Ransomware group',source:'FBI / CISA · AA22-335A',
      evidence:'The agencies describe Cuba using these Windows flaws to gain more control after gaining access.',
      url:advisory+'aa22-335a',refs:[['CVE-2022-24521'],['CVE-2020-1472']]},
    {name:'FormBook',kind:'Malware',source:'CISA · AA22-216A',
      evidence:'CISA describes FormBook updates designed to exploit this flaw. This describes a capability, not a specific attack.',
      url:advisory+'aa22-216a',refs:[['CVE-2021-40444']]},
    {name:'Ghost (Cring)',kind:'Ransomware group',source:'FBI / CISA · AA25-050A',reviewedOn:'2027-01-01',
      evidence:'The FBI observed Ghost targeting exposed software through these flaws. The Exchange flaws were part of a chain.',
      url:'https://www.ic3.gov/CSA/2025/250219.pdf',
      refs:[['CVE-2018-13379',2],['CVE-2010-2861',2],['CVE-2009-3960',2],['CVE-2019-0604',2],
        ['CVE-2021-34473',2],['CVE-2021-34523',2],['CVE-2021-31207',2]]},
    {name:'Medusa Group',kind:'Ransomware group',source:'FBI / CISA · AA25-071A',reviewedOn:'2027-01-01',
      evidence:'The advisory identifies these flaws as routes Medusa actors used to gain access.',
      url:'https://www.ic3.gov/CSA/2026/260818.pdf',
      refs:[['CVE-2024-1709',6],['CVE-2023-48788',6],['CVE-2025-10035',6],['CVE-2026-1731',6]]},
    {name:'CL0P',kind:'Ransomware group',source:'FBI / CISA · AA23-158A',reviewedOn:'2027-01-01',
      evidence:'The advisory links CL0P campaigns to flaws in file transfer software.',
      url:'https://www.ic3.gov/CSA/2023/230607.pdf',
      refs:[['CVE-2023-34362',1],['CVE-2023-0669',2]]},
    {name:'Androxgh0st',kind:'Malware',source:'FBI / CISA · AA24-016A',reviewedOn:'2027-01-01',
      evidence:'The advisory describes exploitation of this flaw in activity associated with Androxgh0st.',
      url:'https://www.ic3.gov/CSA/2024/240116.pdf',
      refs:[['CVE-2017-9841',9]]},
    {name:'RansomHub',kind:'Ransomware affiliates',source:'FBI / CISA · AA24-242A',
      evidence:'The advisory lists these flaws among exploits observed in RansomHub activity.',
      url:'https://www.ic3.gov/CSA/2024/240829.pdf',
      related:'RansomHub · EDRKillShifter',
      refs:[['CVE-2017-0144',5],['CVE-2023-3519',4],['CVE-2023-27997',4],['CVE-2023-46604',4],
        ['CVE-2023-22515',4],['CVE-2023-46747',5],['CVE-2023-48788',5],['CVE-2020-1472',5]]},
    {name:'Sorry',kind:'Ransomware family',source:'Unit 42 · NemesIIS',
      evidence:'Unit 42 observed ransomware deployed through this flaw. The ransom note and file extension matched the Sorry family.',
      url:'https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/',
      refs:[['CVE-2026-142748']]},
    {name:'Truebot',kind:'Malware',source:'CISA · AA23-187A',
      evidence:'The advisory documents exploitation of this flaw to deliver Truebot.',
      url:cisa+'2023-07/aa23-187a-increased-truebot-activity-infects-us-and-canada-based-networks_2.pdf',
      refs:[['CVE-2022-31199',2]]},
    {name:'WannaCry',kind:'Ransomware family',source:'DHS · WannaCry fact sheet',
      evidence:'DHS lists this flaw among those associated with WannaCry exploits.',
      url:cisa+'FactSheets/NCCIC%20ICS_FactSheet_WannaCry_Ransomware_S508C.pdf',
      refs:[['CVE-2017-0144',2]]},
    {name:'Akira',kind:'Ransomware group',source:'FBI / CISA · AA24-109A',
      evidence:'The updated advisory lists these flaws in its account of how Akira gained access.',
      url:'https://www.ic3.gov/CSA/2025/251113.pdf',
      related:'Akira · Cisco Talos',
      refs:[['CVE-2020-3259',5],['CVE-2023-20269',5],['CVE-2024-40766',5],['CVE-2023-27532',5],
        ['CVE-2024-40711',5]]},
    {name:'LockBit 3.0',kind:'Ransomware affiliates',source:'CISA · AA23-325A',
      evidence:'The advisory reports LockBit affiliates exploiting Citrix Bleed.',
      url:cisa+'2023-11/aa23-325a_lockbit_3.0_ransomware_affiliates_exploit_cve-2023-4966_citrix_bleed_vulnerability_0.pdf',
      refs:[['CVE-2023-4966',2]]}
  ];
  const reviewed=entries.map(t=>{
    // AA identifiers preserve the original year even when the PDF is revised.
    const issue=t.source.match(/AA(\d{2})-\d{3}[A-Z]$/);
    const rows=new Map(t.refs.map(([key,page])=>
      [key,{key,kind:'CVE',publisher:t.source,link:page?t.url+'#page='+page:t.url}]));
    return {...t,archiveYear:issue?'20'+issue[1]:null,rows};
  });
  const auto=new Map();
  for (const [code,name,id,technique,ransom] of index) {
    if (reviewed.some(t=>t.name.toLowerCase()===name.toLowerCase() && t.rows.has(id))) continue;
    const group=code.startsWith('G');
    const url='https://attack.mitre.org/'+(group?'groups':'software')+'/'+code+'/';
    if (!auto.has(code)) auto.set(code,{name,automatic:true,url,source:'MITRE ATT&CK · '+code,
      kind:group?(ransom?'Ransomware group':'Threat group'):(ransom?'Ransomware family':'Malware'),
      evidence:'Automatically matched to a cited ATT&CK entry. Check the source for the original context.',
      rows:new Map()});
    auto.get(code).rows.set(id,{key:id,kind:'CVE',publisher:'MITRE ATT&CK',technique,
      link:url+'#techniques'});
  }
  const topics=[...reviewed,...auto.values()];
  // Fold in citations per pair. A second advisory cannot create a second
  // sighting or transfer a claim to a different flaw in the same product.
  for (const [agency,subject,kind,url,id,page,archived] of federal) {
    // A reviewed single-subject PDF may use a longer display name.
    const name=reviewed.find(t=>t.url===url &&
      t.name.split(' (')[0].replace(/ Group$/,'').toLowerCase()===subject.toLowerCase())?.name || subject;
    const year=archived?(agency==='FBI'?url.split('/').at(-2):'20'+url.split('/').pop().slice(2,4)):null;
    const source=agency+(archived?' archive':'')+' · '+url.split('/').pop().replace('.pdf','').toUpperCase();
    const link=page?url+'#page='+page:url;
    const same=topics.find(t=>t.name.toLowerCase()===name.toLowerCase() && t.rows.has(id));
    if (same) {
      const row=same.rows.get(id);
      if (year) row.archiveYear=year;
      if (row.link!==link && !row.also?.some(ref=>ref.link===link)) (row.also??=[]).push({source,link});
      continue;
    }
    let topic=topics.find(t=>t.agency===agency && t.url===url && t.name===name);
    if (!topic) {
      topic={name,kind,url,source,agency,archiveYear:year,automatic:true,rows:new Map(),
        evidence:'Auto match · '+agency+' describes activity involving '+name+' and the listed flaw. Check the original advisory for context.'};
      topics.push(topic);
    }
    topic.rows.set(id,{key:id,kind:'CVE',publisher:source,link});
  }
  for (const topic of topics) {
    topic.fresh=new Set();
    for (const [key,row] of topic.rows) {
      const added=recent[JSON.stringify([topic.name,key])];
      if (!added) continue;
      row.added=added;
      topic.fresh.add(key);
      if (!topic.latest || added>topic.latest) topic.latest=added;
    }
  }
  return topics.sort((a,b)=>(b.latest || '').localeCompare(a.latest || '') || Number(!!b.agency)-Number(!!a.agency));

}

function advisorySelection(hash,topics) {
  const [view,params]=hash.split('?');
  if (view!=='#cve-links') return null;
  const query=new URLSearchParams(params);
  const key=query.get('id');
  const related=topics.filter(t=>t.rows.has(key));
  const topic=related.find(t=>t.name===query.get('report')) || related[0];
  return topic ? {key,report:topic.name} : {};
}

if (typeof document==='undefined') module.exports={advisoryTopics,advisorySelection};
