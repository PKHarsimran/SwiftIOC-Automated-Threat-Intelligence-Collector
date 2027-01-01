'use strict';

// Manually reviewed advisory references. Neither a KEV flag nor a shared file
// authorizes a named relationship. Keep each claim scoped to its own source.
function advisoryTopics(index=typeof attackIndex==='undefined'?[]:attackIndex) {
  const cisa='https://www.cisa.gov/sites/default/files/';
  const entries=[
    {name:'RansomHub',kind:'Ransomware affiliates',source:'FBI / CISA · AA24-242A',
      evidence:'The advisory lists these flaws among exploits observed in RansomHub activity.',
      url:'https://www.ic3.gov/CSA/2024/240829.pdf',
      related:'RansomHub · EDRKillShifter',
      refs:[['CVE-2017-0144',5],['CVE-2023-3519',4],['CVE-2023-27997',4],['CVE-2023-46604',4]]},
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
      evidence:'The advisory reports these Cisco flaws in Akira initial access activity.',
      url:cisa+'2024-04/aa24-109a-stopransomware-akira-ransomware_2.pdf',
      related:'Akira · Cisco Talos',
      refs:[['CVE-2020-3259',2],['CVE-2023-20269',2]]},
    {name:'LockBit 3.0',kind:'Ransomware affiliates',source:'CISA · AA23-325A',
      evidence:'The advisory reports LockBit affiliates exploiting Citrix Bleed.',
      url:cisa+'2023-11/aa23-325a_lockbit_3.0_ransomware_affiliates_exploit_cve-2023-4966_citrix_bleed_vulnerability_0.pdf',
      refs:[['CVE-2023-4966',2]]}
  ];
  const reviewed=entries.map(t=>({...t,rows:new Map(t.refs.map(([key,page])=>
    [key,{key,kind:'CVE',publisher:t.source,link:page?t.url+'#page='+page:t.url}]))}));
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
  return [...reviewed,...auto.values()];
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
