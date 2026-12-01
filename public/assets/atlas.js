async function openAtlas(){
const el = id => document.getElementById(id);
const params=new URLSearchParams(location.search);
const requestedMode=params.get('data');
const mode=['ioc','cve','family','source'].includes(requestedMode)?requestedMode:'source';
const familyMode=mode==='family';
const sourceMode=mode==='source';
const byFeed=sourceMode||familyMode;
const collections=new Map();
let snapshotDate='';
function add(key,item){
 if(!collections.has(key))collections.set(key,[]);
 collections.get(key).push(item);
}
const response=await fetch(byFeed?'collections/observables.jsonl':'group_evidence.json');
if(!response.ok)throw new Error('Collection unavailable');
let atlasGroups=Object.create(null);
if(byFeed){
 for(const line of (await response.text()).split(/\r?\n/)){
  if(!line.trim())continue;
  const row=JSON.parse(line);
  const feeds=[...new Set(String(row.source||'').split(',').map(s=>s.trim()).filter(Boolean))];
  const item={id:row.indicator,type:row.type.toUpperCase(),date:row.last_seen?.slice(0,10)||'Unavailable',feeds};
  if(sourceMode){for(const feed of feeds)add(feed,item)}
  else if(feeds.includes('malwarebazaar_recent') && row.context?.startsWith('MalwareBazaar: ')){
   const name=row.context.slice('MalwareBazaar: '.length).trim();
   if(name)add(name,item);
  }
 }
}else{
 const data=await response.json();
 snapshotDate=data.generated_at?.slice(0,10)||'Unavailable';
 for(const [field,rows] of [['ioc',data.iocs||[]],['cve',data.cves||[]]]){
  for(const row of rows){
   const item={id:field==='ioc'?row.indicator:row.cve_id,type:field==='ioc'?row.type.toUpperCase():'CVE'};
   for(const name of row.groups||[]){
    atlasGroups[name]??={ioc:[],cve:[]};
    atlasGroups[name][field].push(item);
    if(field===mode)add(name,item);
   }
  }
 }
}
const names=[...collections.keys()].sort();
if(!names.length)throw new Error('Empty collection');
const group=names.includes(params.get('group'))?params.get('group'):names[0];
const real=true;
const hubLabel=real?group:'Demo family';
el('dataset').value=mode;el('hubKind').textContent=sourceMode?'Feed':familyMode?'Malware family':'Group';
el('groupLabel').hidden=!real;
for(const name of names)el('groupChoice').add(new Option(name,name));
if(real)el('groupChoice').value=group;
function navigate(data,name){
 const url=new URL(location.href);
 url.searchParams.delete('record');url.searchParams.delete('page');url.searchParams.set('data',data);
 if(name)url.searchParams.set('group',name);else url.searchParams.delete('group');
 location.href=url.href;
}
el('dataset').onchange=e=>navigate(e.target.value,group);
el('groupChoice').onchange=e=>navigate(mode,e.target.value);
const sourceRows=collections.get(group);
const pageSize=8;
const page=Math.min(Math.max(0,parseInt(params.get('page'),10)||0),Math.floor((sourceRows.length-1)/pageSize));
function recordUrl(id,index){
 const url=new URL(location.href);
 url.searchParams.set('data',mode);
 if(real)url.searchParams.set('group',group);
 url.searchParams.set('record',id);
 url.searchParams.set('page',Math.floor(index/pageSize));
 return url;
}
function searchable(value){return value.toLowerCase().replaceAll('[.]','.')}
el('findRecord').oninput=()=>{
 const hits=el('hits');
 hits.replaceChildren();
 const query=searchable(el('findRecord').value.trim());
 if(!query)return;
 let count=0;
 sourceRows.forEach((row,index)=>{
  if(!searchable(row.id).includes(query))return;
  count++;
  if(count>5)return;
  const link=document.createElement('a');
  link.href=recordUrl(row.id,index);link.textContent=row.id;hits.append(link);
 });
 const message=document.createElement('small');
 message.textContent=count>5?'First 5 of '+count+' matches':count===0?'No matching records.':'';
 hits.prepend(message);
};
async function copySelection(link){
 const id=el('record').value;
 const value=link?recordUrl(id,page*pageSize).href:id;
 try{
  await navigator.clipboard.writeText(value);
  el('copyStatus').textContent=link?'Record link copied.':'Full value copied.';
 }catch{
  prompt('Copy this '+(link?'record link':'indicator value'),value);
 }
}
el('copyId').onclick=()=>copySelection(false);
el('copyUrl').onclick=()=>copySelection(true);
const records=sourceRows.slice(page*pageSize,(page+1)*pageSize).map((r,i)=>{
 const angle=i*2*Math.PI/Math.min(pageSize,sourceRows.length-page*pageSize)-.6;
 return {...r,x:215*Math.cos(angle),y:78*Math.sin(angle),date:r.date||snapshotDate};
});
if(real){
 document.querySelector('.legend').textContent=mode==='cve'?'Reported CVEs':'Reported indicators';
 el('tracks').lastElementChild.remove();
 
 el('date').previousElementSibling.textContent=byFeed?'Record last seen':'Snapshot date';
 el('date').parentElement.previousElementSibling.querySelector('dd').textContent=sourceMode?group:familyMode?'MalwareBazaar':'ransomware.live';
 const pager=el('pageNav');
 const range=document.createElement('span');
 range.textContent=hubLabel+' / '+(page*pageSize+1)+'–'+(page*pageSize+records.length)+' of '+sourceRows.length;pager.append(range);
 for(const [label,n] of [['Previous',page-1],['Next',page+1]]){
  if(n<0||n*pageSize>=sourceRows.length)continue;
  const a=document.createElement('a');const url=new URL(location.href);url.searchParams.set('page',n);url.searchParams.delete('record');
  a.href=url.href;a.textContent=label;pager.append(a,' ');
 }

}
function shortLabel(value){return value.length>29?value.slice(0,12)+"…"+value.slice(-8):value}
const elements = [{data:{id:'hub',label:hubLabel},position:{x:0,y:0}}];
for(const item of records){
  elements.push({data:{id:item.id,label:shortLabel(item.id)},position:{x:item.x,y:item.y},classes:real||item.type==='Domain'?'domain':'ip'});
  elements.push({data:{id:'link-'+item.id,source:'hub',target:item.id}});
  el('record').add(new Option(item.id,item.id));
}
document.querySelector('section').hidden=false;
el('loadState').hidden=true;
const cy = cytoscape({container:el('graph'),elements,layout:{name:'preset',fit:false},autoungrabify:true,boxSelectionEnabled:false,minZoom:.2,maxZoom:4,style:[
  {selector:'node',style:{label:'data(label)',color:'#fff5ee','font-size':16,'text-valign':'top','text-margin-y':-6,'background-color':'#d9ccd6',width:12,height:12}},
  {selector:'.ip',style:{shape:'rectangle','text-valign':'bottom','text-margin-y':6}},
  {selector:'#hub',style:{shape:'roundrectangle',width:126,height:42,'text-valign':'center','text-margin-y':0,'background-color':'#513a53'}},
  {selector:'edge',style:{width:1,opacity:.18,'line-color':'#c3afc0'}},
  {selector:'.current',style:{'background-color':'#ffae83',color:'#ffb38b','font-weight':'bold','border-width':3,'border-color':'#ffc49f'}},
  {selector:'edge.active',style:{opacity:1,width:3,'line-color':'#ffae83'}}
]});
function syncTracks(){
  const p=cy.pan();
  el('tracks').setAttribute('transform','translate('+p.x+' '+p.y+') scale('+cy.zoom()+')');
}
cy.on('viewport',syncTracks);
function fit(){cy.resize();cy.fit(cy.elements(),34);syncTracks()}
new ResizeObserver(fit).observe(el('map'));
function selectRecord(id){
  const item=records.find(row=>row.id===id);
  if(!item)return;
  el('copyStatus').textContent='';
  showConnections(item);
  cy.elements().removeClass('current active');
  cy.getElementById(id).addClass('current');
  const edge=cy.getElementById('link-'+id).addClass('active');
  if(!matchMedia('(prefers-reduced-motion: reduce)').matches){
    edge.stop(true).style('opacity',.25).animate({style:{opacity:1}},{duration:220,complete:()=>edge.removeStyle('opacity')});
  }
  el('record').value=id;el('title').textContent=id;el('date').textContent=item.date;
  el('kind').textContent=item.type;
  el('description').textContent=sourceMode?'This exact indicator is listed by '+item.feeds.length+' '+(item.feeds.length===1?'feed.':'feeds.') :familyMode?'MalwareBazaar lists this sample under '+group+'.':real?'Ransomware.live reports this '+item.type+' in association with '+group+'.':'Sample feed reported this '+item.type.toLowerCase()+' with the Demo family tag.';
}
function relatedGroups(id){
 const field=mode==='cve'?'cve':'ioc';
 return Object.keys(atlasGroups).filter(name=>atlasGroups[name][field].some(r=>r.id===id));
}
function showConnections(item){
 const panel=el('links');
 panel.replaceChildren();
 if(byFeed){
  const heading=document.createElement('b');heading.textContent='Feeds listing this IOC';panel.append(heading);
  for(const feed of item.feeds){
   const line=document.createElement('div');line.textContent=feed;panel.append(line);
  }
  return;
 }
 function link(label,data,name,id){
  const a=document.createElement('a'),url=new URL(location.href);
  url.searchParams.set('data',data);url.searchParams.set('group',name);
  const index=id?atlasGroups[name][data].findIndex(row=>row.id===id):-1;
  url.searchParams.set('page',Math.max(0,Math.floor(index/pageSize)));
  if(id)url.searchParams.set('record',id);else url.searchParams.delete('record');
  a.href=url.href;a.textContent=label;panel.append(a,document.createElement('br'));
 }
 const matches=relatedGroups(item.id);
 if(matches.length){
  const label=document.createElement('b');label.textContent='Reported ransomware groups';panel.append(label,document.createElement('br'));
  for(const name of matches)link(name,mode==='cve'?'cve':'ioc',name,item.id);
 }else if(familyMode){panel.textContent='No exact group-linked IOC match in this snapshot.'}
 if(!familyMode){
  const other=mode==='ioc'?'cve':'ioc';
  const count=atlasGroups[group][other].length;
  if(count)link(count+' '+(other==='ioc'?'IOCs':'CVEs')+' reported for '+group,other,group);
 }
}
cy.on('tap','node',event=>selectRecord(event.target.id()));
el('record').onchange=event=>selectRecord(event.target.value);
function zoom(factor){cy.zoom({level:cy.zoom()*factor,renderedPosition:{x:cy.width()/2,y:cy.height()/2}})}
el('plus').onclick=()=>zoom(1.3);el('minus').onclick=()=>zoom(1/1.3);el('reset').onclick=fit;
function theme(night){document.body.classList.toggle('night',night);el('theme').textContent=night?'Switch to day':'Switch to night'}
let savedTheme;
try { savedTheme = localStorage.getItem('meridian.theme'); } catch {}
theme(savedTheme ? savedTheme==='night' : matchMedia('(prefers-color-scheme: dark)').matches);
el('theme').onclick=()=>{
  const night = !document.body.classList.contains('night');
  theme(night);
  try { localStorage.setItem('meridian.theme',night?'night':'day'); } catch {}
};

const space = el('space');
const scene = el('scene');
let yaw = -15, pitch = 17, scale = 1;
const markers = [];
function part(parent, cls, tag = 'div') {
  const node = document.createElement(tag);
  node.className = cls;
  parent.append(node);
  return node;
}
for (const [type, radius, tilt, roll] of (real?[['Reported',180,53,-18]]:[['Domain',165,55,-18],['IP address',205,-57,15]])) {
  const plane = part(scene,'plane' + (real || type === 'Domain' ? '' : ' ip'));
  plane.style.transform = 'rotateZ('+roll+'deg) rotateX('+tilt+'deg)';
  const ring = part(plane,'ring');
  Object.assign(ring.style,{width:2*radius+'px',height:2*radius+'px',left:-radius+'px',top:-radius+'px'});
  records.filter(r=>real||r.type===type).forEach((record,i)=>{
    const angle = real?i*360/records.length-35:(type === 'Domain' ? -28 : -58) + i*180;
    const rad = angle*Math.PI/180;
    const spoke = part(plane,'spoke');
    spoke.style.width = radius+'px';
    spoke.style.transform = 'rotate('+angle+'deg)';
    const anchor = part(plane,'anchor');
    anchor.style.transform = 'translate('+radius*Math.cos(rad)+'px,'+radius*Math.sin(rad)+'px)';
    const button = part(anchor,'marker','button');
    button.textContent = shortLabel(record.id);
    button.title=record.id;button.setAttribute('aria-label',record.id);
    button.onclick = ()=>{
      selectRecord(record.id);
      focusOrbit(roll);
    };
    markers.push({button,spoke,tilt,roll,id:record.id});
  });
}
const hub = part(scene,'hub');
hub.textContent = hubLabel;
function renderSpace(){
  const size = Math.min(space.clientWidth/610,space.clientHeight/380,1.55)*scale;
  scene.style.transform = 'scale('+size+') rotateX('+pitch+'deg) rotateY('+yaw+'deg)';
  const face = 'rotateY('+(-yaw)+'deg) rotateX('+(-pitch)+'deg) translate(-50%,-50%)';
  hub.style.transformOrigin = '0 0';
  hub.style.transform = face;
  for(const m of markers){
    m.button.style.transform = 'rotateX('+(-m.tilt)+'deg) rotateZ('+(-m.roll)+'deg) '+face;
    const selected = m.id===el('record').value;
    m.button.setAttribute('aria-pressed',String(selected));
    m.spoke.hidden = !selected;
  }
}
el('record').onchange = event=>{
  selectRecord(event.target.value);
  if(!space.hidden)focusOrbit(markers.find(marker=>marker.id===event.target.value).roll);
};
new MutationObserver(renderSpace).observe(el('title'),{childList:true});
new ResizeObserver(renderSpace).observe(space);
function rotate(dx,dy){
  cancelAnimationFrame(cameraFrame);
  yaw += dx;
  pitch = Math.max(-75,Math.min(75,pitch+dy));
  renderSpace();
}
let cameraFrame;
function focusOrbit(roll){
  cancelAnimationFrame(cameraFrame);
  const delta = ((-roll-yaw)%360+540)%360-180;
  const startYaw = yaw, startPitch = pitch;
  const start = performance.now();
  const duration = matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 300;
  function step(now){
    const progress = duration ? Math.min(1,(now-start)/duration) : 1;
    const eased = 1-Math.pow(1-progress,3);
    yaw = startYaw+delta*eased;
    pitch = startPitch+(17-startPitch)*eased;
    renderSpace();
    if(progress<1)cameraFrame=requestAnimationFrame(step);
  }
  step(start);
}
let drag;
space.onpointerdown = e=>{
  if(e.target.closest('button'))return;
  drag={x:e.clientX,y:e.clientY};
  space.setPointerCapture(e.pointerId);
};
space.onpointermove = e=>{
  if(!drag)return;
  rotate((e.clientX-drag.x)*.45,(drag.y-e.clientY)*.45);
  drag={x:e.clientX,y:e.clientY};
};
space.onlostpointercapture = ()=>{drag=null};
space.onkeydown = e=>{
  const offsets={ArrowLeft:[-8,0],ArrowRight:[8,0],ArrowUp:[0,8],ArrowDown:[0,-8]};
  if(offsets[e.key]){e.preventDefault();rotate(...offsets[e.key])}
};
function setDepth(enabled){
  cancelAnimationFrame(cameraFrame);
  space.hidden = !enabled;
  el('graph').style.visibility = space.hidden?'visible':'hidden';
  el('hint').hidden = space.hidden;

  el('flat').setAttribute('aria-pressed',String(!enabled));
  el('depth').setAttribute('aria-pressed',String(enabled));
  if(!space.hidden)renderSpace();
};
function chooseDepth(enabled){
 setDepth(enabled);
 try{sessionStorage.setItem('meridian.depth',enabled?'3d':'2d')}catch{}
}
el('flat').onclick=()=>chooseDepth(false);
el('depth').onclick=()=>chooseDepth(true);
function changeZoom(factor){
  if(space.hidden){zoom(factor);return}
  scale=Math.min(3,Math.max(.45,scale*factor));
  renderSpace();
}
el('plus').onclick=()=>changeZoom(1.2);
el('minus').onclick=()=>changeZoom(1/1.2);
el('reset').onclick=()=>{
  if(space.hidden){fit();return}
  cancelAnimationFrame(cameraFrame);
  yaw=-15;pitch=17;scale=1;renderSpace();
};
el('graph').style.visibility='hidden';
selectRecord(records.find(row=>row.id===params.get('record'))?.id||records[0].id);
fit();
renderSpace();

try{if(sessionStorage.getItem('meridian.depth')==='2d')setDepth(false)}catch{}

}
openAtlas().catch(()=>{const status=document.getElementById("loadState");status.hidden=false;status.textContent="This collection is unavailable. Choose another collection or reload to retry.";document.querySelector("section").hidden=true;document.getElementById("dataset").onchange=e=>location.assign("?data="+encodeURIComponent(e.target.value));});
