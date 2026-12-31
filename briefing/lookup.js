'use strict';

const validCve = key => /^CVE-\d{4}-\d{4,19}$/.test(key);
function prepareCatalog(data) {
  const date=data.dateReleased.slice(0,10);
  const validDate=value=>/^\d{4}-\d{2}-\d{2}$/.test(value) &&
    new Date(value).toISOString().slice(0,10)===value;
  if (!validDate(date) || !Array.isArray(data.vulnerabilities)) throw Error();
  const records=new Map();
  for (const row of data.vulnerabilities) {
    if (!validCve(row.cveID) || !validDate(row.dateAdded) || row.dateAdded>date ||
        records.has(row.cveID)) throw Error();
    records.set(row.cveID,row);
  }
  if (!records.size || records.size!==data.count) throw Error();
  const items=[...records.values()].sort((a,b)=>b.dateAdded.localeCompare(a.dateAdded) ||
    a.cveID.localeCompare(b.cveID));
  return {records,items,date};
}

function filterCatalog(items,term,linked,from,until) {
  const words=term.trim().toLowerCase().split(/\s+/);
  return items.filter(row=>{
    if ((from && row.dateAdded<from) || (until && row.dateAdded>until)) return false;
    if (linked && row.knownRansomwareCampaignUse!=='Known') return false;
    if (validCve(term.trim().toUpperCase())) return row.cveID===term.trim().toUpperCase();
    const text=[row.cveID,row.vendorProject,row.product].join(' ').toLowerCase();
    return words.every(word=>text.includes(word));
  });
}

function weeklySignal(values) {
  if (values.length!==8 || !values.every(n=>Number.isSafeInteger(n) && n>=0)) return null;
  const median=values.slice(0,7).sort((a,b)=>a-b)[3];
  const count=values[7];
  return {median,count,unusual:count>=Math.max(2*median,median+5)};
}
function productKey(row) {
  return typeof row.vendorProject==='string' && row.vendorProject.trim() &&
    typeof row.product==='string' && row.product.trim() ?
    JSON.stringify([row.vendorProject,row.product]) : '';
}
if (typeof document==='undefined') module.exports={prepareCatalog,filterCatalog,weeklySignal,productKey};
else {
  const get=id=>document.getElementById(id);
  const dialog=get('catalog'), query=get('catalogQuery'), period=get('catalogPeriod');
  const linked=get('catalogLinked'), status=get('catalogStatus'), list=get('catalogRows');
  const retry=get('catalogRetry'), pages=get('catalogPages'), note=get('catalogNote');
  const size=6;
  let pending, catalog, matches=[], page=0, week;
  const watchKey='swiftIOC.products.v1';
  const watched=new Set(), toggle=get('watchOnly'), watchNotice=get('watchNotice');
  let watching=false;
  try {
    const saved=JSON.parse(localStorage.getItem(watchKey) || '[]');
    if (Array.isArray(saved)) for (const pair of saved) {
      if (!Array.isArray(pair) || pair.length!==2) continue;
      const key=productKey({vendorProject:pair[0],product:pair[1]});
      if (key) watched.add(key);
    }
  } catch { /* In-memory watchlists also work in restricted browsers. */ }
  function watchControls() {
    toggle.hidden=false;
    toggle.textContent='Watchlist · '+watched.size;
    toggle.setAttribute('aria-pressed',String(watching));
    get('watchManager').hidden=!watching;
    if (get('myWatch')) {
      get('myWatch').hidden=false;
      get('myWatch').textContent='My watchlist'+(watched.size?' · '+watched.size:'');
    }
    const saved=get('savedProducts');
    saved.replaceChildren();
    if (!watching) return;
    for (const key of watched) {
      const name=JSON.parse(key).join(' · ');
      const remove=add(saved,'button',name+' ×');
      remove.setAttribute('aria-label','Remove '+name);
      remove.onclick=()=>{ changeWatch(key); toggle.focus(); };
    }
  }
  function changeWatch(key) {
    if (watched.has(key)) watched.delete(key);
    else watched.add(key);
    try {
      if (watched.size) localStorage.setItem(watchKey,JSON.stringify([...watched].map(k=>JSON.parse(k))));
      else localStorage.removeItem(watchKey);
      watchNotice.textContent=watched.size?'Watchlist saved on this browser.':'Watchlist cleared.';
    } catch { watchNotice.textContent='Storage unavailable. Changes apply to this tab only.'; }
    watchControls();
    if (watching) refresh();
  }
  toggle.onclick=()=>{
    watching=!watching;
    watchControls();
    refresh();
  };
  watchControls();
  if (get('myWatch')) get('myWatch').onclick=()=>{
    watching=true;
    query.value='';
    linked.checked=false;
    period.value='all';
    watchControls();
    dialog.showModal();
    browse();
  };
  // Share a single download between the ID check and all browsing modes.
  function download() {
    if (!pending) pending=fetch('https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
      {credentials:'omit',redirect:'error',referrerPolicy:'no-referrer',cache:'no-store',signal:AbortSignal.timeout(25000)})
      .then(response=>{
        if (!response.ok) throw Error();
        return response.json();
      }).then(prepareCatalog).then(data=>{
        document.dispatchEvent(new CustomEvent('catalogReady',{detail:data}));
        return data;
      }).catch(error=>{pending=null;throw error;});
    return pending;
  }
  // The optional discovery view shares the same in-tab request and retry policy.
  if (get('loadProducts')) {
    const button=get('loadProducts'), message=get('productStatus');
    button.onclick=async()=>{
      button.disabled=true;
      message.textContent='Checking CISA additions…';
      try {
        await download();
      } catch {
        button.disabled=false;
        message.textContent='Catalog unavailable. Try again.';
      }
    };
  }
  function add(parent,tag,text) {
    const node=document.createElement(tag);
    node.textContent=text;
    parent.append(node);
    return node;
  }
  const citations=advisoryTopics();
  function globeLink(parent,topic,key,text) {
    const params=new URLSearchParams({id:key,report:topic.name});
    const link=add(parent,'a',text);
    link.href='ioc.html#cve-links?'+params;
    link.setAttribute('aria-label','Show '+topic.name+' and '+key+' on the globe');
    return link;
  }
  if (get('namedLinks')) {
    const reports=citations.filter(t=>t.kind.startsWith('Ransomware'));
    const counts=new Map();
    for (const report of reports) for (const key of report.rows.keys())
      counts.set(key,(counts.get(key)||0)+1);
    get('citationCount').textContent=reports.length+' advisories · '+counts.size+' unique flaws';
    for (const topic of reports) {
      const card=add(get('citationRows'),'article','');
      const header=add(card,'div','');
      add(header,'h3',topic.name);
      add(header,'small',topic.kind);
      add(card,'p',topic.evidence);
      const links=add(card,'div','');
      links.className='citedFlaws';
      for (const key of topic.rows.keys()) {
        const link=globeLink(links,topic,key,key);
        if (counts.get(key)>1) {
          const peers=reports.filter(other=>other!==topic && other.rows.has(key));
          add(link,'small','Also cited for '+peers.map(t=>t.name).join(', '));
        }
      }
      const source=add(card,'a',topic.source+' ↗');
      source.href=topic.url;
      source.target='_blank';
      source.rel='noopener noreferrer';
    }
    get('namedLinks').hidden=false;
  }
  function renderPage() {
    const start=page*size, end=Math.min(start+size,matches.length);
    list.replaceChildren();
    dialog.querySelector('.catalogBody').scrollTop=0;
    dialog.scrollTop=0;
    status.textContent=matches.length ? (start+1)+'–'+end+' of '+matches.length.toLocaleString()+' flaws · Newest first' :
      'No entries match these filters. An absence from this list does not establish safety.';
    for (const row of matches.slice(start,end)) {
      const item=add(list,'details','');
      item.open=matches.length===1;
      const summary=add(item,'summary','');
      const name=add(summary,'span','');
      add(name,'b',[...new Set([row.vendorProject,row.product].filter(Boolean))].join(' · ') || row.cveID);
      add(name,'small',row.cveID+' · Added '+row.dateAdded);
      if (row.knownRansomwareCampaignUse==='Known') add(name,'em','Ransomware use reported');
      const key=productKey(row);
      if (key) {
        const button=add(item,'button','');
        button.className='watchProduct';
        button.dataset.product=key;
        const paint=()=>{
          button.textContent=watched.has(key)?'✓ Watching · Remove':'＋ Watch product';
          button.setAttribute('aria-pressed',String(watched.has(key)));
        };
        paint();
        button.onclick=()=>{
          changeWatch(key);
          if (watching) return toggle.focus();
          paint();
          for (const other of list.querySelectorAll('.watchProduct')) {
            if (other.dataset.product===key) {
              other.textContent=button.textContent;
              other.setAttribute('aria-pressed',String(watched.has(key)));
            }
          }
        };
      }
      add(item,'p',row.shortDescription || row.vulnerabilityName);
      if (row.requiredAction) {
        add(item,'b','CISA guidance');
        add(item,'p',row.requiredAction);
      }
      if (row.knownRansomwareCampaignUse!=='Known') add(item,'small','Ransomware use unknown');
      const reports=citations.filter(t=>t.rows.has(row.cveID));
      if (reports.length) {
        const links=add(item,'div','');
        links.className='citedFlaws';
        add(links,'b','Cited in');
        for (const report of reports) {
          const link=globeLink(links,report,row.cveID,report.name+' →');
          if (window.swiftAdvisories) link.onclick=e=>{
            if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
            e.preventDefault();
            dialog.close();
            window.swiftAdvisories.open(row.cveID,report.name);
          };
        }
      }
    }
    pages.hidden=matches.length<=size;
    get('catalogPage').textContent=(page+1)+' / '+Math.ceil(matches.length/size);
    get('catalogPrev').disabled=!page;
    get('catalogNext').disabled=end>=matches.length;
  }
  function refresh() {
    if (!catalog) return;
    let from,until;
    if (period.value==='week') {
      from=week.from;
      until=week.until;
    } else if (period.value==='month') {
      until=dialog.dataset.release;
      from=new Date(Date.parse(until)-29*86400000).toISOString().slice(0,10);
    }
    const rows=watching ? catalog.items.filter(row=>watched.has(productKey(row))) : catalog.items;
    matches=filterCatalog(rows,query.value,linked.checked,from,until);
    page=0;
    renderPage();
    if (watching && !watched.size) status.textContent='No saved products yet. Turn off the Watchlist filter to browse software.';
    note.textContent='Catalog released '+catalog.date+'. Dates show when CISA added entries. '+
      (catalog.date!==dialog.dataset.release ? 'This release differs from the briefing dated '+dialog.dataset.release+'. Counts may differ.' : '');
  }
  async function browse() {
    retry.hidden=true;
    status.textContent='Loading the CISA catalog from GitHub…';
    try {
      catalog=await download();
      refresh();
    } catch {
      status.textContent='Unable to load the catalog. Check your connection or open CISA directly.';
      retry.hidden=false;
    }
  }
  for (const button of document.querySelectorAll('[data-browse]')) {
    if (button.dataset.browse!=='evidence') button.hidden=false;
    button.onclick=()=>{
      watching=false;
      watchControls();
      query.value=button.dataset.id || '';
      linked.checked=button.hasAttribute('data-linked-month') || (button.dataset.browse==='week' ?
        get('linkedWeeks')?.getAttribute('aria-pressed')==='true' : document.body.classList.contains('groups'));
      week=document.querySelector('[data-week][aria-pressed=true]')?.dataset;
      if (week) {
        if (period.options.length===2) period.add(new Option('','week'));
        period.options[2].textContent=week.week.split(' · ')[0];
      }
      period.value=button.dataset.browse==='evidence'?'all':button.dataset.browse;
      dialog.showModal();
      browse();
    };
  }
  retry.onclick=browse;
  get('catalogClose').onclick=()=>dialog.close();
  get('catalogClear').onclick=()=>{
    watching=false;
    watchControls();
    query.value='';
    linked.checked=false;
    period.value='all';
    refresh();
    query.focus();
  };
  query.oninput=period.onchange=linked.onchange=refresh;
  get('catalogPrev').onclick=()=>{page--;renderPage();};
  get('catalogNext').onclick=()=>{page++;renderPage();};

  if (get('allWeeks')) {
    const trend=document.querySelector('.trend');
    const all=get('allWeeks'), ransomware=get('linkedWeeks');
    const weeks=[...document.querySelectorAll('[data-week]')];
    let onlyLinked=false;
    function selectWeek(bar) {
      for (const other of weeks) other.setAttribute('aria-pressed',String(other===bar));
      const index=weeks.indexOf(bar);
      const field=onlyLinked?'linked':'count';
      const count=Number(bar.dataset[field]);
      const delta=index ? count-Number(weeks[index-1].dataset[field]) : null;
      const note=get('weekNote');
      note.replaceChildren();
      add(note,'b',bar.dataset.week.split(' · ')[0]);
      const products=Number(onlyLinked?bar.dataset.ransomProducts:bar.dataset.products);
      const scope=products?' across '+products+(products===1?' product':' products'):'';
      add(note,'span',count+(onlyLinked?' linked to ransomware':' added')+scope+
        (onlyLinked?'':' · '+bar.dataset.linked+' ransomware-linked'));
      add(note,'small',delta===null?'First week shown':delta===0?'Unchanged from prior week':Math.abs(delta)+(delta>0?' more':' fewer')+' than prior week');
      if (note.animate && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
        note.getAnimations().forEach(a=>a.cancel());
        note.animate([{opacity:.65,transform:'translateY(3px)'},{opacity:1,transform:'none'}],{duration:200,easing:'ease-out'});
      }
      const browseWeek=trend.querySelector('[data-browse]');
      browseWeek.disabled=!count;
      browseWeek.textContent=count ? (onlyLinked?'View linked flaws →':'Browse week →') : 'No entries this week';
    }
    function chartMode(linkedOnly) {
      onlyLinked=linkedOnly;
      all.setAttribute('aria-pressed',String(!onlyLinked));
      ransomware.setAttribute('aria-pressed',String(onlyLinked));
      trend.classList.toggle('linkedOnly',onlyLinked);
      updatePeak(onlyLinked);
      const field=onlyLinked?'linked':'count';
      const max=Math.max(1,...weeks.map(bar=>Number(bar.dataset[field])));
      for (const bar of weeks) {
        const count=Number(bar.dataset[field]);
        bar.querySelector('b').textContent=count;
        bar.querySelector('span').style.setProperty('--height',100*count/max+'%');
        bar.setAttribute('aria-label',onlyLinked?bar.dataset.week.split(' · ')[0]+' · '+count+' linked to ransomware':bar.dataset.week);
      }
      selectWeek(weeks.find(bar=>bar.getAttribute('aria-pressed')==='true') || weeks.at(-1));
    }
    all.parentElement.hidden=false;
    all.onclick=()=>chartMode(false);
    ransomware.onclick=()=>chartMode(true);

    for (const [index,bar] of weeks.entries()) {
      bar.onkeydown = e => {
        const target = {ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:weeks.length-1}[e.key];
        if (typeof target !== 'number') return;
        e.preventDefault();
        const next=weeks[Math.min(weeks.length-1,Math.max(0,target))];
        next.focus();
        next.click();
      };
      bar.onclick=()=>selectWeek(bar);
    }
    if (document.body.classList.contains('groups')) {
      const latest=[...weeks].reverse().find(bar=>Number(bar.dataset.linked)>0);
      if (latest) selectWeek(latest);
      chartMode(true);
    } else {
      selectWeek(weeks.at(-1));
      updatePeak(false);
    }
    function updatePeak(linkedOnly) {
      const field=linkedOnly?'linked':'count';
      const values=weeks.map(b=>Number(b.dataset[field]));
      const signal=weeklySignal(values);
      const peak=Math.max(...values);
      const target=signal.unusual?weeks.at(-1):weeks[values.lastIndexOf(peak)];
      const shortcut=get('surgeWeek');
      get('surge').hidden=false;
      shortcut.hidden=!peak;
      shortcut.textContent=(signal.unusual?'Unusual rise':'Peak week')+' · '+target.dataset.week.split(' · ')[0]+' →';
      get('surge').querySelector('small').textContent=!peak?'No entries in these eight weeks.':signal.unusual?
        'At least twice the prior median and five more listings.':
        'Latest week '+signal.count+' · Prior 7-week median '+signal.median;
      shortcut.onclick=()=>{target.click();target.focus();};
    }
  }
  if (get('cve')) {
    const input=get('cve');
    get('query').hidden=false;
    get('query').onsubmit=event=>{
      event.preventDefault();
      week=document.querySelector('[data-week][aria-pressed=true]').dataset;
      if (period.options.length>2) period.options[2].textContent=week.week.split(' · ')[0];
      watching=false;
      watchControls();
      query.value=input.value.trim();
      linked.checked=false;
      period.value='all';
      dialog.showModal();
      browse();
    };
  }
}
