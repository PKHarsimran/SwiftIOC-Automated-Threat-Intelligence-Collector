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
// Only a reviewed CVE citation establishes a named link. Product names
// describe that record and must never propagate a link to another CVE.
function evidenceByWeek(records,topics,weeks) {
  const links=[];
  for (const topic of topics) for (const [id,ref] of topic.rows) {
    const row=records.get(id);
    if (!row || row.dateAdded>weeks.at(-1).until) continue;
    const index=weeks.findIndex(w=>w.from<=row.dateAdded && row.dateAdded<=w.until);
    links.push({id,topic,added:ref.added,url:ref.link,index,key:productKey(row),date:row.dateAdded,
      linked:row.knownRansomwareCampaignUse==='Known'});
  }
  return links.sort((a,b)=>b.date.localeCompare(a.date) || a.id.localeCompare(b.id));
}

function trendSummary(values) {
  const sum=arr=>arr.reduce((total,n)=>total+n,0);
  const current=sum(values.slice(4)), previous=sum(values.slice(0,4));
  const change=previous?Math.round(100*(current-previous)/previous):null;
  return {current,previous,change,...weeklySignal(values)};
}

// The public page contains only counts. Group the in-tab catalog by exact
// vendor/product pairs and check dates before the visible window as well.
function productHistory(items,weeks) {
  const products=new Map();
  for (const row of items) {
    const key=productKey(row);
    if (!key || row.dateAdded>weeks.at(-1).until) continue;
    if (!products.has(key)) products.set(key,{key,name:[...new Set(JSON.parse(key))].join(' · '),
      first:row.dateAdded,counts:weeks.map(()=>0)});
    const p=products.get(key);
    if (p.first>row.dateAdded) p.first=row.dateAdded;
    const index=weeks.findIndex(w=>row.dateAdded>=w.from && row.dateAdded<=w.until);
    if (index>=0) p.counts[index]++;
  }
  const active=[...products.values()].filter(p=>p.counts.some(Boolean));
  for (const p of active) p.frequency=p.counts.filter(Boolean).length;
  const recurring=active.filter(p=>p.frequency>1).sort((a,b)=>b.frequency-a.frequency || a.name.localeCompare(b.name));
  const weekly=weeks.map((w,i)=>{
    const ranked=active.filter(p=>p.counts[i]).sort((a,b)=>b.counts[i]-a.counts[i] || a.name.localeCompare(b.name));
    const fresh=ranked.filter(p=>p.first>=w.from).length;
    return {ranked,fresh,returning:ranked.length-fresh};
  });
  return {weekly,recurring,total:active.length};
}

if (typeof document==='undefined') module.exports={evidenceByWeek,trendSummary,productHistory,prepareCatalog,filterCatalog,weeklySignal,productKey};
else {
  const get=id=>document.getElementById(id);
  const dialog=get('catalog'), query=get('catalogQuery'), period=get('catalogPeriod');
  const linked=get('catalogLinked'), status=get('catalogStatus'), list=get('catalogRows');
  const retry=get('catalogRetry'), pages=get('catalogPages'), note=get('catalogNote');
  const exact=get('exactProduct');
  let exactKey='';
  function limitProduct(key='') {
    exactKey=key;
    exact.hidden=!key;
    exact.textContent=key?JSON.parse(key).join(' · ')+' ×':'';
  }
  exact.onclick=()=>{limitProduct();refresh();query.focus();};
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
    limitProduct();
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
    const input=get('reportFilter'), auto=get('includeAuto'), list=get('citationRows');
    const chips=get('sharedFlaws'), all=get('clearShared'), status=get('sharedStatus');
    let active='';
    function renderReports() {
      const reports=citations.filter(t=>t.kind.startsWith('Ransomware') && (auto.checked || !t.automatic));
      const names=new Map();
      for (const topic of reports) for (const key of topic.rows.keys()) {
        if (!names.has(key)) names.set(key,new Set());
        names.get(key).add(topic.name);
      }
      const shared=[...names].filter(([,set])=>set.size>1).sort((a,b)=>b[1].size-a[1].size || a[0].localeCompare(b[0]));
      if (!shared.some(([key])=>key===active)) active='';
      chips.replaceChildren();
      for (const [key,set] of shared) {
        const chip=add(chips,'button','');
        chip.type='button';
        chip.value=key;
        add(chip,'b',key);
        add(chip,'span',set.size+' groups');
        add(chip,'i','').style.setProperty('--portion',set.size/shared[0][1].size);
        chip.onclick=()=>{active=active===key?'':key;input.value='';filter();};
      }
      get('sharedPicker').hidden=!shared.length;
      list.replaceChildren();
      const cards=reports.map(topic=>{
        const card=add(list,'article','');
        const header=add(card,'div','');
        add(header,'h3',topic.name);
        add(header,'small',topic.automatic?'Automatic match':'Reviewed');
        add(card,'p',topic.evidence);
        const links=add(card,'div','');
        links.className='citedFlaws';
        for (const key of topic.rows.keys()) {
          const link=globeLink(links,topic,key,key);
          link.dataset.key=key;
          const peers=[...names.get(key)].filter(n=>n!==topic.name);
          if (peers.length) add(link,'small','Also cited for '+peers.join(', '));
        }
        const source=add(card,'a',topic.source+' ↗');
        source.href=topic.url;
        source.target='_blank';
        source.rel='noopener noreferrer';
        return card;
      });
      function filter() {
        const q=input.value.trim().toLowerCase();
        all.setAttribute('aria-pressed',String(!active && !q));
        for (const chip of chips.children) chip.setAttribute('aria-pressed',String(chip.value===active));
        const visible=new Set(),flaws=new Set();
        cards.forEach((card,i)=>{
          const topic=reports[i];
          const matches=[topic.name,topic.source].some(text=>text.toLowerCase().includes(q));
          const keys=[...topic.rows.keys()].filter(k=>active?k===active:matches || k.toLowerCase().includes(q));
          card.hidden=!keys.length;
          if (card.hidden) return;
          visible.add(topic.name);
          for (const key of keys) flaws.add(key);
          for (const link of card.querySelectorAll('.citedFlaws a')) {
            link.hidden=!keys.includes(link.dataset.key);
            link.classList.toggle('highlighted',!link.hidden && !!active);
          }
        });
        get('citationCount').textContent=visible.size+' names · '+flaws.size+' unique flaws';
        status.textContent=!visible.size?'No matches. Try another name or CVE, or reset the filters.':
          active?active+' · '+[...visible].join(' / '):'A shared flaw does not mean the groups worked together.';
        if (active) globeLink(status,reports.find(t=>t.rows.has(active)),active,'View together on globe →');
        get('resetReports').disabled=!q && !active && !auto.checked;
      }
      input.oninput=()=>{active='';filter();};
      all.onclick=()=>{active='';input.value='';filter();};
      filter();
    }
    auto.onchange=renderReports;
    get('resetReports').onclick=()=>{active='';input.value='';auto.checked=false;renderReports();input.focus();};
    renderReports();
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
    matches=filterCatalog(exactKey?rows.filter(row=>productKey(row)===exactKey):rows,query.value,linked.checked,from,until);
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
  function openBrowse(button,key) {
    limitProduct(key);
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
  }
  for (const button of document.querySelectorAll('[data-browse]')) {
    if (button.dataset.browse!=='evidence') button.hidden=false;
    button.onclick=()=>openBrowse(button);
  }
  retry.onclick=browse;
  get('catalogClose').onclick=()=>dialog.close();
  get('catalogClear').onclick=()=>{
    limitProduct();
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
    const trend=document.querySelector('.trend'), chart=trend.querySelector('.chart');
    const tabs=[...trend.querySelectorAll('.chartTabs button')], weeks=[...chart.querySelectorAll('[data-week]')];
    const plot=get('productPlot'), metrics=get('trendStats'), insight=get('weekNote');
    const browseWeek=trend.querySelector('[data-browse]'), footer=get('surge'), peak=get('surgeWeek');
    const totals=weeks.map(b=>Number(b.dataset.count)), linkedCounts=weeks.map(b=>Number(b.dataset.linked));
    const range=i=>weeks[i].dataset.week.split(' · ')[0];
    const percent=(n,total)=>total?Number((100*n/total).toFixed(1))+'%':'—';
    const sum=values=>values.reduce((a,b)=>a+b,0);
    const reduced=matchMedia('(prefers-reduced-motion: reduce)');
    let mode=0, selected=7, history, loading=false, failed=false, release;
    const quantity=(n,word)=>n+' '+word+(n===1?'':'s');
    const dateLabel=i=>weeks[i].querySelector('small').textContent;
    function reveal(el) {
      if (reduced.matches || !el.animate) return;
      el.getAnimations().forEach(a=>a.cancel());
      el.animate([{opacity:.45,transform:'translateY(4px)'},{opacity:1,transform:'none'}],
        {duration:270,easing:'cubic-bezier(.2,.7,.3,1)'});
    }
    function stats(pairs) {
      metrics.hidden=false;
      metrics.replaceChildren();
      for (const [value,label] of pairs) {
        const cell=add(metrics,'div','');
        const number=add(cell,'b',value);
        if (typeof value==='number' && value>1 && !reduced.matches) {
          const start=performance.now();
          function tick(now) {
            if (!number.isConnected) return;
            const t=Math.min(1,Math.max(0,(now-start)/360));
            number.textContent=Math.round(value*(1-(1-t)**3));
            if (t<1) requestAnimationFrame(tick);
          }
          requestAnimationFrame(tick);
        }
        add(cell,'small',label);
      }
      reveal(metrics);
    }
    function openProduct(p,i) {
      if (selected!==i) selectWeek(i,true);
      openBrowse(browseWeek,p.key);
    }
    const evidence=get('weekEvidence'), body=get('evidenceBody'), badge=get('evidenceCount');
    let evidenceRows, evidenceDate, archive=false;
    function reportLabel(topic) {
      return topic.kind==='Ransomware family' && !/ransomware$/i.test(topic.name)?topic.name+' ransomware':topic.name;
    }
    const category=t=>t.kind.startsWith('Ransomware')?'Ransomware':t.kind==='Malware'?'Malware':'Other groups';
    const digest=get('linkDigest');
    if (digest) {
      const all=citations.flatMap(topic=>[...topic.rows].map(([id,row])=>({topic,id,added:row.added})));
      const fresh=all.filter(r=>r.added).sort((a,b)=>b.added.localeCompare(a.added));
      const types=get('linkTypes'), examples=get('linkExamples');
      const palette=['#ffb281','#b9aaff','#79ead2'];
      digest.hidden=false;
      get('linkTotal').textContent=all.length+' links · All dates';
      function showCategory(button,links) {
        for (const b of [get('linkLatest'),...types.children]) b.setAttribute('aria-pressed',String(b===button));
        examples.replaceChildren();
        examples.scrollTop=0;
        const ranks=new Map();
        for (const r of links) {
          const key=JSON.stringify([r.added,r.topic.name]);
          r.rank=ranks.get(key) || 0;
          ranks.set(key,r.rank+1);
        }
        const ordered=[...links].sort((a,b)=>(b.added || '').localeCompare(a.added || '') || a.rank-b.rank);
        for (const r of ordered) {
          const link=globeLink(examples,r.topic,r.id,'');
          if (r.added) link.className='recentPair';
          add(link,'b',r.topic.name);
          add(link,'small',(r.added?'New · ':'')+(r.topic.automatic?(r.topic.agency || 'ATT&CK')+' · Auto':'Reviewed'));
          if (r.added) link.title='Added to SwiftIOC '+r.added;
          add(link,'span',r.id+' →');
        }
        reveal(examples);
      }
      ['Ransomware','Malware','Other groups'].forEach((kind,i)=>{
        const matches=all.filter(r=>category(r.topic)===kind);
        if (!matches.length) return;
        const mark=add(get('linkMix'),'i','');
        mark.style.background=palette[i];
        mark.style.flex=String(matches.length);
        const button=add(types,'button','');
        button.style.setProperty('--tint',palette[i]);
        add(button,'b',matches.length);
        add(button,'span',kind);
        button.onclick=()=>showCategory(button,matches);
      });
      if (fresh.length) {
        const latest=get('linkLatest');
        latest.hidden=false;
        latest.textContent=fresh.length+' added to SwiftIOC in 7 days';
        latest.onclick=()=>showCategory(latest,fresh);
        showCategory(latest,fresh);
      } else types.firstElementChild.click();
    }
    let filter='All';
    function renderEvidence() {
      if (!evidenceRows) return;
      const rows=evidenceRows.filter(r=>mode!==1 || r.linked);
      const current=rows.filter(r=>r.index===selected);
      const recent=rows.find(r=>r.index>=0);
      const names=[...new Set(current.map(r=>reportLabel(r.topic)))];
      badge.textContent=names.length?names.slice(0,2).join(' · ')+(names.length>2?' +'+(names.length-2):''):
        recent?'No match this week · See '+dateLabel(recent.index):'No match this week';
      const newMatches=rows.filter(r=>r.added).length;
      if (newMatches && !names.length) badge.textContent=newMatches+' new links · All dates';
      weeks.forEach((bar,i)=>{
        const named=rows.filter(r=>r.index===i).map(r=>r.topic.name);
        bar.classList.toggle('hasEvidence',!!named.length);
        const label=bar.title.split(' · Reports mention ')[0];
        bar.title=label+(named.length?' · Reports mention '+[...new Set(named)].join(', '):'');
        bar.setAttribute('aria-label',bar.title);
      });
      if (!evidence.open) return;
      body.replaceChildren();
      const header=add(body,'div','');
      header.className='evidenceScope';
      const scope=archive?rows:current;
      const matchesType=(r,type)=>{
        if (type==='New') return !!r.added;
        if (type==='Agency archive') return !!(r.topic.archiveYear || r.topic.rows.get(r.id).archiveYear);
        if (type==='Agency feeds') return !!((r.topic.agency && !r.topic.archiveYear) || r.topic.rows.get(r.id).also?.some(c=>!c.source.includes(' archive')));
        return type==='All' || category(r.topic)===type;
      };
      const view=scope.filter(r=>matchesType(r,filter)).sort((a,b)=>(b.added || '').localeCompare(a.added || ''));
      add(header,'b',archive?'CISA matches through '+dialog.dataset.release:range(selected));
      const toggleScope=add(header,'button',archive?'Selected week':'All dates ('+rows.length+')');
      toggleScope.onclick=()=>{archive=!archive;filter='All';renderEvidence();body.querySelector('button').focus({preventScroll:true});};
      if (archive && scope.length) {
        const filters=add(body,'div','');
        filters.className='sourceFilters';
        for (const type of ['All','New','Agency feeds','Agency archive','Ransomware','Malware','Other groups']) {
          const n=scope.filter(r=>matchesType(r,type)).length;
          if (!n) continue;
          const b=add(filters,'button',type+' · '+n);
          b.setAttribute('aria-pressed',String(filter===type));
          b.onclick=()=>{filter=type;renderEvidence();body.querySelector('[aria-pressed=true]').focus({preventScroll:true});};
        }
      }
      if (!view.length) {
        if (newMatches && !archive) {
          const jump=add(body,'button',newMatches+' new links · All dates →');
          jump.onclick=()=>{archive=true;filter='New';renderEvidence();body.querySelector('[aria-pressed=true]').focus({preventScroll:true});};
        }
        add(body,'p','No named match for this week. A ransomware flag alone doesn’t identify a group.');
        if (recent && !archive) {
          const jump=add(body,'button','See '+reportLabel(recent.topic)+' · '+range(recent.index)+' →');
          jump.onclick=()=>{selectWeek(recent.index);evidence.querySelector('summary').focus({preventScroll:true});};
        }
      } else {
        const list=add(body,'div','');
        list.className='evidenceMatches';
        for (const r of view) {
          const entry=add(list,'article','');
          const title=add(entry,'div','');
          if (r.added) {
            entry.className='recentPair';
            add(entry,'small','New link · Added to SwiftIOC '+r.added);
          }
          add(title,'b',r.topic.name);
          add(title,'small',r.topic.kind+(r.topic.archiveYear?' · First issued '+r.topic.archiveYear:''));
          const product=r.key?[...new Set(JSON.parse(r.key))].join(' · '):'Product unspecified';
          add(entry,'strong',product);
          add(entry,'small',r.id+' · Listed '+r.date.replaceAll('-', '\u2011'));
          const ref=r.topic.rows.get(r.id);
          add(entry,'p',ref.technique?'Auto match · ATT&CK lists this CVE under '+ref.technique+'. Verify the source for context.':r.topic.evidence);
          const actions=add(entry,'div','');
          for (const citation of [{source:r.topic.source,link:r.url},...(ref.also || [])]) {
            const source=add(actions,'a',citation.source+' ↗');
            source.href=citation.link;
            source.target='_blank';
            source.rel='noopener noreferrer';
          }
          globeLink(actions,r.topic,r.id,'View on globe →');
        }
        reveal(list);
      }
      if (mode===3 && !archive) add(body,'small','Links cover all additions this week, including products that appear only once.');
      if (mode===1) add(body,'small','Only flaws CISA marks as linked to ransomware.');
      if (evidenceDate!==dialog.dataset.release) add(body,'small','Using the '+evidenceDate+' catalog. Links may differ from this briefing.');
    }
    document.addEventListener('catalogReady',event=>{
      evidenceDate=event.detail.date;
      evidenceRows=evidenceByWeek(event.detail.records,citations,weeks.map(b=>b.dataset));
      renderEvidence();
    });
    async function checkEvidence() {
      if (evidenceRows) return renderEvidence();
      body.replaceChildren();
      add(body,'p','Checking exact CVE IDs in the CISA catalog from GitHub…');
      try { await download(); } catch {
        body.replaceChildren();
        add(body,'p','Catalog unavailable. Named links haven’t been checked.');
        add(body,'button','Try again').onclick=checkEvidence;
      }
    }
    evidence.hidden=false;
    evidence.ontoggle=()=>{archive=false;filter='All';if (evidence.open) checkEvidence();};
    function productView() {
      plot.replaceChildren();
      if (!history) {
        metrics.hidden=true;
        add(plot,'p',failed?'Couldn’t load product details from GitHub.':'Loading CISA product details from GitHub…');
        if (failed) add(plot,'button','Try again').onclick=loadHistory;
        return;
      }
      const {ranked,fresh,returning}=history.weekly[selected];
      const heat=mode===3;
      const rows=heat?history.recurring:ranked;
      stats(heat?[[rows.length,'Repeat products'],[history.total,'All products'],[rows[0]?.frequency || 0,'Most weeks']]:
        [[ranked.length,'Products'],[fresh,'First listed'],[returning,'Listed before']]);
      const heading=add(plot,'small',heat?'Flaws per week · Products in 2+ weeks':'Most additions · Select to see flaws');
      if (release!==dialog.dataset.release) heading.append(' · Catalog dated '+release+' may differ from this chart.');
      if (!rows.length) {
        add(plot,'p',heat?'No named products appeared in multiple weeks.':'No named products for this week.');
        return;
      }
      const grid=add(plot,'div','');
      grid.className=heat?'heatGrid':'rankGrid';
      for (const p of rows) {
        const matches=evidenceRows?.filter(r=>r.key===p.key && r.index>=0) || [];
        if (heat) {
          const row=add(grid,'div','');
          const title=add(row,'div','');
          add(title,'b',p.name);
          add(title,'small',p.frequency+' weeks');
          p.counts.forEach((n,i)=>{
            const cell=add(row,n?'button':'span',n||'·');
            cell.dataset.level=Math.min(n,4);
            if (i===selected) cell.classList.add('current');
            if (!n) return;
            cell.title=p.name+' · '+range(i)+' · '+n+(n===1?' flaw':' flaws');
            const named=matches.filter(r=>r.index===i);
            if (named.length) {
              cell.classList.add('hasEvidence');
              cell.title+=' · '+named.map(r=>r.topic.name).join(', ');
            }
            cell.setAttribute('aria-label',cell.title);
            cell.onclick=()=>openProduct(p,i);
          });
        } else {
          const button=add(grid,'button','');
          const count=p.counts[selected];
          button.style.setProperty('--share',100*count/rows[0].counts[selected]+'%');
          const product=add(button,'span',p.name);
          for (const match of matches.filter(r=>r.index===selected))
            add(product,'em',reportLabel(match.topic)+' · '+match.id);
          add(button,'small',p.first>=weeks[selected].dataset.from?'First listed':'Returning');
          add(button,'b',count+' →');
          button.onclick=()=>openProduct(p,selected);
        }
      }
      if (grid.scrollHeight>grid.clientHeight) heading.append(' · Scroll for more');
      reveal(grid);
    }
    async function loadHistory() {
      if (loading) return;
      loading=true;
      failed=false;
      productView();
      try {
        const data=await download();
        release=data.date;
        history=productHistory(data.items,weeks.map(b=>b.dataset));
      } catch { failed=true; }
      loading=false;
      if (mode>=2) selectWeek(selected);
    }
    function selectWeek(i,keepGrid=false) {
      selected=i;
      weeks.forEach((b,j)=>b.setAttribute('aria-pressed',String(i===j)));
      if (keepGrid) {
        // Preserve scroll and the button that receives focus when the dialog closes.
        plot.querySelectorAll('.heatGrid>div').forEach(row=>{
          [...row.children].forEach((el,k)=>el.classList.toggle('current',k===i+1));
        });
      } else if (mode>=2) productView();
      weekInsight(i);
    }
    function weekInsight(i) {
      archive=false;
      filter='All';
      renderEvidence();
      const count=totals[i], n=linkedCounts[i], values=mode===1?linkedCounts:totals;
      const delta=i?values[i]-values[i-1]:null;
      const change=delta===null?'First week shown':delta===0?'Same as last week':Math.abs(delta)+(delta>0?' more':' fewer')+' than the week before';
      const countProducts=Number(mode===1?weeks[i].dataset.ransomProducts:weeks[i].dataset.products);
      const scope=countProducts?' across '+quantity(countProducts,'product'):'';
      let summary=mode===1?n+' of '+quantity(count,'addition')+' linked to ransomware'+scope:quantity(count,'addition')+scope;
      let detail=change;
      if (mode>=2) {
        if (history) {
          const {ranked}=history.weekly[i];
          const repeat=ranked.filter(p=>p.frequency>1).length;
          const lead=ranked[0], ties=lead && ranked.filter(p=>p.counts[i]===lead.counts[i]).length;
          if (mode===3) {
            summary=repeat+' of '+quantity(ranked.length,'product')+' listed in multiple weeks';
            detail=history.recurring.length?'Select a numbered square to see the flaws.':'Weeks are grouped by the date CISA listed each flaw.';
          } else {
            if (lead) summary=ties>1?ties+' products tied for the lead with '+quantity(lead.counts[i],'flaw')+' each':
              lead.name+' led with '+quantity(lead.counts[i],'flaw');
            detail='First listed means new to the entire CISA catalog.';
          }
        }
      } else if (i===7) {
        const {median,unusual}=weeklySignal(values);
        const diff=values[i]-median;
        detail=(unusual?'Unusual rise · ':'')+(diff?Math.abs(diff)+(diff>0?' above':' below'):'At')+' the prior 7-week median of '+median;
        if (delta!==null && delta!==0) detail+=' · '+change;
      }
      insight.replaceChildren();
      add(insight,'b',range(i)+(count && mode<2?' · '+(mode===0?n+' ransomware-linked ('+percent(n,count)+')':percent(n,count)+' of additions'):''));
      add(insight,'span',count?summary:'No additions in this week.');
      add(insight,'small',detail);
      reveal(insight);
      browseWeek.disabled=!values[i];
      browseWeek.textContent=values[i]?(mode===1?'View linked flaws →':'Browse week →'):'No matching flaws';
    }
    function chartMode(next) {
      mode=next;
      const linkedOnly=mode===1, products=mode>=2;
      const values=linkedOnly?linkedCounts:totals;
      const high=Math.max(...values), signal=trendSummary(values);
      tabs.forEach((tab,i)=>tab.setAttribute('aria-pressed',String(i===mode)));
      trend.classList.toggle('linkedOnly',linkedOnly);
      trend.classList.toggle('productMode',products);
      plot.hidden=!products;
      footer.hidden=products;
      if (!products) {
        const target=values.lastIndexOf(high);
        const delta=signal.change;
        stats([[signal.current,linkedOnly?'Linked · 4 weeks':'Added · 4 weeks'],
          [delta===null?(signal.current?'+'+signal.current:'0'):((delta>0?'+':'')+delta+'%'),'vs '+signal.previous+' in prior 4 weeks'],
          [percent(sum(linkedCounts.slice(4)),sum(totals.slice(4))),'Ransomware share']]);
        chart.style.setProperty('--baseline',100*signal.median/Math.max(1,high)+'%');
        chart.classList.toggle('baseline',signal.median>0);
        peak.hidden=!high;
        peak.textContent='Peak · '+high+' · '+dateLabel(target)+' →';
        peak.onclick=()=>{selectWeek(target);weeks[target].focus();};
        footer.querySelector('small').textContent=high?'Prior 7-week median · '+signal.median:'No entries in these eight weeks.';
      }
      weeks.forEach((bar,i)=>{
        const value=values[i];
        bar.querySelector('b').textContent=value;
        bar.querySelector('span').style.setProperty('--height',100*value/Math.max(1,high)+'%');
        bar.classList.toggle('unusual',!products && i===7 && signal.unusual);
        bar.title=bar.dataset.week+(i && !products?' · '+(value-values[i-1]>=0?'+':'')+(value-values[i-1])+
          (linkedOnly?' linked':' additions')+' vs previous week':'');
        bar.setAttribute('aria-label',bar.title);
      });
      selectWeek(selected);
      if (products && !history && !loading) loadHistory();
    }
    tabs[0].parentElement.hidden=false;
    tabs.forEach((tab,i)=>{tab.onclick=()=>chartMode(i);});
    weeks.forEach((bar,i)=>{
      bar.onclick=()=>selectWeek(i);
      bar.onkeydown=e=>{
        const index={ArrowLeft:i-1,ArrowRight:i+1,Home:0,End:7}[e.key];
        if (typeof index!=='number') return;
        e.preventDefault();
        selectWeek(Math.min(7,Math.max(0,index)));
        weeks[selected].focus();
      };
    });
    let start;
    chart.addEventListener('touchstart',e=>{start=e.touches.length===1?e.touches[0]:null;},{passive:true});
    chart.addEventListener('touchend',e=>{
      if (!start) return;
      const dx=e.changedTouches[0].clientX-start.clientX,dy=e.changedTouches[0].clientY-start.clientY;
      start=null;
      if (Math.abs(dx)>38 && Math.abs(dx)>Math.abs(dy)*2) selectWeek(Math.min(7,Math.max(0,selected-Math.sign(dx))));
    },{passive:true});
    const groups=document.body.classList.contains('groups');
    if (groups && linkedCounts.some(Boolean)) selected=linkedCounts.findLastIndex(n=>n>0);
    chartMode(groups?1:0);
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
      limitProduct();
      query.value=input.value.trim();
      linked.checked=false;
      period.value='all';
      dialog.showModal();
      browse();
    };
  }
}
