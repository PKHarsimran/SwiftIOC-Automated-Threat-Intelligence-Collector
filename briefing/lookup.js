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

if (typeof document==='undefined') module.exports={prepareCatalog,filterCatalog};
else {
  const get=id=>document.getElementById(id);
  const dialog=get('catalog'), query=get('catalogQuery'), period=get('catalogPeriod');
  const linked=get('catalogLinked'), status=get('catalogStatus'), list=get('catalogRows');
  const retry=get('catalogRetry'), pages=get('catalogPages'), note=get('catalogNote');
  const size=6;
  let pending, catalog, matches=[], page=0, week;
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
      add(item,'p',row.shortDescription || row.vulnerabilityName);
      if (row.requiredAction) {
        add(item,'b','CISA guidance');
        add(item,'p',row.requiredAction);
      }
      if (row.knownRansomwareCampaignUse!=='Known') add(item,'small','Ransomware use unknown');
      if (window.swiftAdvisories?.includes(row.cveID)) {
        const link=add(item,'button','View cited links on globe →');
        link.onclick=()=>{
          dialog.close();
          window.swiftAdvisories.open(row.cveID);
        };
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
    matches=filterCatalog(catalog.items,query.value,linked.checked,from,until);
    page=0;
    renderPage();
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
      query.value=button.dataset.id || '';
      linked.checked=document.body.classList.contains('groups') ||
        (button.dataset.browse==='week' && get('linkedWeeks')?.getAttribute('aria-pressed')==='true');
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
    query.value='';
    linked.checked=false;
    period.value='all';
    refresh();
    query.focus();
  };
  query.oninput=period.onchange=linked.onchange=refresh;
  get('catalogPrev').onclick=()=>{page--;renderPage();};
  get('catalogNext').onclick=()=>{page++;renderPage();};

  if (get('cve')) {
    const input=get('cve');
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
      add(note,'span',onlyLinked?count+' linked to ransomware':count+' added · '+bar.dataset.linked+' linked to ransomware');
      if (delta!==null) add(note,'small',delta===0?'Same as prior week':Math.abs(delta)+(delta>0?' more':' fewer')+' than prior week');
      const browseWeek=trend.querySelector('[data-browse]');
      browseWeek.disabled=!count;
      browseWeek.textContent=count ? (onlyLinked?'View linked flaws →':'Browse week →') : 'No entries this week';
    }
    function chartMode(linkedOnly) {
      onlyLinked=linkedOnly;
      all.setAttribute('aria-pressed',String(!onlyLinked));
      ransomware.setAttribute('aria-pressed',String(onlyLinked));
      trend.classList.toggle('linkedOnly',onlyLinked);
      trend.querySelector('.legend span:last-child').textContent=onlyLinked?'Linked to ransomware':'Of those, linked to ransomware';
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
    selectWeek(weeks.at(-1));
    get('query').hidden=false;
    get('query').onsubmit=event=>{
      event.preventDefault();
      week=document.querySelector('[data-week][aria-pressed=true]').dataset;
      if (period.options.length>2) period.options[2].textContent=week.week.split(' · ')[0];
      query.value=input.value.trim();
      linked.checked=false;
      period.value='all';
      dialog.showModal();
      browse();
    };
  }
}
