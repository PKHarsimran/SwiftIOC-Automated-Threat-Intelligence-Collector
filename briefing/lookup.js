'use strict';
const load = document.getElementById('load');
const answer = document.getElementById('answer');
const input = document.getElementById('cve');
const valid = key => /^CVE-\d{4}-\d{4,19}$/.test(key);
const weeks = document.querySelectorAll('[data-week]');
for (const [index,bar] of weeks.entries()) {
  bar.onkeydown = e => {
    const target = {ArrowLeft:index-1,ArrowRight:index+1,Home:0,End:weeks.length-1}[e.key];
    if (typeof target !== 'number') return;
    e.preventDefault();
    const next=weeks[Math.min(weeks.length-1,Math.max(0,target))];
    next.focus();
    next.click();
  };
  bar.onclick = () => {
    for (const other of weeks) other.setAttribute('aria-pressed',String(other===bar));
    document.getElementById('weekNote').textContent = bar.dataset.week;
  };
}
if (weeks.length) weeks[weeks.length-1].click();
document.getElementById('query').hidden = false;
input.onkeydown = e => {
  if (e.key==='Enter' && !load.hidden) load.click();
};
load.hidden = false;
load.onclick = async () => {
  if (!valid(input.value.trim().toUpperCase())) {
    answer.dataset.state='notice';
    answer.textContent = 'Enter a complete CVE identifier.';
    input.focus();
    return;
  }
  load.disabled = true;
  answer.dataset.state='loading';
  answer.textContent = 'Loading the catalog…';
  try {
    const response = await fetch('https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
      {credentials:'omit', redirect:'error', referrerPolicy:'no-referrer', cache:'no-store', signal:AbortSignal.timeout(25000)});
    if (!response.ok) throw Error();
    const data = await response.json();
    const records = new Map(data.vulnerabilities.map(row => [row.cveID, row]));
    if (!records.size || records.size !== data.count) throw Error();
    const date = data.dateReleased.slice(0,10);
    input.oninput = () => {
      const key = input.value.trim().toUpperCase();
      const row = records.get(key);
      answer.dataset.state=row ? 'listed' : 'notice';
      if (!row) {
        answer.textContent = !key ? 'Catalog loaded · ' + date :
          !valid(key) ? 'Enter a complete CVE identifier.' :
          'Not listed in this release (' + date + '). This does not establish safety.';
        return;
      }
      const heading=document.createElement('b');
      heading.textContent='Listed by CISA on ' + row.dateAdded;
      const product=document.createElement('span');
      product.textContent=row.product;
      const status=document.createElement('span');
      status.textContent=row.knownRansomwareCampaignUse === 'Known' ?
        'Known ransomware use' : 'Ransomware use unknown';
      answer.replaceChildren(heading,product,status);
    };
    load.hidden = true;
    input.focus();
    input.oninput();
  } catch {
    answer.dataset.state='notice';
    answer.textContent = 'Unable to load the catalog. Try again or visit CISA directly.';
    load.disabled = false;
  }
};
