'use strict';
const load = document.getElementById('load');
const answer = document.getElementById('answer');
const input = document.getElementById('cve');
load.hidden = false;
load.onclick = async () => {
  load.disabled = true;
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
      answer.textContent = !key ? 'Catalog loaded · ' + date :
        !/^CVE-\d{4}-\d{4,19}$/.test(key) ? 'Enter a complete CVE identifier.' :
        !row ? 'Not listed in this release (' + date + '). This does not establish safety.' :
        'Listed by CISA on ' + row.dateAdded + ' · ' + row.product + ' · ' +
        (row.knownRansomwareCampaignUse === 'Known' ? 'Known ransomware use' : 'Ransomware use unknown');
    };
    load.hidden = true;
    document.getElementById('query').hidden = false;
    input.focus();
    input.oninput();
  } catch {
    answer.textContent = 'Unable to load the catalog. Try again or visit CISA directly.';
    load.disabled = false;
  }
};
