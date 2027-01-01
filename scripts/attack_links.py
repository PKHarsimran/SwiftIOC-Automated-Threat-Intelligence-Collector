"""Build a small licensed ATT&CK reference index. Never export report prose or KEV rows."""
import hashlib
import json
import re
from pathlib import Path

import requests

REPO = "mitre-attack/attack-stix-data"
LICENSE = "738144f7fb054722a4ef9d3367c51710341dc12fc574c6ac3a41daaaecd8bf5e"
TECHNIQUES = {"T1190", "T1203", "T1210", "T1068", "T1664"}
CVE = re.compile(r"\bCVE-[0-9]{4}-[0-9]{4,19}\b")
# Reviewed group identities. This classification alone says nothing about
# ransomware use for an individual CVE.
RANSOM = {
    "G1051": "Medusa Group", "G1032": "INC Ransom", "G1043": "BlackByte",
    "G1053": "Storm-0501", "G1040": "Play", "S1181": "BlackByte 2.0 Ransomware",
}


def get_bytes(url, limit):
    with requests.get(url, timeout=(6, 35), stream=True, allow_redirects=False) as response:
        if response.status_code != 200:
            raise ValueError("Source unavailable")
        data = bytearray()
        for chunk in response.iter_content(128 * 1024):
            if len(data) + len(chunk) > limit:
                raise ValueError("Source exceeds size limit")
            data.extend(chunk)
        return bytes(data)


def fetch():
    revision = json.loads(get_bytes(f"https://api.github.com/repos/{REPO}/commits/master", 4000000))["sha"]
    if not re.fullmatch("[a-f0-9]{40}", revision):
        raise ValueError("Invalid revision")
    base = f"https://raw.githubusercontent.com/{REPO}/{revision}/"
    notice = get_bytes(base + "LICENSE.txt", 8192)
    if hashlib.sha256(notice).hexdigest() != LICENSE:
        raise ValueError("ATT&CK license changed. Review required")
    bundle = json.loads(get_bytes(base + "enterprise-attack/enterprise-attack.json", 90000000))
    rows = extract(bundle)
    try:
        mobile = json.loads(get_bytes(base + "mobile-attack/mobile-attack.json", 25000000))
        known = {(r[0], r[2]) for r in rows}
        rows.extend(r for r in extract(mobile) if (r[0], r[2]) not in known)
    except (requests.RequestException, KeyError, TypeError, AttributeError, ValueError):
        print("::warning::Mobile ATT&CK unavailable, keeping enterprise entries.")
    if not rows:
        raise ValueError("Empty ATT&CK index")
    return notice, rows, revision


def attack_id(obj):
    return next((r.get("external_id", "") for r in obj.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), "")


def direct_ids(description, name, code):
    segment = "groups" if code.startswith("G") else "software"
    subject = f"[{name}](https://attack.mitre.org/{segment}/{code})"
    if not description.startswith(subject + " "):
        return set()
    # Skip bibliography, link targets, unrelated later sentences and hedged claims.
    sentence = re.split(r"\(Citation:|[.!?](?:\s|$)|[;\n]", description[len(subject):].strip(), 1)[0]
    direct = r"(?:(?:has |have )?(?:exploited|leveraged)|exploits|has used CVE-)\b"
    delivery = (r"(?:was installed (?:through|via) exploitation of|has been dropped through exploitation of|"
                r"has been embedded in documents exploiting|has relied on CVE-|has abused [^.;]+ vulnerability CVE-)\b")
    if not re.match(direct, sentence) and not (code.startswith("S") and re.match(delivery, sentence)):
        return set()
    exclude = (r"\b(?:not|never|no|attempt\w*|could|may|might|possible|possibly|potential\w*|"
               r"suspected|likely|but|unconfirmed|unverified|unrelated|except|without|unlike|rather than)\b|https?:|\[")
    if re.search(exclude, sentence, re.I):
        return set()
    return set(CVE.findall(sentence))


def extract(bundle):
    if bundle["type"] != "bundle":
        raise ValueError("Expected STIX bundle")
    objects = {o["id"]: o for o in bundle["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    found = {}
    for rel in objects.values():
        if rel["type"] != "relationship" or rel.get("relationship_type") != "uses":
            continue
        actor = objects.get(rel["source_ref"], {})
        technique = objects.get(rel["target_ref"], {})
        tid = attack_id(technique)
        if technique.get("type") != "attack-pattern" or tid not in TECHNIQUES:
            continue
        prefix = {"malware": "S", "intrusion-set": "G"}.get(actor.get("type"))
        code, name = attack_id(actor), actor.get("name", "")
        if not prefix or not re.fullmatch(prefix + r"[0-9]{4}", code) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._()+/-]{0,66}", name):
            continue
        if not any(r.get("url", "").startswith("https://") for r in rel.get("external_references", [])):
            continue
        for cve in sorted(direct_ids(rel.get("description", ""), name, code)):
            found.setdefault((code, cve), [code, name, cve, tid, RANSOM.get(code) == name])
    return sorted(found.values())


def publish(out, notice, rows, revision):
    if not rows or hashlib.sha256(notice).hexdigest() != LICENSE:
        raise ValueError("Missing licensed references")
    data = json.dumps(rows, separators=(",", ":"))
    asset = out / "advisories.js"
    with asset.open("a", encoding="utf-8") as f:
        f.write("\n/*\n" + notice.decode("utf-8") + "\n*/\n")
        f.write("const attackIndex=" + data + ";\n")
    (out / "attack-license.txt").write_bytes(notice)
    print(f"Indexed {len(rows)} cited pairs from MITRE ATT&CK {revision}")


if __name__ == "__main__":
    policy = json.loads(Path("briefing/policy.json").read_text(encoding="utf-8-sig"))
    if policy.get("attack", {}).get("approved_license_sha256") != LICENSE:
        raise PermissionError("ATT&CK license not approved")
    try:
        result = fetch()
    except (requests.RequestException, KeyError, ValueError, TypeError, AttributeError) as exc:
        print(f"::warning::ATT&CK unavailable ({type(exc).__name__}). Publishing reviewed links only.")
    else:
        publish(Path("_site"), *result)
