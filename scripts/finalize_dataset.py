r"""
Clean labels using MalwareBazaar signatures and rebuild the final dataset.
Run in the VM (no network needed):  python C:\finalize_dataset.py
Inputs : C:\pe_features_all.csv, C:\pe_features_balanced.csv, C:\release\manifest_enriched.csv
Outputs: C:\release\features_final.csv   features + sha256,label,family  (no local paths)
         C:\release\manifest_final.csv   sha256,label,family,source
"""
import csv, re
from collections import Counter

ALL = r"C:\pe_features_all.csv"
BAL = r"C:\pe_features_balanced.csv"
ENR = r"C:\release\manifest_enriched.csv"
OUT_F = r"C:\release\features_final.csv"
OUT_M = r"C:\release\manifest_final.csv"
TARGET, ZOO_FAMILY_CAP = 1000, 60
NOT_RANSOM_SIG = ("stealer", "rat", "loader", "bot", "trojan", "banker", "miner")
FAM = re.compile(r"(?:TheZoo_Malware|TheZoo2|TheZoo)\\([^\\]+)", re.I)

allrows = {r["sha256"]: r for r in csv.DictReader(open(ALL, encoding="utf-8"))}
bal = [r["sha256"] for r in csv.DictReader(open(BAL, encoding="utf-8"))]
enr = {r["sha256"]: r for r in csv.DictReader(open(ENR, encoding="utf-8"))}

drop = Counter()
keep = []
for h in bal:
    r, e = allrows[h], enr.get(h, {})
    sig = (e.get("mb_signature") or "").lower()
    if e.get("label_check") == "MALWARE_LOOKS_LIKE_RANSOMWARE":
        drop["malware_is_ransomware"] += 1; continue
    if r["label"] == "Ransomware" and any(w in sig for w in NOT_RANSOM_SIG):
        drop["ransomware_is_other_family"] += 1; continue
    if e.get("possibly_truncated") == "True":
        drop["possibly_truncated"] += 1; continue
    keep.append(h)


def family(h):
    e, r = enr.get(h, {}), allrows[h]
    if e.get("mb_signature"):
        return e["mb_signature"]
    if not r["family"].startswith("single:"):
        return r["family"]
    return "single:" + h[:12]


# refill from the unverified-but-safe pool (theZoo malware, benign) up to TARGET
chosen = set(keep)
fam_count = Counter((allrows[h]["label"], family(h)) for h in keep)
for label in ("Benign", "Malware", "Ransomware"):
    have = sum(1 for h in keep if allrows[h]["label"] == label)
    for h in sorted(allrows):
        if have >= TARGET:
            break
        r = allrows[h]
        if h in chosen or h in enr or r["label"] != label:
            continue
        is_zoo = bool(FAM.search(r["origin"]))
        if label != "Benign" and not is_zoo:
            continue  # unverified MalwareBazaar rows are not used as refills
        if label == "Ransomware" and False:
            continue
        f = family(h)
        if is_zoo and fam_count[(label, f)] >= ZOO_FAMILY_CAP:
            continue
        chosen.add(h); keep.append(h); fam_count[(label, f)] += 1; have += 1


def source(h):
    e, r = enr.get(h, {}), allrows[h]
    if e.get("source"):
        return e["source"]
    if FAM.search(r["origin"]):
        return "theZoo"
    if "win_extra" in r["origin"].lower():
        return "Windows SysWOW64 (benign)"
    return "Benign collection (Sysinternals/PortableApps)" if r["label"] == "Benign" else "other"


cols = [c for c in next(iter(allrows.values())).keys() if c not in ("origin", "family", "sha256", "label")]
with open(OUT_F, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["sha256", "label", "family"] + cols)
    for h in keep:
        r = allrows[h]; w.writerow([h, r["label"], family(h)] + [r[c] for c in cols])
with open(OUT_M, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["sha256", "label", "family", "source"])
    for h in keep:
        fam = family(h); w.writerow([h, allrows[h]["label"], "" if fam.startswith("single:") else fam, source(h)])

print("dropped:", dict(drop))
for label in ("Benign", "Malware", "Ransomware"):
    hs = [h for h in keep if allrows[h]["label"] == label]
    fams = Counter(family(h) for h in hs)
    named = {k: v for k, v in fams.items() if not k.startswith("single:")}
    print("%-11s n=%-5d named families=%-4d unnamed singles=%d" % (
        label, len(hs), len(named), len(fams) - len(named)))
    if label != "Benign":
        print("   top:", ", ".join("%s=%d" % kv for kv in Counter(named).most_common(8)))
print("total:", len(keep), "| wrote", OUT_F)
