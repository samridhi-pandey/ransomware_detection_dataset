r"""
Extract PE features from the MalwareBazaar downloads and merge them into the final dataset.
Run in the VM (Host-Only is fine, no network needed). Needs C:\extract_v2.py next to it.

    python C:\merge_mb_download.py

Inputs : C:\MalwareDataset\mb_download\{Ransomware,Malware}\*.zip  + manifest_download.csv
         C:\release\features_final.csv, C:\release\manifest_final.csv  (existing 2,965 rows)
Outputs: C:\release\features_v2.csv   sha256,label,family + 31 features
         C:\release\manifest_v2.csv   sha256,label,family,source
         C:\release\merge_skipped.csv reasons for every skipped download
Samples are parsed, never executed.
"""
import csv, os, shutil, tempfile
from collections import Counter, defaultdict

import pefile
from extract_v2 import unzip, is_pe, sha256, features, SEVENZ

DL = r"C:\MalwareDataset\mb_download"
OLD_F = r"C:\release\features_final.csv"
OLD_M = r"C:\release\manifest_final.csv"
OUT_F = r"C:\release\features_v2.csv"
OUT_M = r"C:\release\manifest_v2.csv"
OUT_S = r"C:\release\merge_skipped.csv"
FAMILY_CAP = {"Ransomware": 120, "Malware": 60}  # per named family, applies to old + new


def truncated(p):
    """True if the file is shorter than the end of its last raw section."""
    try:
        pe = pefile.PE(p, fast_load=True)
        end = max([s.PointerToRawData + s.SizeOfRawData for s in pe.sections] or [0])
        pe.close()
        return os.path.getsize(p) < end
    except Exception:
        return True


def main():
    if not SEVENZ:
        raise SystemExit("7-Zip not found.")
    old = list(csv.DictReader(open(OLD_F, encoding="utf-8")))
    old_src = {r["sha256"]: r["source"] for r in csv.DictReader(open(OLD_M, encoding="utf-8"))}
    cols = [c for c in old[0].keys() if c not in ("sha256", "label", "family")]
    seen = {r["sha256"] for r in old}
    meta = {r["sha256"]: r for r in csv.DictReader(
        open(os.path.join(DL, "manifest_download.csv"), encoding="utf-8"))}

    new, skipped = [], []
    stage = tempfile.mkdtemp(prefix="mb_stage_")
    try:
        for label in ("Ransomware", "Malware"):
            folder = os.path.join(DL, label)
            zips = sorted(f for f in os.listdir(folder) if f.lower().endswith(".zip"))
            for i, fn in enumerate(zips, 1):
                zp = os.path.join(folder, fn)
                zsha = fn[:-4].lower()
                d = tempfile.mkdtemp(dir=stage)
                try:
                    files = unzip(zp, d)
                    pe_files = [f for f in files if is_pe(f)]
                    if not pe_files:
                        skipped.append((fn, label, "not_pe")); continue
                    p = pe_files[0]
                    h = sha256(p)
                    if h in seen:
                        skipped.append((fn, label, "duplicate")); continue
                    if truncated(p):
                        skipped.append((fn, label, "possibly_truncated")); continue
                    r = features(p)
                    sig = (meta.get(zsha, {}).get("signature") or "").strip()
                    r.update(sha256=h, label=label,
                             family=sig if sig else "single:" + h[:12])
                    new.append(r); seen.add(h)
                except Exception as e:
                    skipped.append((fn, label, "error: %s" % str(e)[:80]))
                finally:
                    shutil.rmtree(d, ignore_errors=True)
                if i % 100 == 0:
                    print("  %s %d/%d  kept so far=%d" % (label, i, len(zips), len(new)))
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    # merge: old rows first (they win), then new rows, enforcing the per-family cap
    fam_n = Counter()
    final, src = [], {}
    for r in old:
        final.append(r); src[r["sha256"]] = old_src.get(r["sha256"], "")
        if not r["family"].startswith("single:"):
            fam_n[(r["label"], r["family"])] += 1
    capped = 0
    for r in new:
        key = (r["label"], r["family"])
        if not r["family"].startswith("single:") and fam_n[key] >= FAMILY_CAP[r["label"]]:
            capped += 1; continue
        fam_n[key] += 1
        final.append(r); src[r["sha256"]] = "MalwareBazaar"

    with open(OUT_F, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["sha256", "label", "family"] + cols)
        for r in final:
            w.writerow([r["sha256"], r["label"], r["family"]] + [r[c] for c in cols])
    with open(OUT_M, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["sha256", "label", "family", "source"])
        for r in final:
            fam = "" if r["family"].startswith("single:") else r["family"]
            w.writerow([r["sha256"], r["label"], fam, src[r["sha256"]]])
    with open(OUT_S, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["zip", "class", "reason"]); w.writerows(skipped)

    print("\nnew PEs parsed: %d | dropped by family cap: %d | skipped: %d %s" % (
        len(new), capped, len(skipped), dict(Counter(s[2].split(":")[0] for s in skipped))))
    for label in ("Benign", "Malware", "Ransomware"):
        hs = [r for r in final if r["label"] == label]
        fams = Counter(r["family"] for r in hs)
        named = {k: v for k, v in fams.items() if not k.startswith("single:")}
        print("%-11s n=%-5d named families=%-4d singles=%d" % (
            label, len(hs), len(named), len(fams) - len(named)))
        if label != "Benign":
            print("   top:", ", ".join("%s=%d" % kv for kv in Counter(named).most_common(8)))
    print("total:", len(final), "| wrote", OUT_F)


if __name__ == "__main__":
    main()
