r"""
Integrity check + release package (run in the VM, no installs):
    python C:\verify_and_manifest.py
Input : C:\pe_features_balanced.csv  (needs sha256,label,origin,family columns)
Output: C:\release\integrity_report.csv  per-sample checks
        C:\release\manifest.csv          sha256,label,family,source,note  (NO binaries, no local paths)
        C:\release\features.csv          features + sha256,label,family
        C:\release\README.md
Samples are only read/parsed, never executed.
"""
import csv, hashlib, os, re, shutil, subprocess, tempfile
from collections import Counter
import pefile

IN = r"C:\pe_features_balanced.csv"
OUT = r"C:\release"
os.makedirs(OUT, exist_ok=True)


def find_7z():
    for p in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
        if os.path.exists(p):
            return p
    return shutil.which("7z")


SEVENZ = find_7z()
HEX64 = re.compile(r"^[0-9a-f]{64}$")
FAM = re.compile(r"(?:TheZoo_Malware|TheZoo2|TheZoo)\\", re.I)


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def truncated(p):
    try:
        pe = pefile.PE(p, fast_load=True)
        end = max([s.PointerToRawData + s.SizeOfRawData for s in pe.sections] or [0])
        pe.close()
        return os.path.getsize(p) < end
    except Exception:
        return True


def source_of(origin):
    o = origin.lower()
    base = os.path.basename(o)
    if FAM.search(origin):
        return "theZoo"
    if "win_extra" in o:
        return "Windows SysWOW64 (benign)"
    if base.endswith(".zip") and HEX64.match(base[:-4]):
        return "MalwareBazaar"
    if "\\benign" in o:
        return "Benign collection (Sysinternals/PortableApps)"
    return "other"


rows = list(csv.DictReader(open(IN, encoding="utf-8")))
by_origin = {}
for r in rows:
    by_origin.setdefault(r["origin"], []).append(r)

report = {}
for origin, grp in by_origin.items():
    tmp, files = None, {}
    try:
        if origin.lower().endswith(".zip") and SEVENZ:
            tmp = tempfile.mkdtemp(prefix="vf_")
            subprocess.run([SEVENZ, "e", "-pinfected", "-y", "-aou", "-o" + tmp, origin],
                           capture_output=True, text=True)
            for fn in os.listdir(tmp):
                p = os.path.join(tmp, fn)
                if os.path.isfile(p):
                    files[sha256(p)] = p
        elif os.path.isfile(origin):
            files[sha256(origin)] = origin
        for r in grp:
            h = r["sha256"]
            p = files.get(h)
            name_ok = bool(p) and os.path.splitext(os.path.basename(p))[0].lower() == h
            report[h] = {
                "sha256": h,
                "hash_verified": bool(p),
                "name_equals_hash": name_ok,
                "possibly_truncated": truncated(p) if p else "",
            }
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)

with open(os.path.join(OUT, "integrity_report.csv"), "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=["sha256", "hash_verified", "name_equals_hash",
                                      "possibly_truncated"])
    w.writeheader(); w.writerows(report.values())

def resolved_source(r):
    s = source_of(r["origin"])
    if s == "other" and report.get(r["sha256"], {}).get("name_equals_hash"):
        return "MalwareBazaar"  # file inside archive is named by its own SHA-256
    return s


# manifest (no local paths)
with open(os.path.join(OUT, "manifest.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["sha256", "label", "family", "source", "possibly_truncated"])
    for r in rows:
        fam = "" if r["family"].startswith("single:") else r["family"]
        w.writerow([r["sha256"], r["label"], fam, resolved_source(r),
                    report.get(r["sha256"], {}).get("possibly_truncated", "")])

# features file without origin path
drop = {"origin"}
cols = [c for c in rows[0].keys() if c not in drop]
cols = ["sha256", "label", "family"] + [c for c in cols if c not in ("sha256", "label", "family")]
with open(os.path.join(OUT, "features.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
    w.writeheader(); w.writerows(rows)

ver = sum(1 for v in report.values() if v["hash_verified"])
trunc = sum(1 for v in report.values() if v["possibly_truncated"] is True)
cls = Counter(r["label"] for r in rows)
src = Counter((r["label"], resolved_source(r)) for r in rows)
readme = """# Windows PE static-feature dataset (benign / other malware / ransomware)

Static PE-header features extracted with Python `pefile` from real Windows executables.
No binaries are included; use the SHA-256 hashes in `manifest.csv` to obtain samples
(e.g. MalwareBazaar, theZoo) and verify them.

## Contents
- `features.csv`  : %d rows; 31 numeric PE features + `sha256`, `label`, `family`
- `manifest.csv`  : sha256, label, family, source, possibly_truncated
- `integrity_report.csv` : per-sample hash and truncation checks

## Class counts
%s

## Sources (label, source: count)
%s

## Collection
Samples were handled only in an isolated VM (host-only network, no shared folders).
Files were parsed statically; none were executed. Duplicates removed by SHA-256.

## Recommended evaluation
Split by `family` (samples with an empty family are individually unique) so that no family
appears in both train and test. Report mean +/- std over grouped k-fold.

## Integrity
%d / %d samples re-hashed and matched the manifest; %d flagged possibly truncated
(file shorter than the end of its last section) and may be filtered.

## Safety
Samples are live malware. Do not run them. Handle only in an isolated environment.
""" % (len(rows), "\n".join("- %s: %d" % kv for kv in sorted(cls.items())),
       "\n".join("- %s, %s: %d" % (k[0], k[1], v) for k, v in sorted(src.items())),
       ver, len(rows), trunc)
open(os.path.join(OUT, "README.md"), "w", encoding="utf-8").write(readme)

print("rows: %d | hash verified: %d | name==hash: %d | possibly truncated: %d" % (
    len(rows), ver, sum(1 for v in report.values() if v["name_equals_hash"]), trunc))
print("sources:"); [print("  ", k, v) for k, v in sorted(src.items())]
print("Wrote", OUT)
