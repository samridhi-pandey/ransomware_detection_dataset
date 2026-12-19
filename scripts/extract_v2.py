"""
PE feature extractor v2 (needs: pefile + 7-Zip). No other installs.
Run:  python C:\extract_v2.py
Outputs:
  C:\pe_features_all.csv       every unique PE, with origin + family columns
  C:\pe_features_balanced.csv  <=1000 per class, <=40 per family, round-robin
  C:\skipped.csv               reasons for every skipped file
Samples are parsed, never executed.
"""
import csv, hashlib, os, re, shutil, subprocess, tempfile
import pefile

SOURCES = [
    ("Benign",     r"C:\RansomwareDataset\Benign"),
    ("Benign",     r"C:\MalwareDataset\Benign"),
    ("Malware",    r"C:\MalwareDataset\Malware"),
    ("Malware",    r"C:\MalwareDataset\TheZoo_Malware"),
    ("Ransomware", r"C:\RansomwareDataset\Ransomware"),
]
CLASS_CAP = 1000
FAMILY_CAP = 40
OUT_ALL = r"C:\pe_features_all.csv"
OUT_BAL = r"C:\pe_features_balanced.csv"
SKIPPED = r"C:\skipped.csv"


def find_7z():
    for p in (r"C:\Program Files\7-Zip\7z.exe", r"C:\Program Files (x86)\7-Zip\7z.exe"):
        if os.path.exists(p):
            return p
    return shutil.which("7z")


SEVENZ = find_7z()


def unzip(zip_path, dest):
    r = subprocess.run([SEVENZ, "e", "-pinfected", "-y", "-aou", "-o" + dest, zip_path],
                       capture_output=True, text=True)
    if r.returncode not in (0, 1):
        raise RuntimeError((r.stdout + r.stderr).strip().splitlines()[-1][:200])
    return [os.path.join(dest, f) for f in os.listdir(dest)]


def candidates(folder, stage, skipped):
    """Yield (file_path, origin_path). origin = the zip for zipped samples."""
    for root, _, files in os.walk(folder):
        for fn in files:
            p = os.path.join(root, fn)
            if fn.lower().endswith(".zip"):
                d = tempfile.mkdtemp(dir=stage)
                try:
                    for f in unzip(p, d):
                        yield f, p
                except Exception as e:
                    skipped.append((p, "zip_error: %s" % e))
            else:
                yield p, p


def is_pe(p):
    try:
        with open(p, "rb") as f:
            return f.read(2) == b"MZ"
    except OSError:
        return False


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


FAM_RE = re.compile(r"(?:TheZoo_Malware|TheZoo2|TheZoo)\\([^\\]+)", re.I)


def family_of(origin, sha):
    m = FAM_RE.search(origin)
    if m:
        return m.group(1)
    return "single:" + sha[:12]  # each unrelated sample is its own group


def features(p):
    pe = pefile.PE(p, fast_load=True)
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    ents = [s.get_entropy() for s in pe.sections] or [0]
    row = {k: getattr(fh, k) for k in
           ("Machine", "NumberOfSections", "TimeDateStamp", "Characteristics")}
    row.update({k: getattr(oh, k, 0) for k in (
        "MajorLinkerVersion", "MinorLinkerVersion", "SizeOfCode", "SizeOfInitializedData",
        "SizeOfUninitializedData", "AddressOfEntryPoint", "ImageBase", "SectionAlignment",
        "FileAlignment", "MajorOperatingSystemVersion", "MajorImageVersion",
        "MinorImageVersion", "MajorSubsystemVersion", "SizeOfImage", "SizeOfHeaders",
        "CheckSum", "Subsystem", "DllCharacteristics", "SizeOfStackReserve",
        "SizeOfStackCommit", "SizeOfHeapReserve", "NumberOfRvaAndSizes")})
    row["SectionsMeanEntropy"] = sum(ents) / len(ents)
    row["SectionsMaxEntropy"] = max(ents)
    row["SectionsMinEntropy"] = min(ents)
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imps = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        row["ImportedDlls"] = len(imps)
        row["ImportedFunctions"] = sum(len(i.imports) for i in imps)
    except Exception:
        row["ImportedDlls"] = row["ImportedFunctions"] = 0
    pe.close()
    return row


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)


def balance(rows):
    out = []
    for label in sorted({r["label"] for r in rows}):
        groups = {}
        for r in sorted((x for x in rows if x["label"] == label), key=lambda x: x["sha256"]):
            g = groups.setdefault(r["family"], [])
            if len(g) < FAMILY_CAP:
                g.append(r)
        picked, i = [], 0
        lists = [groups[k] for k in sorted(groups)]
        while len(picked) < CLASS_CAP and any(i < len(g) for g in lists):
            for g in lists:
                if i < len(g) and len(picked) < CLASS_CAP:
                    picked.append(g[i])
            i += 1
        out.extend(picked)
    return out


def main():
    if not SEVENZ:
        raise SystemExit("7-Zip not found.")
    stage = tempfile.mkdtemp(prefix="pe_stage_")
    rows, skipped, seen = [], [], set()
    try:
        for label, folder in SOURCES:
            n = 0
            for p, origin in candidates(folder, stage, skipped):
                if not is_pe(p):
                    skipped.append((p, "not_pe")); continue
                try:
                    h = sha256(p)
                    if h in seen:
                        skipped.append((p, "duplicate")); continue
                    r = features(p)
                    r.update(sha256=h, label=label, origin=origin,
                             family=family_of(origin, h))
                    rows.append(r); seen.add(h); n += 1
                except Exception as e:
                    skipped.append((p, "pefile_error: %s" % e))
            print("%-11s %-40s parsed=%d" % (label, folder, n))
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    write_csv(OUT_ALL, rows)
    bal = balance(rows)
    write_csv(OUT_BAL, bal)
    with open(SKIPPED, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(["path", "reason"]); w.writerows(skipped)

    print("\nALL unique PEs: %d | skipped: %d" % (len(rows), len(skipped)))
    for lab in sorted({r["label"] for r in rows}):
        a = sum(r["label"] == lab for r in rows)
        b = [r for r in bal if r["label"] == lab]
        fams = len({r["family"] for r in b})
        print("  %-11s all=%-5d balanced=%-5d groups=%d" % (lab, a, len(b), fams))


if __name__ == "__main__":
    main()
