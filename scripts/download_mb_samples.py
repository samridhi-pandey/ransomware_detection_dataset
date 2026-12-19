r"""
Download Windows PE (exe/dll) samples from MalwareBazaar BY FAMILY, on the HOST.
Only encrypted .zip files are saved (password "infected"); nothing is extracted or run here.

    $env:MB_KEY = "<your abuse.ch Auth-Key>"        # session only, never in this file
    python download_mb_samples.py mb_download

Output:
    mb_download\Ransomware\<sha256>.zip
    mb_download\Malware\<sha256>.zip
    mb_download\manifest_download.csv   sha256,class,signature,tags,file_type,file_size,first_seen
Resumable: existing zips are skipped. Zips named by SHA-256 are recognised by the
extraction pipeline as MalwareBazaar samples.
"""
import csv, json, os, random, sys, time
import urllib.parse, urllib.request

KEY = os.environ.get("MB_KEY")
if not KEY:
    sys.exit("Set $env:MB_KEY first (session only).")
API = "https://mb-api.abuse.ch/api/v1/"
OUT = sys.argv[1] if len(sys.argv) > 1 else "mb_download"
GOAL = {"Ransomware": 900, "Malware": 900}      # oversample: some will duplicate what you have
CAP = {"Ransomware": 120, "Malware": 40}        # max per family
SEED = 7
PAUSE = 0.7

RANSOM = ["Stop", "Sodinokibi", "Phobos", "Hive", "WannaCry", "Conti", "LockBit", "BlackCat",
          "DarkSide", "Ryuk", "BlackBasta", "Medusa", "MedusaLocker", "Maze", "Clop", "Chaos",
          "Akira", "Royal", "Rhysida", "Babuk", "Makop", "Dharma", "Crysis", "Mallox",
          "TargetCompany", "GandCrab", "Cerber", "Locky", "NetWalker", "Cuba", "Play", "PLAY",
          "Mimic", "Embargo", "8Base", "Monti", "Quantum", "Nefilim", "AvosLocker", "Ragnar",
          "RansomHub", "Qilin", "Cring", "Thanos", "Egregor", "REvil", "Magniber", "Djvu"]
MALWARE = ["ValleyRAT", "NanoCore", "Vidar", "RemcosRAT", "LummaStealer", "RevStealer",
           "njrat", "SalatStealer", "AsyncRAT", "OverlordRAT", "CobaltStrike", "RemusStealer",
           "Nebula", "DarkComet", "AgentTesla", "Formbook", "RedLineStealer", "Amadey",
           "SnakeKeylogger", "QuasarRAT", "XWorm", "Emotet", "QakBot", "IcedID", "Raccoon",
           "StealC", "SmokeLoader", "Lokibot", "Rhadamanthys", "Mirai", "Dridex", "TrickBot",
           "Gh0stRAT", "PlugX", "ShadowPad", "Latrodectus", "Pikabot", "DCRat", "BlackMoon",
           "AveMariaRAT", "Sliver", "Havoc", "Bumblebee", "GuLoader", "Raccoon", "Danabot",
           "PureLogsStealer", "MassLogger", "ModiLoader", "NetSupport", "Warzone"]
RANSOM_WORDS = ("ransom", "locker", "crypt", "lockbit", "conti", "revil", "sodinokibi", "phobos",
                "blackcat", "hive", "wannacry", "ryuk", "stop", "djvu", "babuk", "akira")


def post(fields, raw=False):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(API, data=data,
                                 headers={"Auth-Key": KEY, "User-Agent": "pe-dataset-research"})
    with urllib.request.urlopen(req, timeout=120) as r:
        b = r.read()
    return b if raw else json.loads(b)


def candidates(cls, sigs):
    rng = random.Random(SEED)
    per_sig = {}
    for s in sigs:
        try:
            j = post({"query": "get_siginfo", "signature": s, "limit": 1000})
        except Exception as e:
            print("  %-16s error %s" % (s, e)); time.sleep(PAUSE); continue
        if j.get("query_status") != "ok":
            print("  %-16s %s" % (s, j.get("query_status"))); time.sleep(PAUSE); continue
        rows = []
        for d in j["data"]:
            if (d.get("file_type") or "").lower() not in ("exe", "dll"):
                continue
            tags = [t.lower() for t in (d.get("tags") or [])]
            if cls == "Malware" and any(w in " ".join(tags + [(d.get("signature") or "").lower()])
                                        for w in RANSOM_WORDS):
                continue
            rows.append(d)
        rng.shuffle(rows)
        per_sig[s] = rows[:CAP[cls]]
        print("  %-16s usable=%-4d taking=%d" % (s, len(rows), len(per_sig[s])))
        time.sleep(PAUSE)
    # round-robin across families so no family dominates the early picks
    order, i = [], 0
    while any(i < len(v) for v in per_sig.values()):
        for s in sigs:
            v = per_sig.get(s, [])
            if i < len(v):
                order.append(v[i])
        i += 1
    return order


os.makedirs(OUT, exist_ok=True)
man_path = os.path.join(OUT, "manifest_download.csv")
new_file = not os.path.exists(man_path)
mf = open(man_path, "a", newline="", encoding="utf-8")
mw = csv.writer(mf)
if new_file:
    mw.writerow(["sha256", "class", "signature", "tags", "file_type", "file_size", "first_seen"])

for cls, sigs in (("Ransomware", RANSOM), ("Malware", MALWARE)):
    print("\n== %s: looking up families ==" % cls)
    order = candidates(cls, sigs)
    print("candidates: %d, goal: %d" % (len(order), GOAL[cls]))
    os.makedirs(os.path.join(OUT, cls), exist_ok=True)
    ok = 0
    for d in order:
        if ok >= GOAL[cls]:
            break
        sha = d["sha256_hash"]
        path = os.path.join(OUT, cls, sha + ".zip")
        if os.path.exists(path):
            ok += 1; continue
        try:
            b = post({"query": "get_file", "sha256_hash": sha}, raw=True)
        except Exception as e:
            print("  fail", sha[:12], e); time.sleep(PAUSE); continue
        if b[:2] != b"PK":
            print("  not a zip", sha[:12], b[:60]); time.sleep(PAUSE); continue
        with open(path, "wb") as f:
            f.write(b)
        mw.writerow([sha, cls, d.get("signature") or "", ",".join(d.get("tags") or []),
                     d.get("file_type") or "", d.get("file_size") or "", d.get("first_seen") or ""])
        mf.flush(); ok += 1
        if ok % 25 == 0:
            print("  %s downloaded %d / %d" % (cls, ok, GOAL[cls]))
        time.sleep(PAUSE)
    print("%s done: %d zips" % (cls, ok))
mf.close()
print("\nManifest:", man_path)
