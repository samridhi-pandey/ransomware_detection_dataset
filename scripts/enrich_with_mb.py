r"""
Look up each MalwareBazaar-sourced sample's family (signature), tags and file type.
Run on the HOST (needs internet). Only SHA-256 hashes are sent to abuse.ch.

Setup (PowerShell):
    $env:MB_KEY = "<your abuse.ch Auth-Key>"      # never paste the key into scripts/chat
    python enrich_with_mb.py manifest.csv manifest_enriched.csv
Resumable: results are cached in mb_cache.json.
"""
import csv, json, os, sys, time
import urllib.request, urllib.parse

import re


def find_key():
    """MB_KEY env var first; otherwise read it from the download script on this machine."""
    k = os.environ.get("MB_KEY")
    if k:
        return k
    for p in (r"C:\MalwareDataset\Scripts\download_more_malware.py",
              r"C:\MalwareDataset\Scripts\auto_download_malware.py"):
        if os.path.exists(p):
            m = re.search(r"""KEY\s*=\s*["']([A-Za-z0-9_\-]{30,})["']""",
                          open(p, encoding="utf-8", errors="ignore").read())
            if m:
                return m.group(1)
    return None


KEY = find_key()
if not KEY:
    sys.exit("No Auth-Key found. Set $env:MB_KEY or keep the key in your download script.")
IN = sys.argv[1] if len(sys.argv) > 1 else "manifest.csv"
OUT = sys.argv[2] if len(sys.argv) > 2 else "manifest_enriched.csv"
CACHE = "mb_cache.json"
cache = json.load(open(CACHE)) if os.path.exists(CACHE) else {}


def lookup(h):
    data = urllib.parse.urlencode({"query": "get_info", "hash": h}).encode()
    req = urllib.request.Request("https://mb-api.abuse.ch/api/v1/", data=data,
                                 headers={"Auth-Key": KEY, "User-Agent": "dataset-label-check"})
    with urllib.request.urlopen(req, timeout=30) as r:
        j = json.load(r)
    if j.get("query_status") != "ok":
        return {"status": j.get("query_status", "error")}
    d = j["data"][0]
    return {"status": "ok", "signature": d.get("signature") or "",
            "tags": ",".join(d.get("tags") or []), "file_type": d.get("file_type") or ""}


rows = list(csv.DictReader(open(IN, encoding="utf-8")))
todo = [r for r in rows if r["source"] == "MalwareBazaar" and r["sha256"] not in cache]
print("to look up: %d (cached: %d)" % (len(todo), len(cache)))
for i, r in enumerate(todo, 1):
    try:
        cache[r["sha256"]] = lookup(r["sha256"])
    except Exception as e:
        cache[r["sha256"]] = {"status": "error: %s" % e}
    if i % 25 == 0:
        json.dump(cache, open(CACHE, "w")); print(i, "/", len(todo))
    time.sleep(0.4)
json.dump(cache, open(CACHE, "w"))

RANSOM_WORDS = ("ransom", "lockbit", "conti", "blackcat", "alphv", "phobos", "revil", "sodinokibi",
                "hive", "darkside", "maze", "clop", "royal", "akira", "ryuk", "stop", "djvu",
                "wannacry", "cerber", "locky", "teslacrypt", "blackbasta", "babuk", "medusa",
                "play", "rhysida", "ragnar", "avos", "mallox", "makop", "dharma", "crysis")
out, suspicious = [], []
for r in rows:
    c = cache.get(r["sha256"], {})
    sig = c.get("signature", ""); tags = c.get("tags", "")
    r.update(mb_status=c.get("status", ""), mb_signature=sig, mb_tags=tags,
             mb_file_type=c.get("file_type", ""))
    blob = (sig + " " + tags).lower()
    looks_ransom = any(w in blob for w in RANSOM_WORDS)
    r["label_check"] = ""
    if r["source"] == "MalwareBazaar":
        if r["label"] == "Malware" and looks_ransom:
            r["label_check"] = "MALWARE_LOOKS_LIKE_RANSOMWARE"
        elif r["label"] == "Ransomware" and not looks_ransom:
            r["label_check"] = "RANSOMWARE_NOT_CONFIRMED"
    if r["label_check"]:
        suspicious.append(r)
    out.append(r)

with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)

from collections import Counter
print("\nlabel checks:", dict(Counter(r["label_check"] for r in out)))
print("\nTop ransomware signatures:")
for k, v in Counter(r["mb_signature"] for r in out
                    if r["label"] == "Ransomware" and r["source"] == "MalwareBazaar").most_common(20):
    print("  %-25s %d" % (k or "(none)", v))
print("\nTop malware signatures:")
for k, v in Counter(r["mb_signature"] for r in out
                    if r["label"] == "Malware" and r["source"] == "MalwareBazaar").most_common(20):
    print("  %-25s %d" % (k or "(none)", v))
print("\nWrote", OUT, "| flagged rows:", len(suspicious))
