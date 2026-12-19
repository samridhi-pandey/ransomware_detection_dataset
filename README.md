# Ransomware PE-Header Dataset

A static-analysis dataset of Windows PE header features, extracted with [`pefile`](https://github.com/erocarrera/pefile)
from real samples collected in an isolated Windows 10 virtual machine. It contains
**features and hashes only. No malware binaries are distributed.**

## Contents

| File | Description |
|---|---|
| `data/features_v2.csv` | 4,467 rows: `sha256`, `label`, `family`, plus 31 PE-header features |
| `data/manifest_v2.csv` | `sha256`, `label`, `family`, `source` for every row (provenance) |
| `scripts/` | Collection, extraction, labelling, merging and analysis scripts |

## Class counts

| Class | Samples | Named families | Unnamed singles |
|---|---|---|---|
| Ransomware | 1,576 | 88 | 27 |
| Other malware | 1,891 | 234 | 220 |
| Benign | 1,000 | n/a | 1,000 |
| **Total** | **4,467** | | |

Largest ransomware families: Stop 120, WannaCry 114, Sodinokibi 111, Hive 102, Phobos 100, Conti 95, LockBit 83, BlackCat 68.
Per-family caps (120 ransomware, 60 malware) keep any single family from dominating.

## Sources

- **Ransomware / malware:** [MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) and [theZoo](https://github.com/ytisf/theZoo).
  Labels and family names come from MalwareBazaar signatures; theZoo samples use their folder name as the family.
- **Benign:** Sysinternals Suite, PortableApps, and Windows system binaries (SysWOW64).

The `source` column in `manifest_v2.csv` records the origin of each row.

## Columns

`sha256` (identifier), `label` (`Benign` / `Malware` / `Ransomware`), `family`
(`single:<sha12>` for samples with no known family), and 31 features:

- **File header:** `Machine`, `NumberOfSections`, `TimeDateStamp`, `Characteristics`
- **Optional header:** linker versions, `SizeOfCode`, `SizeOfInitializedData`, `SizeOfUninitializedData`,
  `AddressOfEntryPoint`, `ImageBase`, `SectionAlignment`, `FileAlignment`, OS / image / subsystem versions,
  `SizeOfImage`, `SizeOfHeaders`, `CheckSum`, `Subsystem`, `DllCharacteristics`, stack and heap sizes,
  `NumberOfRvaAndSizes`
- **Derived:** `SectionsMeanEntropy`, `SectionsMaxEntropy`, `SectionsMinEntropy`, `ImportedDlls`, `ImportedFunctions`

## Method

1. Samples were stored as password-protected archives and unpacked only inside an isolated VM.
   Files were identified as PE by the `MZ` magic bytes, not by extension, and parsed with `pefile`. **Nothing was executed.**
2. Duplicates were removed by SHA-256.
3. Files shorter than their declared section extent were dropped as truncated.
4. Labels were cross-checked against MalwareBazaar signatures. Samples labelled malware that were
   actually ransomware, and ransomware whose signature was a different malware type, were removed.

## Recommended evaluation

**Always split by `family`** (for example `GroupKFold` or `GroupShuffleSplit`). Variants of one family have
near-identical headers, so a random split leaks families across train and test and inflates scores. Report macro-F1.

Reference baselines (scikit-learn defaults, 5-fold family-grouped CV, macro-F1, `scripts/analyze_features.py`):

| Task | RandomForest | HistGradBoost |
|---|---|---|
| Benign vs Ransomware | 0.976 ± 0.006 | 0.979 ± 0.005 |
| Ransomware vs Other malware | 0.724 ± 0.084 | 0.735 ± 0.087 |
| 3-class | 0.799 ± 0.057 | 0.814 ± 0.065 |

## Limitations

- Labels are signature-based. Samples were not detonated, so a few mislabels are possible.
- About 220 malware rows have no family name and are the least verified.
- Benign samples have no family information and come from a narrow set of sources.
- Part of the malware comes from theZoo (roughly 2008 to 2015), while MalwareBazaar samples are recent.
- VirusShare was not used.
- Header features alone separate ransomware from other malware only moderately (macro-F1 about 0.73 under family-disjoint evaluation).

## Reproducing

The binaries are not included. Look up each `sha256` on MalwareBazaar to re-download a sample, handle it
only in an isolated VM, then run `scripts/extract_v2.py` and `scripts/merge_mb_download.py`.
`scripts/download_mb_samples.py` reads your abuse.ch Auth-Key from the `MB_KEY` environment variable. Never put a key in a file.

## Safety

The underlying samples are live malware. Do not run them. Handle them only in an isolated, snapshotted VM with no shared folders.

## License

Data (`data/`): CC BY 4.0, see `LICENSE-DATA`. Code (`scripts/`): MIT, see `LICENSE`.
Upstream sources keep their own terms (MalwareBazaar, theZoo, Sysinternals, PortableApps).

## Citation

Please cite the accompanying paper: *Hybrid Ransomware Detection Framework using Static PE Header Analysis,
CIC-MalMem Behavioural Features, and Zero-Shot Uncertainty-Aware Classification.*
