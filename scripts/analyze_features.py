r"""
Correlation + Boruta feature selection + quick baseline, entirely offline.
Run in the VM:  python C:\analyze_features.py
Input : C:\pe_features_balanced.csv
Output: C:\analysis\  (corr_matrix.csv, corr_heatmap.png, high_corr_pairs.csv,
                       boruta_results.csv, baseline_results.csv, split_report.txt)
"""
import os, warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, accuracy_score
from sklearn.model_selection import GroupShuffleSplit

warnings.filterwarnings("ignore")
import sys
IN = sys.argv[1] if len(sys.argv) > 1 else r"C:\pe_features_balanced.csv"
OUT = sys.argv[2] if len(sys.argv) > 2 else r"C:\analysis"
os.makedirs(OUT, exist_ok=True)
SEED = 42
META = ["sha256", "label", "origin", "family"]

df = pd.read_csv(IN)
feat = [c for c in df.columns if c not in META]
X_all = df[feat].apply(pd.to_numeric, errors="coerce").fillna(0)

# 1. drop constant columns
const = [c for c in feat if X_all[c].nunique() <= 1]
feat = [c for c in feat if c not in const]
X_all = X_all[feat]
print("features: %d (dropped constant: %s)" % (len(feat), const))

# 2. correlation matrix
corr = X_all.corr(method="spearman")
corr.to_csv(os.path.join(OUT, "corr_matrix.csv"))
pairs = [(a, b, corr.loc[a, b]) for i, a in enumerate(feat) for b in feat[i + 1:]
         if abs(corr.loc[a, b]) >= 0.90]
pd.DataFrame(pairs, columns=["feature_a", "feature_b", "spearman"]) \
    .sort_values("spearman", key=abs, ascending=False) \
    .to_csv(os.path.join(OUT, "high_corr_pairs.csv"), index=False)
fig, ax = plt.subplots(figsize=(13, 11))
im = ax.imshow(corr.values, cmap="coolwarm", vmin=-1, vmax=1)
ax.set_xticks(range(len(feat))); ax.set_xticklabels(feat, rotation=90, fontsize=7)
ax.set_yticks(range(len(feat))); ax.set_yticklabels(feat, fontsize=7)
fig.colorbar(im, ax=ax, fraction=0.03)
ax.set_title("Spearman correlation of PE features")
fig.tight_layout(); fig.savefig(os.path.join(OUT, "corr_heatmap.png"), dpi=150); plt.close(fig)
print("pairs with |rho|>=0.90: %d" % len(pairs))

# 3. family-grouped split: no family on both sides
groups = df["family"].values
gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
tr, te = next(gss.split(X_all, df["label"], groups))
Xtr, Xte = X_all.iloc[tr], X_all.iloc[te]
ytr, yte = df["label"].iloc[tr].values, df["label"].iloc[te].values
with open(os.path.join(OUT, "split_report.txt"), "w") as f:
    f.write("train %d / test %d\n" % (len(tr), len(te)))
    f.write("train labels:\n%s\n" % pd.Series(ytr).value_counts())
    f.write("test labels:\n%s\n" % pd.Series(yte).value_counts())
    f.write("families shared across split: %d\n" %
            len(set(groups[tr]) & set(groups[te])))
print(open(os.path.join(OUT, "split_report.txt")).read())

# 4. Boruta on the TRAIN split only (no test leakage)
rf_b = RandomForestClassifier(n_estimators=200, max_depth=7, n_jobs=-1,
                              class_weight="balanced", random_state=SEED)
try:
    from boruta import BorutaPy
    bor = BorutaPy(rf_b, n_estimators="auto", max_iter=100, perc=100,
                   alpha=0.05, random_state=SEED, verbose=0)
    bor.fit(Xtr, pd.Series(ytr))  # this boruta version calls .values on its inputs
    res = pd.DataFrame({"feature": feat, "rank": bor.ranking_,
                        "confirmed": bor.support_, "tentative": bor.support_weak_})
except Exception as e:
    print("BorutaPy failed (%s); using shadow-feature fallback" % e)
    rng = np.random.RandomState(SEED)
    hits = np.zeros(len(feat))
    runs = 50
    for _ in range(runs):
        shadow = Xtr.apply(lambda c: rng.permutation(c.values))
        shadow.columns = ["s_" + c for c in feat]
        m = RandomForestClassifier(n_estimators=100, max_depth=7, n_jobs=-1,
                                   class_weight="balanced", random_state=rng.randint(1e6))
        m.fit(pd.concat([Xtr, shadow], axis=1), ytr)
        imp = m.feature_importances_
        hits += imp[:len(feat)] > imp[len(feat):].max()
    res = pd.DataFrame({"feature": feat, "rank": 0, "confirmed": hits / runs > 0.5,
                        "tentative": False})
    res["rank"] = (-hits).argsort().argsort() + 1
res = res.sort_values(["confirmed", "rank"], ascending=[False, True])
res.to_csv(os.path.join(OUT, "boruta_results.csv"), index=False)
sel = list(res.loc[res.confirmed, "feature"])
print("Boruta confirmed %d / %d: %s" % (len(sel), len(feat), sel))

# 5. baseline: all vs selected vs selected-without-timestamp, 3-class + 2 tasks
def run(cols, name, mask_tr, mask_te):
    if not cols:
        return None
    m = RandomForestClassifier(n_estimators=200, n_jobs=-1, class_weight="balanced",
                               random_state=SEED)
    m.fit(Xtr.loc[mask_tr, cols], ytr[mask_tr])
    p = m.predict(Xte.loc[mask_te, cols])
    y = yte[mask_te]
    return {"setting": name, "n_features": len(cols), "acc": accuracy_score(y, p),
            "macro_f1": f1_score(y, p, average="macro")}

tasks = {
    "3-class": (np.ones(len(ytr), bool), np.ones(len(yte), bool)),
    "T1 Benign-vs-Ransomware": (np.isin(ytr, ["Benign", "Ransomware"]),
                                np.isin(yte, ["Benign", "Ransomware"])),
    "T2 Ransomware-vs-Malware": (np.isin(ytr, ["Ransomware", "Malware"]),
                                 np.isin(yte, ["Ransomware", "Malware"])),
}
sets = {"all": feat, "boruta": sel,
        "boruta_no_TimeDateStamp": [c for c in sel if c != "TimeDateStamp"]}
rows = []
for t, (a, b) in tasks.items():
    for n, cols in sets.items():
        r = run(cols, n, a, b)
        if r:
            r["task"] = t; rows.append(r)
base = pd.DataFrame(rows)[["task", "setting", "n_features", "acc", "macro_f1"]]
base.to_csv(os.path.join(OUT, "baseline_results.csv"), index=False)
print(base.round(4).to_string(index=False))
# 6. family-grouped 5-fold CV, model comparison on all features
from sklearn.model_selection import GroupKFold
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.svm import SVC
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

y_all = df["label"].values
models = {
    "RandomForest": lambda: RandomForestClassifier(n_estimators=200, n_jobs=-1,
                                                   class_weight="balanced", random_state=SEED),
    "ExtraTrees": lambda: ExtraTreesClassifier(n_estimators=200, n_jobs=-1,
                                               class_weight="balanced", random_state=SEED),
    "HistGradBoost": lambda: HistGradientBoostingClassifier(random_state=SEED),
    "SVM_RBF": lambda: make_pipeline(StandardScaler(),
                                     SVC(C=1.0, kernel="rbf", class_weight="balanced")),
}
task_masks = {
    "3-class": np.ones(len(y_all), bool),
    "T1 Benign-vs-Ransomware": np.isin(y_all, ["Benign", "Ransomware"]),
    "T2 Ransomware-vs-Malware": np.isin(y_all, ["Ransomware", "Malware"]),
}
cv_rows = []
for t, mk in task_masks.items():
    Xm, ym, gm = X_all[mk].reset_index(drop=True), y_all[mk], groups[mk]
    for mn, make in models.items():
        f1s = []
        for a, b in GroupKFold(n_splits=5).split(Xm, ym, gm):
            m = make(); m.fit(Xm.iloc[a], ym[a])
            f1s.append(f1_score(ym[b], m.predict(Xm.iloc[b]), average="macro"))
        cv_rows.append({"task": t, "model": mn, "macro_f1_mean": np.mean(f1s),
                        "macro_f1_std": np.std(f1s)})
        print("%-26s %-14s %.4f +/- %.4f" % (t, mn, np.mean(f1s), np.std(f1s)))
pd.DataFrame(cv_rows).to_csv(os.path.join(OUT, "cv_results.csv"), index=False)

print("\nDone. Outputs in", OUT)
