# modelGenV6.py  (grouped split + grouped CV + leak guard)
import hashlib
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, classification_report, confusion_matrix,
    precision_recall_curve, roc_auc_score
)
from sklearn.model_selection import (
    cross_val_score, GroupShuffleSplit, GroupKFold
)

# ---------------------------
# Load & sanity
# ---------------------------
df = pd.read_csv("hybrid_synthetic_sql_dataset_v10.csv")

pos_cats = set(df.loc[df['label'] == 1, 'category'].unique())
assert pos_cats.issubset({"RANSOMWARE", "RANSOMWARE_BORDERLINE"})
assert not df.loc[df['label'] == 0, 'category'].astype(str).str.contains("RANSOMWARE", na=False).any()

print("Label/category counts:")
print(df.groupby(['label', 'category']).size())

# Stable hash of the RAW query text for grouping/leak checks
def qhash(s: str) -> str:
    return hashlib.sha1((str(s) or "").encode("utf-8")).hexdigest()

df["query_hash"] = df["query"].astype(str).map(qhash)

# ---------------------------
# Drop exact duplicate queries BEFORE splitting
# ---------------------------
before = len(df)
df = df.drop_duplicates(subset=["query_hash"]).reset_index(drop=True)
after = len(df)
print(f"Dropped {before - after} exact duplicate queries before splitting.")

# One-hot on raw df (safe: based only on query_type, not labels)
encoded = pd.get_dummies(df["query_type"], prefix="query_type")
df = pd.concat([df, encoded], axis=1)

# ---------------------------
# Feature list
# ---------------------------
# keep your existing payload/ratio/query_type features...
feature_cols = [
    "entropy", "query_length", "num_tokens",
    "num_literals", "avg_literal_entropy", "max_literal_entropy",
    "frac_high_entropy_literals", "longest_literal_len",
    "ratio_non_alnum_in_literals", "ratio_digits_in_literals",
    "ratio_upper_in_literals",
    # keep structural/context cues ON:
    "missing_where",
    "sensitive_table_match",
    "sensitive_col_match",        # ← ADD THIS
    "num_ids_in_list",
    "same_literal_reuse",
] + list(encoded.columns)


for c in feature_cols:
    if c not in df.columns:
        df[c] = 0.0

# Keep ONLY these ablated; we want missing_where + sensitive_table_match INCLUDED
ABLATE = [
    # keep these commented out (do NOT ablate):
    # "missing_where",
    # "sensitive_table_match",
    # "sensitive_col_match",
    "bulk_where_clause",   # ← optional to ablate; it’s a very heavy cue
]
feature_cols = [f for f in feature_cols if f not in ABLATE]
print("Features used after ablation:", feature_cols)



X_full = df[feature_cols]
y_full = df["label"].astype(int)
groups = df["query_hash"]  # group by raw text so identical queries don't leak

# ---------------------------
# Grouped train/test split (no shared queries)
# ---------------------------
gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
train_idx, test_idx = next(gss.split(X_full, y_full, groups=groups))

X_train, X_test = X_full.iloc[train_idx], X_full.iloc[test_idx]
y_train, y_test = y_full.iloc[train_idx], y_full.iloc[test_idx]
train_hashes = set(groups.iloc[train_idx])
test_hashes  = set(groups.iloc[test_idx])
overlap = train_hashes & test_hashes
print("Overlapping rows in train/test (by query text):", len(overlap))

# ---------------------------
# Model
# ---------------------------
model = RandomForestClassifier(
    n_estimators=300,
    max_depth=18,              # cap depth
    min_samples_leaf=3,        # reduce variance
    max_features="sqrt",       # feature subsampling
    random_state=42,
    class_weight={0:1, 1:1.5},
)

model.fit(X_train, y_train)

# ---------------------------
# Evaluation (holdout)
# ---------------------------
probs = model.predict_proba(X_test)[:, 1]
y_pred_05 = (probs >= 0.5).astype(int)

print("\nAccuracy (0.5):", accuracy_score(y_test, y_pred_05))
print("ROC-AUC:", roc_auc_score(y_test, probs))
print("\nClassification Report (0.5):\n", classification_report(y_test, y_pred_05, digits=3))
print("Confusion Matrix (0.5):\n", confusion_matrix(y_test, y_pred_05))

prec, rec, thr = precision_recall_curve(y_test, probs)
f1s = 2 * prec * rec / (prec + rec + 1e-12)
best_idx = np.argmax(f1s[:-1])  # thr has len-1 vs prec/rec
best_thr = float(thr[best_idx])
print(f"\nBest threshold by F1: {best_thr:.3f} (F1={f1s[best_idx]:.3f})")

y_pred_best = (probs >= best_thr).astype(int)
print("\nClassification Report (best thr):\n", classification_report(y_test, y_pred_best, digits=3))
print("Confusion Matrix (best thr):\n", confusion_matrix(y_test, y_pred_best))

# ---------------------------
# Grouped 5-fold CV (no shared queries across folds)
# ---------------------------
gkf = GroupKFold(n_splits=5)
cv_scores = cross_val_score(
    model, X_full, y_full,
    cv=gkf.split(X_full, y_full, groups=groups),
    scoring="f1"
)
print("\n5-fold GroupKFold F1 scores:", np.round(cv_scores, 4))
print("5-fold GroupKFold F1 mean:", round(cv_scores.mean(), 4))

# ---------------------------
# Save bundle
# ---------------------------
bundle = {
    "model": model,
    "feature_cols": feature_cols,
    "threshold": best_thr,
}
out_name = "entropy_rf_model_bundle.pkl11"
joblib.dump(bundle, out_name)
print(f"\nSaved model bundle -> {out_name}")

# Optional: save feature importances
fi = pd.Series(model.feature_importances_, index=feature_cols).sort_values(ascending=False)
print("\nTop 10 features by importance:")
print(fi.head(10))

ts = datetime.now().strftime("%Y%m%d-%H%M%S")
fi.to_csv(f"feature_importances_{ts}.csv")
