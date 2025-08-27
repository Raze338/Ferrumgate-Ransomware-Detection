# modelGenV6.py  (with dup check, CV, and clean split)
import hashlib
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, precision_recall_curve,
                             roc_auc_score)
from sklearn.model_selection import cross_val_score, train_test_split, GroupShuffleSplit

# ---------------------------
# Load & sanity
# ---------------------------
df = pd.read_csv("hybrid_synthetic_sql_dataset_v6.csv")

pos_cats = set(df.loc[df['label'] == 1, 'category'].unique())
assert pos_cats.issubset({"RANSOMWARE", "RANSOMWARE_BORDERLINE"})
assert not df.loc[df['label'] == 0, 'category'].astype(str).str.contains("RANSOMWARE", na=False).any()

print("Label/category counts:")
print(df.groupby(['label', 'category']).size())

# Add a stable hash of the *raw query text* for leakage checks
def qhash(s: str) -> str:
    return hashlib.sha1((str(s) or "").encode("utf-8")).hexdigest()

df["query_hash"] = df["query"].astype(str).map(qhash)

# --- DROP DUPLICATES BEFORE ANY SPLIT ---
before = len(df)
df = df.drop_duplicates(subset=["query_hash"]).reset_index(drop=True)
after = len(df)
print(f"Dropped {before - after} exact duplicate queries before splitting.")

# One-hot on raw df (OK: it only depends on query_type, not labels)
encoded = pd.get_dummies(df["query_type"], prefix="query_type")
df = pd.concat([df, encoded], axis=1)

# ---------------------------
# Feature list
# ---------------------------
feature_cols = [
    "entropy", "query_length", "num_tokens",
    # payload-aware:
    "num_literals", "avg_literal_entropy", "max_literal_entropy",
    "frac_high_entropy_literals", "longest_literal_len",
    # ratios:
    "ratio_non_alnum_in_literals", "ratio_digits_in_literals", "ratio_upper_in_literals",
    # NEW structural flags:
    "num_ids_in_list", "missing_where", "bulk_where_clause",
    "sensitive_table_match", "sensitive_col_match",
    "same_literal_reuse",
] + list(encoded.columns)

for c in feature_cols:
    if c not in df.columns:
        df[c] = 0.0

# ---------------------------
# Split on the RAW df first
# ---------------------------
train_df, test_df = train_test_split(
    df, test_size=0.2, random_state=42, stratify=df["label"]
)

# Train/test leakage check by query text
overlap = set(train_df["query_hash"]) & set(test_df["query_hash"])
print("Overlapping rows in train/test (by query text):", len(overlap))

# Build X/y AFTER the split
X_train = train_df[feature_cols]
y_train = train_df["label"].astype(int)
X_test  = test_df[feature_cols]
y_test  = test_df["label"].astype(int)

# ---------------------------
# Model
# ---------------------------
model = RandomForestClassifier(
    n_estimators=350,
    max_depth=None,
    min_samples_split=2,
    min_samples_leaf=1,
    random_state=42,
    class_weight={0: 1, 1: 1.5},
)
model.fit(X_train, y_train)

# ---------------------------
# Evaluation
# ---------------------------
probs = model.predict_proba(X_test)[:, 1]
y_pred_05 = (probs >= 0.5).astype(int)

print("\nAccuracy (0.5):", accuracy_score(y_test, y_pred_05))
print("ROC-AUC:", roc_auc_score(y_test, probs))
print("\nClassification Report (0.5):\n", classification_report(y_test, y_pred_05, digits=3))
print("Confusion Matrix (0.5):\n", confusion_matrix(y_test, y_pred_05))

prec, rec, thr = precision_recall_curve(y_test, probs)
f1s = 2 * prec * rec / (prec + rec + 1e-12)
best_idx = np.argmax(f1s[:-1])
best_thr = float(thr[best_idx])
print(f"\nBest threshold by F1: {best_thr:.3f} (F1={f1s[best_idx]:.3f})")

y_pred_best = (probs >= best_thr).astype(int)
print("\nClassification Report (best thr):\n", classification_report(y_test, y_pred_best, digits=3))
print("Confusion Matrix (best thr):\n", confusion_matrix(y_test, y_pred_best))

# ---------------------------
# 5-fold CV on the FULL data (quick sanity)
#   Note: this ignores the leak check; it's just a coarse signal.
# ---------------------------
X_full = df[feature_cols]
y_full = df["label"].astype(int)
cv_scores = cross_val_score(model, X_full, y_full, cv=5, scoring="f1")
print("\n5-fold CV F1 scores:", np.round(cv_scores, 4))
print("5-fold CV F1 mean:", round(cv_scores.mean(), 4))

# ---------------------------
# Save bundle
# ---------------------------
bundle = {
    "model": model,
    "feature_cols": feature_cols,
    "threshold": best_thr,
}
out_name = "entropy_rf_model_bundle.pkl6"
joblib.dump(bundle, out_name)
print(f"\nSaved model bundle -> {out_name}")

# optional: save feature importances + metrics snapshot
fi = pd.Series(model.feature_importances_, index=feature_cols).sort_values(ascending=False)
ts = datetime.now().strftime("%Y%m%d-%H%M%S")
fi.to_csv(f"feature_importances_{ts}.csv")
