# train_model.py (fixed for borderline ransomware)
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    precision_recall_curve
)
import joblib

# Load
df = pd.read_csv("hybrid_synthetic_sql_dataset_v5.csv")  # <- new v4 file

# --- Sanity checks for labels/categories ---
pos_cats = set(df.loc[df['label'] == 1, 'category'].unique())
allowed_pos = {"RANSOMWARE", "RANSOMWARE_BORDERLINE"}
assert pos_cats.issubset(allowed_pos), f"Unexpected positive categories: {pos_cats}"

# ensure no negative rows have a ransomware* category
neg_has_ransom = df.loc[df['label'] == 0, 'category'].astype(str).str.contains("RANSOMWARE", na=False).any()
assert not neg_has_ransom, "Found negative rows with ransomware categories!"

# quick breakdown (useful to see mix)
print("Label/category counts:")
print(df.groupby(['label', 'category']).size())

# One-hot encode query_type
encoded = pd.get_dummies(df["query_type"], prefix="query_type")
df = pd.concat([df, encoded], axis=1)

# Feature set (old + new)
feature_cols = [
    "entropy",
    "query_length",
    "num_tokens",
    # payload-aware:
    "num_literals",
    "avg_literal_entropy",
    "max_literal_entropy",
    "frac_high_entropy_literals",
    "longest_literal_len",
    # text ratios on literals:
    "ratio_non_alnum_in_literals",
    "ratio_digits_in_literals",
    "ratio_upper_in_literals",
] + list(encoded.columns)

# Handle any missing due to edge cases
for c in feature_cols:
    if c not in df.columns:
        df[c] = 0.0

X = df[feature_cols]
y = df["label"].astype(int)

# Split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# Model
model = RandomForestClassifier(
    n_estimators=300,
    max_depth=None,
    min_samples_split=2,
    min_samples_leaf=1,
    random_state=42,
    class_weight={0: 1, 1: 2}  # bias towards catching positives
)
model.fit(X_train, y_train)

# Evaluate with default 0.5 threshold
probs = model.predict_proba(X_test)[:, 1]
y_pred_05 = (probs >= 0.5).astype(int)
print("\nAccuracy (0.5):", accuracy_score(y_test, y_pred_05))
print("\nClassification Report (0.5):\n", classification_report(y_test, y_pred_05, digits=3))
print("Confusion Matrix (0.5):\n", confusion_matrix(y_test, y_pred_05))

# Find a better threshold via F1
prec, rec, thr = precision_recall_curve(y_test, probs)
f1s = 2 * prec * rec / (prec + rec + 1e-12)
best_idx = np.argmax(f1s[:-1])  # thr has len-1 vs prec/rec
best_thr = thr[best_idx]
print(f"\nBest threshold by F1: {best_thr:.3f} (F1={f1s[best_idx]:.3f})")

y_pred_best = (probs >= best_thr).astype(int)
print("\nClassification Report (best thr):\n", classification_report(y_test, y_pred_best, digits=3))
print("Confusion Matrix (best thr):\n", confusion_matrix(y_test, y_pred_best))

# Save bundle (model + feature list + threshold)
bundle = {
    "model": model,
    "feature_cols": feature_cols,
    "threshold": float(best_thr)
}
joblib.dump(bundle, "entropy_rf_model_bundle.pkl5")
print("\nSaved model bundle -> entropy_rf_model_bundle.pkl5")
