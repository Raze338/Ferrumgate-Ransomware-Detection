# train_model.py (v4.1 – with metrics & artifacts)
import json, time
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    precision_recall_curve, roc_auc_score
)
import joblib

RUN_TS = time.strftime("%Y%m%d-%H%M%S")
BUNDLE_PATH = f"entropy_rf_model_bundle.pkl5"       # keep name stable for API
METRICS_PATH = f"training_metrics_{RUN_TS}.json"
IMPORTANCES_CSV = f"feature_importances_{RUN_TS}.csv"

# --- Load ---
df = pd.read_csv("hybrid_synthetic_sql_dataset_v5.csv")

# --- Sanity checks for labels/categories ---
pos_cats = set(df.loc[df['label'] == 1, 'category'].unique())
allowed_pos = {"RANSOMWARE", "RANSOMWARE_BORDERLINE"}
assert pos_cats.issubset(allowed_pos), f"Unexpected positive categories: {pos_cats}"

neg_has_ransom = df.loc[df['label'] == 0, 'category'].astype(str).str.contains("RANSOMWARE", na=False).any()
assert not neg_has_ransom, "Found negative rows with ransomware categories!"

print("Label/category counts:")
print(df.groupby(['label', 'category']).size(), "\n")

# --- One-hot encode query_type ---
encoded = pd.get_dummies(df["query_type"], prefix="query_type")
df = pd.concat([df, encoded], axis=1)

# --- Feature set (legacy + payload-aware) ---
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

# Ensure all expected columns exist & are float
for c in feature_cols:
    if c not in df.columns:
        df[c] = 0.0
df[feature_cols] = df[feature_cols].astype(float)

X = df[feature_cols]
y = df["label"].astype(int)

# --- Split ---
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# --- Model ---
model = RandomForestClassifier(
    n_estimators=300,
    max_depth=None,
    min_samples_split=2,
    min_samples_leaf=1,
    random_state=42,
    class_weight={0: 1, 1: 2}  # bias toward catching positives
)
model.fit(X_train, y_train)

# --- Evaluate (0.5) ---
probs = model.predict_proba(X_test)[:, 1]
y_pred_05 = (probs >= 0.5).astype(int)

acc_05 = accuracy_score(y_test, y_pred_05)
roc_05 = roc_auc_score(y_test, probs)
cm_05 = confusion_matrix(y_test, y_pred_05).tolist()
print(f"Accuracy (0.5): {acc_05:.3f}")
print(f"ROC-AUC: {roc_05:.3f}\n")
print("Classification Report (0.5):\n", classification_report(y_test, y_pred_05, digits=3))
print("Confusion Matrix (0.5):\n", confusion_matrix(y_test, y_pred_05))

# --- Best threshold by F1 ---
prec, rec, thr = precision_recall_curve(y_test, probs)
f1s = 2 * prec * rec / (prec + rec + 1e-12)
best_idx = np.argmax(f1s[:-1])  # thr has len-1 vs prec/rec
best_thr = float(thr[best_idx])
y_pred_best = (probs >= best_thr).astype(int)

acc_best = accuracy_score(y_test, y_pred_best)
roc_best = roc_05  # ROC-AUC is threshold-independent
cm_best = confusion_matrix(y_test, y_pred_best).tolist()
print(f"\nBest threshold by F1: {best_thr:.3f} (F1={f1s[best_idx]:.3f})\n")
print("Classification Report (best thr):\n", classification_report(y_test, y_pred_best, digits=3))
print("Confusion Matrix (best thr):\n", confusion_matrix(y_test, y_pred_best))

# --- Save artifacts ---
# 1) Feature importances
fi = pd.DataFrame({
    "feature": feature_cols,
    "importance": model.feature_importances_
}).sort_values("importance", ascending=False)
fi.to_csv(IMPORTANCES_CSV, index=False)
print(f"\nSaved feature importances -> {IMPORTANCES_CSV}")

# 2) Bundle (model + feature list + **best** threshold)
bundle = {
    "model": model,
    "feature_cols": feature_cols,
    "threshold": best_thr
}
joblib.dump(bundle, BUNDLE_PATH)
print(f"Saved model bundle -> {BUNDLE_PATH}")

# 3) Metrics JSON (useful for your report)
metrics = {
    "run_timestamp": RUN_TS,
    "data_file": "hybrid_synthetic_sql_dataset_v5.csv",
    "n_train": int(len(X_train)),
    "n_test": int(len(X_test)),
    "threshold_default": 0.5,
    "threshold_best_f1": best_thr,
    "metrics_at_0.5": {
        "accuracy": acc_05,
        "roc_auc": roc_05,
        "confusion_matrix": cm_05
    },
    "metrics_at_best": {
        "accuracy": acc_best,
        "roc_auc": roc_best,
        "confusion_matrix": cm_best
    },
    "class_balance": df["label"].value_counts().to_dict()
}
with open(METRICS_PATH, "w") as f:
    json.dump(metrics, f, indent=2)
print(f"Saved metrics -> {METRICS_PATH}")
