import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import matplotlib.pyplot as plt
import seaborn as sns
import joblib

# Load the noisy dataset
df = pd.read_csv("hybrid_synthetic_noisy_sql_dataset2.csv")

# One-hot encode query_type
encoded = pd.get_dummies(df["query_type"], prefix="query_type")
df = pd.concat([df, encoded], axis=1)

# Prepare features and labels
feature_cols = ["entropy", "query_length", "num_tokens"] + list(encoded.columns)

# Split full dataframe to retain 'category'
df_train, df_test = train_test_split(df, test_size=0.2, random_state=42, stratify=df["label"])

X_train = df_train[feature_cols]
y_train = df_train["label"]
X_test = df_test[feature_cols]
y_test = df_test["label"]

# Initialize and train the Random Forest model
model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight={0: 1, 1: 3})
model.fit(X_train, y_train)

# Predictions with custom threshold
y_pred = (model.predict_proba(X_test)[:, 1] > 0.3).astype(int)

# Evaluation
print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n", classification_report(y_test, y_pred))

# Evaluate on gray-area samples
gray_mask = df_test["category"] == "GRAY"
gray_preds = y_pred[gray_mask]
gray_total = gray_mask.sum()
gray_detected = gray_preds.sum()

print(f"\nGray-area Queries Detected as Ransomware: {gray_detected} / {gray_total}")

# Feature importances
importances = model.feature_importances_
sorted_indices = np.argsort(importances)[::-1]
print("\nFeature Importances:")
for i in sorted_indices:
    print(f"{feature_cols[i]}: {importances[i]:.4f}")

# Confusion Matrix
cm = confusion_matrix(y_test, y_pred)
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=["Normal", "Ransomware"], yticklabels=["Normal", "Ransomware"])
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.title("Confusion Matrix")
plt.show()

# Save evaluation report
with open("model_evaluation.txt", "w") as f:
    f.write("Accuracy: {:.4f}\n".format(accuracy_score(y_test, y_pred)))
    f.write("\nClassification Report:\n")
    f.write(classification_report(y_test, y_pred))

# Save the model
joblib.dump(model, "entropy_rf_model_20k.pkl")
print("Model saved as entropy_rf_model_20k.pkl")