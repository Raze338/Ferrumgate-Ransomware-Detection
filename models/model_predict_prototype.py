import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.preprocessing import OneHotEncoder

# Load the dataset
df = pd.read_csv("synthetic_sql_dataset.csv")

# Ensure query_type exists
if "query_type" not in df.columns:
    df["query_type"] = df["query"].apply(lambda x: x.split()[0].upper())

# One-hot encode query_type
encoded = pd.get_dummies(df["query_type"], prefix="query_type")
df = pd.concat([df, encoded], axis=1)

# Add new features
df["query_length"] = df["query"].apply(len)
df["num_tokens"] = df["query"].apply(lambda x: len(x.split()))

# Feature selection (only using entropy for now)
# X = df[["entropy"]]
# X = df[["entropy", "query_length", "num_tokens", "query_type_<encoded>"]]
feature_cols = ["entropy", "query_length", "num_tokens"] + list(encoded.columns)
X = df[feature_cols]
y = df["label"]

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

# Initialize and train the Random Forest model
# model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced')
model = RandomForestClassifier(n_estimators=100, random_state=42, class_weight={0: 1, 1: 3})
model.fit(X_train, y_train)

# Predictions
# y_pred = model.predict(X_test)
y_pred = (model.predict_proba(X_test)[:, 1] > 0.3).astype(int)

# Evaluation
print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n", classification_report(y_test, y_pred))

# Confusion Matrix
cm = confusion_matrix(y_test, y_pred)
sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", xticklabels=["Normal", "Ransomware"], yticklabels=["Normal", "Ransomware"])
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.title("Confusion Matrix")
plt.show()

# Save the model
import joblib
joblib.dump(model, "entropy_rf_model.pkl2")
print("Model saved as entropy_rf_model.pkl2")
