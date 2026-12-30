import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib

df = pd.read_csv('../data/PE_Header.csv')
df = df.drop(columns=['SHA256'])

X = df.drop(columns=['Type'])
y = df['Type']
X = X.fillna(0)

# Save the exact feature order - the UI needs this later
feature_columns = X.columns.tolist()
joblib.dump(feature_columns, '../models/feature_columns.pkl')

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

model = RandomForestClassifier(
    n_estimators=500,
    class_weight='balanced',
    random_state=42,
    n_jobs=-1
)
model.fit(X_train, y_train)

y_pred = model.predict(X_test)
print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}\n")
print(classification_report(y_test, y_pred))
print(confusion_matrix(y_test, y_pred))

importances = pd.Series(model.feature_importances_, index=feature_columns)
top_features = importances.sort_values(ascending=False).head(10)
print("\nTop 10 most predictive PE header features:\n")
print(top_features)
joblib.dump(model, '../models/malware_type_classifier.pkl')
print("\nModel saved.")