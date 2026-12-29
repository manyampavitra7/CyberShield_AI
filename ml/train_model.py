"""Run: python -m ml.train_model   (CSV columns: label,text  label = fraud or safe)"""
from pathlib import Path

import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline

from ml.predict import MODEL_PATH

data = pd.read_csv(Path("dataset") / "message_dataset.csv").dropna().drop_duplicates()
y = (data["label"] == "fraud").astype(int)
x_train, x_test, y_train, y_test = train_test_split(
    data["text"], y, test_size=0.25, random_state=42, stratify=y)

model = make_pipeline(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True),
                      LogisticRegression(C=5, class_weight="balanced", max_iter=1000))
model.fit(x_train, y_train)
predicted = model.predict(x_test)
tn, fp, fn, tp = confusion_matrix(y_test, predicted, labels=[0, 1]).ravel()
print(classification_report(y_test, predicted, target_names=["safe", "fraud"], zero_division=0))
print(f"False positive rate: {fp / (fp + tn):.1%}")
print(f"False negative rate: {fn / (fn + tp):.1%}")
MODEL_PATH.parent.mkdir(exist_ok=True)
joblib.dump(model, MODEL_PATH)
print("Model saved to", MODEL_PATH)
