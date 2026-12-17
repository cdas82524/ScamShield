import json
import os
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import cross_val_score, train_test_split
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

from detector.ml.preprocessing import normalize_text


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_PATH = BASE_DIR / "detector" / "data" / "messages.csv"
MODEL_PATH = Path(__file__).resolve().parent / "scam_model.pkl"
VECTORIZER_PATH = Path(__file__).resolve().parent / "tfidf_vectorizer.pkl"


def build_features():
    return FeatureUnion([
        ("word", TfidfVectorizer(preprocessor=normalize_text, analyzer="word", ngram_range=(1, 2), min_df=1, sublinear_tf=True)),
        ("char", TfidfVectorizer(preprocessor=normalize_text, analyzer="char", ngram_range=(2, 5), min_df=1, max_features=30000, sublinear_tf=True)),
    ])


def main():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "ScamShield.settings")
    import django
    django.setup()
    from detector.models import ModelMetrics, ScamDatasetRecord

    records = list(ScamDatasetRecord.objects.values("message_id", "message_text", "language", "scam_category", "label"))
    if records:
        data = pd.DataFrame(records)
    else:
        data = pd.read_csv(DATA_PATH).dropna(subset=["message_text", "label"])
        ScamDatasetRecord.objects.bulk_create([
            ScamDatasetRecord(
                message_id=int(row.message_id),
                message_text=str(row.message_text),
                language=str(row.language),
                scam_category=str(row.scam_category),
                label=int(row.label),
            )
            for row in data.itertuples(index=False)
        ])
    if data["label"].nunique() != 3 or data["label"].value_counts().min() < 3:
        raise ValueError("Training data must include at least three examples for each of labels 0, 1 and 2.")
    texts = data["message_text"].astype(str)
    labels = data["label"].astype(int)
    train_texts, test_texts, train_labels, test_labels = train_test_split(
        texts, labels, test_size=0.25, random_state=42, stratify=labels
    )
    candidates = {
        "Multinomial Naive Bayes": MultinomialNB(alpha=0.5),
        "Logistic Regression": LogisticRegression(max_iter=1600, class_weight="balanced", random_state=42),
        "Linear SVM": LinearSVC(class_weight="balanced", random_state=42),
        "Random Forest": RandomForestClassifier(n_estimators=140, class_weight="balanced", random_state=42, n_jobs=-1),
    }
    results = []
    best_name = None
    best_score = -1
    best_pipeline = None
    for name, classifier in candidates.items():
        pipeline = Pipeline([("features", build_features()), ("classifier", classifier)])
        scores = cross_val_score(pipeline, train_texts, train_labels, cv=3, scoring="f1_macro", n_jobs=1)
        pipeline.fit(train_texts, train_labels)
        predictions = pipeline.predict(test_texts)
        row = {
            "model_name": name,
            "cv_f1_macro_mean": float(scores.mean()),
            "cv_f1_macro_std": float(scores.std()),
            "test_precision_macro": float(precision_score(test_labels, predictions, average="macro", zero_division=0)),
            "test_recall_macro": float(recall_score(test_labels, predictions, average="macro", zero_division=0)),
            "test_f1_macro": float(f1_score(test_labels, predictions, average="macro", zero_division=0)),
            "test_accuracy": float(accuracy_score(test_labels, predictions)),
        }
        results.append(row)
        print(f"{name}: CV macro-F1={row['cv_f1_macro_mean']:.3f} +/- {row['cv_f1_macro_std']:.3f}; holdout macro-F1={row['test_f1_macro']:.3f}; accuracy={row['test_accuracy']:.3f}")
        if row["cv_f1_macro_mean"] > best_score:
            best_name, best_score, best_pipeline = name, row["cv_f1_macro_mean"], pipeline

    best_predictions = best_pipeline.predict(test_texts)
    print(f"\nSelected by training-fold CV macro-F1: {best_name}")
    print("Holdout confusion matrix (rows=true, columns=predicted; labels 0,1,2):")
    print(confusion_matrix(test_labels, best_predictions, labels=[0, 1, 2]))
    print(classification_report(test_labels, best_predictions, labels=[0, 1, 2], target_names=["likely genuine", "suspicious", "potential scam"], zero_division=0))
    joblib.dump(best_pipeline, MODEL_PATH)
    joblib.dump(best_pipeline.named_steps["features"], VECTORIZER_PATH)
    report = {"dataset_rows": int(len(data)), "synthetic_data_note": "Curated synthetic examples only; not representative of real-world prevalence.", "selected_model": best_name, "selection_metric": "3-fold stratified training CV macro-F1", "holdout_confusion_matrix": confusion_matrix(test_labels, best_predictions, labels=[0, 1, 2]).tolist(), "models": results}
    (Path(__file__).resolve().parent / "training_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    selected = next(row for row in results if row["model_name"] == best_name)
    for row in results:
        ModelMetrics.objects.update_or_create(
            model_name=row["model_name"],
            defaults={"precision": row["test_precision_macro"], "recall": row["test_recall_macro"], "f1_score": row["test_f1_macro"], "accuracy": row["test_accuracy"]},
        )
    ModelMetrics.objects.update_or_create(
        model_name=f"Selected: {best_name}",
        defaults={"precision": selected["test_precision_macro"], "recall": selected["test_recall_macro"], "f1_score": selected["test_f1_macro"], "accuracy": selected["test_accuracy"]},
    )
    print(f"Saved model to {MODEL_PATH}")
    print(f"Saved vectorizer to {VECTORIZER_PATH}")


if __name__ == "__main__":
    main()