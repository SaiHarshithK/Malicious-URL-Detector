import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from app.config import settings
from app.features import LABELS, LexicalFeatureExtractor, normalize_url

LABEL_ALIASES = {
    "benign": "benign",
    "legitimate": "benign",
    "safe": "benign",
    "phishing": "phishing",
    "malicious": "malicious",
    "malware": "malicious",
    "defacement": "malicious",
}


def train(
    data_path: Path,
    feedback_path: Path | None = None,
    max_samples_per_class: int | None = 15000,
) -> dict[str, object]:
    data_sets = [pd.read_csv(data_path)]
    if feedback_path is not None:
        data_sets.append(pd.read_csv(feedback_path))
    data = pd.concat(data_sets, ignore_index=True)
    if not {"url", "label"}.issubset(data.columns):
        raise ValueError("Each dataset must include 'url' and 'label' columns")
    data = data.loc[:, ["url", "label"]].dropna()
    input_rows = len(data)
    data["url"] = data["url"].astype(str).str.strip()
    data["label"] = data["label"].astype(str).str.strip().str.lower().map(LABEL_ALIASES)
    data = data[(data["url"] != "") & data["label"].isin(LABELS)]
    if data.empty:
        raise ValueError("No valid labeled URLs found in the dataset")

    valid_rows = []
    invalid_url_rows = 0
    for url, label in data.itertuples(index=False, name=None):
        try:
            normalized_url = normalize_url(url).geturl()
        except ValueError:
            invalid_url_rows += 1
            continue
        valid_rows.append((normalized_url, label))
    data = pd.DataFrame(valid_rows, columns=("url", "label")).drop_duplicates("url", keep="last")
    if data.empty:
        raise ValueError("No valid URLs found in the dataset")

    counts = data["label"].value_counts()
    missing = [label for label in LABELS if counts.get(label, 0) < 5]
    if missing:
        raise ValueError(f"At least five distinct examples are required for each label; insufficient: {', '.join(missing)}")

    source_class_counts = {label: int(counts.get(label, 0)) for label in LABELS}
    if max_samples_per_class is not None:
        if max_samples_per_class < 5:
            raise ValueError("max_samples_per_class must be at least five or None")
        data = pd.concat(
            [
                group.sample(n=min(len(group), max_samples_per_class), random_state=42)
                for _, group in data.groupby("label", sort=True)
            ],
            ignore_index=True,
        )
    sampled_class_counts = data["label"].value_counts()
    sampled_rows = len(data)

    x_train, x_test, y_train, y_test = train_test_split(
        data["url"],
        data["label"],
        test_size=0.2,
        random_state=42,
        stratify=data["label"],
    )
    model = Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        ("lexical", LexicalFeatureExtractor()),
                        (
                            "character_tfidf",
                            TfidfVectorizer(
                                analyzer="char",
                                ngram_range=(2, 5),
                                max_features=40000,
                                sublinear_tf=True,
                                dtype=np.float32,
                            ),
                        ),
                    ]
                ),
            ),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=100,
                    max_depth=32,
                    min_samples_leaf=2,
                    class_weight="balanced_subsample",
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    model.fit(x_train, y_train)
    predictions = model.predict(x_test)
    report = classification_report(
        y_test,
        predictions,
        labels=list(LABELS),
        output_dict=True,
        zero_division=0,
    )
    metrics: dict[str, object] = {
        "input_rows": int(input_rows),
        "invalid_url_rows_dropped": int(invalid_url_rows),
        "dataset_rows": int(sum(source_class_counts.values())),
        "sampled_rows": int(sampled_rows),
        "test_rows": int(len(y_test)),
        "labels": list(LABELS),
        "source_class_counts": source_class_counts,
        "sampled_class_counts": {
            label: int(sampled_class_counts.get(label, 0)) for label in LABELS
        },
        "max_samples_per_class": max_samples_per_class,
        "label_mapping": {
            "benign": "benign",
            "legitimate": "benign",
            "safe": "benign",
            "phishing": "phishing",
            "malware": "malicious",
            "defacement": "malicious",
        },
        "accuracy": float(accuracy_score(y_test, predictions)),
        "macro_f1": float(f1_score(y_test, predictions, labels=list(LABELS), average="macro", zero_division=0)),
        "malicious_recall": float(report["malicious"]["recall"]),
        "per_class": {label: report[label] for label in LABELS},
        "confusion_matrix_labels": list(LABELS),
        "confusion_matrix": confusion_matrix(y_test, predictions, labels=list(LABELS)).tolist(),
    }

    settings.model_path.parent.mkdir(parents=True, exist_ok=True)
    settings.metrics_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, settings.model_path)
    settings.metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train and evaluate the URL classifier")
    parser.add_argument("--data", type=Path, required=True, help="CSV file with url,label columns")
    parser.add_argument(
        "--feedback",
        type=Path,
        help="Optional reviewed feedback CSV with url,label columns; matching URLs override the base dataset",
    )
    parser.add_argument(
        "--max-samples-per-class",
        type=int,
        default=15000,
        help="Maximum training examples per class (default: 15000); use 0 for no limit",
    )
    args = parser.parse_args()
    metrics = train(
        args.data,
        args.feedback,
        max_samples_per_class=args.max_samples_per_class or None,
    )
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
