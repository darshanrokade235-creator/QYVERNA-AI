"""
QYVERNA AI - Module B: Multi-Model Training Pipeline.

Trains and evaluates:
1. Random Forest Classifier
2. Decision Tree Classifier
3. Logistic Regression (baseline)

All models use leak-free scikit-learn Pipelines (median imputer + scaler where
applicable) fitted exclusively on X_train, then evaluated on the held-out
stratified X_test split.
"""
import logging
import os
import time
import warnings

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from config import Config, ensure_dirs
from src.evaluation import evaluate_model, save_evaluation_plots
from src.preprocessing import FEATURES, load_training_dataset, split_dataset

warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
log = logging.getLogger("qyverna.train")


def build_candidate_pipelines() -> dict:
    """Define the Phase 1 ML candidate pipelines."""
    return {
        "random_forest": {
            "display_name": "Random Forest",
            "description": "Ensemble of 220 balanced decision trees",
            "pipeline": Pipeline([
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                ("clf", RandomForestClassifier(
                    n_estimators=220,
                    max_depth=None,
                    min_samples_split=3,
                    class_weight="balanced_subsample",
                    n_jobs=1,
                    random_state=42,
                )),
            ]),
        },
        "decision_tree": {
            "display_name": "Decision Tree",
            "description": "Single interpretable CART classifier (max_depth=18)",
            "pipeline": Pipeline([
                ("imputer", SimpleImputer(strategy="median")),
                ("clf", DecisionTreeClassifier(
                    max_depth=18,
                    min_samples_split=4,
                    class_weight="balanced",
                    random_state=42,
                )),
            ]),
        },
        "logistic_regression": {
            "display_name": "Logistic Regression",
            "description": "Linear multiclass baseline classifier",
            "pipeline": Pipeline([
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=42,
                )),
            ]),
        },
    }


def train_and_evaluate_all(min_class_samples: int = 10) -> dict:
    """Run preprocessing, train all 3 models, evaluate, save models and plots."""
    ensure_dirs()
    data, dataset_info = load_training_dataset(min_class_samples=min_class_samples)
    classes = dataset_info["present_classes"]

    X_train, X_test, y_train, y_test = split_dataset(data, test_size=0.25, random_state=42)
    log.info(
        "Dataset (%s): %s cleaned rows | train=%s, test=%s | classes=%s",
        dataset_info["dataset_type"],
        len(data),
        len(X_train),
        len(X_test),
        classes,
    )

    candidates = build_candidate_pipelines()
    model_comparisons = {}
    trained_pipelines = {}

    for key, spec in candidates.items():
        pipe = spec["pipeline"]
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        elapsed = time.perf_counter() - t0

        ev = evaluate_model(pipe, X_test, y_test, classes=classes, train_time_s=elapsed)
        trained_pipelines[key] = pipe

        model_path = os.path.join(Config.MODEL_DIR, f"{key}.pkl")
        joblib.dump(pipe, model_path)

        model_comparisons[key] = {
            "key": key,
            "display_name": spec["display_name"],
            "description": spec["description"],
            "model_file": f"{key}.pkl",
            "metrics": ev["metrics"],
            "confusion_matrix": ev["confusion_matrix"],
            "feature_importance": ev["feature_importance"],
            "roc": ev["roc"],
            "classification_report": ev["classification_report"],
            "train_time_s": ev["train_time_s"],
        }
        log.info(
            "%s -> Accuracy=%.4f Precision=%.4f Recall=%.4f F1=%.4f (%.2fs)",
            spec["display_name"],
            ev["metrics"]["accuracy"],
            ev["metrics"]["precision"],
            ev["metrics"]["recall"],
            ev["metrics"]["f1"],
            elapsed,
        )
        print(f"\n=== {spec['display_name']} ===\n{ev['classification_report_text']}")

    # Select best model by weighted F1-score (breaking ties in favor of Random Forest)
    best_key = max(
        model_comparisons.keys(),
        key=lambda k: (model_comparisons[k]["metrics"]["f1"], k == "random_forest"),
    )
    best_model = trained_pipelines[best_key]
    best_eval = model_comparisons[best_key]

    save_evaluation_plots(
        best_eval=best_eval,
        model_comparisons=model_comparisons,
        classes=classes,
        best_model_name=best_eval["display_name"],
    )

    joblib.dump(best_model, Config.MODEL_PATH, compress=3)
    meta = {
        "platform": Config.APP_NAME,
        "phase": Config.PHASE,
        "features": FEATURES,
        "classes": classes,
        "best_model_key": best_key,
        "best_model_name": best_eval["display_name"],
        "metrics": best_eval["metrics"],
        "confusion_matrix": best_eval["confusion_matrix"],
        "feature_importance": best_eval["feature_importance"],
        "roc": best_eval["roc"],
        "models": model_comparisons,
        "n_samples": int(len(data)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "class_distribution": dataset_info["class_distribution"],
        "dataset_info": dataset_info,
        "trained_at": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    joblib.dump(meta, Config.META_PATH)
    log.info("Saved best model (%s) -> %s", best_eval["display_name"], Config.MODEL_PATH)
    log.info("Saved model metadata -> %s", Config.META_PATH)
    return meta


def main():
    return train_and_evaluate_all()


if __name__ == "__main__":
    main()
