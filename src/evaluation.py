"""
QYVERNA AI - Module B: Model Evaluation & Visualization.

Computes classification metrics (Accuracy, Precision, Recall, F1-score,
per-class classification report, Confusion Matrix, Feature Importance, ROC-AUC)
and generates cybersecurity-themed evaluation plots in static/images/.
"""
import os
from typing import Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    auc,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_curve,
)
from sklearn.preprocessing import label_binarize

from config import Config, ensure_dirs
from src.preprocessing import FEATURES


def extract_feature_importance(pipeline, features: list[str] = FEATURES) -> dict:
    """Return sorted feature importance dict if the underlying estimator supports it."""
    clf = pipeline.named_steps.get("clf")
    if clf is None:
        return {}
    if hasattr(clf, "feature_importances_"):
        series = pd.Series(clf.feature_importances_, index=features)
        return series.sort_values(ascending=False).round(5).to_dict()
    if hasattr(clf, "coef_"):
        coef = np.mean(np.abs(clf.coef_), axis=0) if clf.coef_.ndim > 1 else np.abs(clf.coef_)
        total = float(np.sum(coef)) or 1.0
        series = pd.Series(coef / total, index=features)
        return series.sort_values(ascending=False).round(5).to_dict()
    return {}


def compute_roc_payload(pipeline, X_test, y_test, classes: list[str]) -> dict:
    """Compute one-vs-rest ROC curve points and AUC safely for 2 or more classes."""
    if not hasattr(pipeline, "predict_proba") or len(classes) < 2:
        return {}

    probs = pipeline.predict_proba(X_test)
    model_classes = list(pipeline.classes_)
    roc_payload = {}

    if len(classes) == 2:
        pos_cls = classes[1]
        pos_idx = model_classes.index(pos_cls)
        y_true_bin = (np.asarray(y_test) == pos_cls).astype(int)
        fpr, tpr, _ = roc_curve(y_true_bin, probs[:, pos_idx])
        roc_auc = auc(fpr, tpr)
        step = max(1, len(fpr) // 60)
        roc_payload[pos_cls] = {
            "fpr": fpr[::step].tolist(),
            "tpr": tpr[::step].tolist(),
            "auc": round(float(roc_auc), 4),
        }
        return roc_payload

    y_bin = label_binarize(y_test, classes=classes)
    for i, cls in enumerate(classes):
        if cls not in model_classes:
            continue
        col_idx = model_classes.index(cls)
        fpr, tpr, _ = roc_curve(y_bin[:, i], probs[:, col_idx])
        roc_auc = auc(fpr, tpr)
        step = max(1, len(fpr) // 60)
        roc_payload[cls] = {
            "fpr": fpr[::step].tolist(),
            "tpr": tpr[::step].tolist(),
            "auc": round(float(roc_auc), 4),
        }
    return roc_payload


def evaluate_model(
    pipeline,
    X_test,
    y_test,
    classes: list[str],
    train_time_s: Optional[float] = None,
) -> dict:
    """Evaluate a fitted sklearn Pipeline on held-out test data."""
    y_pred = pipeline.predict(X_test)
    cm = confusion_matrix(y_test, y_pred, labels=classes)
    report_dict = classification_report(
        y_test, y_pred, labels=classes, output_dict=True, zero_division=0
    )
    report_text = classification_report(
        y_test, y_pred, labels=classes, zero_division=0
    )

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
    }
    return {
        "metrics": metrics,
        "confusion_matrix": cm.tolist(),
        "feature_importance": extract_feature_importance(pipeline),
        "roc": compute_roc_payload(pipeline, X_test, y_test, classes),
        "classification_report": report_dict,
        "classification_report_text": report_text,
        "train_time_s": round(float(train_time_s), 3) if train_time_s is not None else None,
        "y_pred": y_pred,
    }


def save_evaluation_plots(
    best_eval: dict,
    model_comparisons: dict,
    classes: list[str],
    best_model_name: str,
):
    """Render confusion matrix, feature importance, ROC curve, and model comparison PNGs."""
    ensure_dirs()
    out = Config.WRITABLE_STATIC_IMG_DIR

    # 1. Confusion Matrix
    cm = np.asarray(best_eval["confusion_matrix"])
    fig, ax = plt.subplots(figsize=(7.5, 6.2), facecolor="#0b1220")
    ax.set_facecolor("#0b1220")
    im = ax.imshow(cm, cmap="viridis")
    ax.set_xticks(range(len(classes)), classes, rotation=45, ha="right", color="#d7e3f4")
    ax.set_yticks(range(len(classes)), classes, color="#d7e3f4")
    threshold = cm.max() / 2 if cm.size else 0
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(
                j, i, str(cm[i, j]),
                ha="center", va="center",
                color="white" if cm[i, j] < threshold else "black",
                fontsize=8,
            )
    ax.set_title(f"Confusion Matrix ({best_model_name})", color="#00e676")
    ax.set_xlabel("Predicted", color="#d7e3f4")
    ax.set_ylabel("Actual", color="#d7e3f4")
    fig.colorbar(im)
    fig.tight_layout()
    fig.savefig(os.path.join(out, "confusion_matrix.png"), dpi=120, facecolor="#0b1220")
    plt.close(fig)

    # 2. Feature Importance
    fi = best_eval.get("feature_importance") or {}
    if fi:
        imp = pd.Series(fi).sort_values()
        fig, ax = plt.subplots(figsize=(8, 6), facecolor="#0b1220")
        ax.set_facecolor("#0b1220")
        ax.barh(imp.index, imp.values, color="#00e676")
        ax.tick_params(colors="#d7e3f4", labelsize=8)
        ax.set_title(f"Feature Importance ({best_model_name})", color="#00e676")
        fig.tight_layout()
        fig.savefig(os.path.join(out, "feature_importance.png"), dpi=120, facecolor="#0b1220")
        plt.close(fig)

    # 3. ROC Curve (One-vs-Rest)
    roc_payload = best_eval.get("roc") or {}
    if roc_payload:
        fig, ax = plt.subplots(figsize=(8, 6), facecolor="#0b1220")
        ax.set_facecolor("#0b1220")
        for cls, data in roc_payload.items():
            ax.plot(data["fpr"], data["tpr"], label=f"{cls} (AUC={data['auc']:.3f})")
        ax.plot([0, 1], [0, 1], "--", color="#5b6b83")
        ax.set_xlabel("False Positive Rate", color="#d7e3f4")
        ax.set_ylabel("True Positive Rate", color="#d7e3f4")
        ax.set_title(f"ROC Curve - One-vs-Rest ({best_model_name})", color="#00e676")
        ax.tick_params(colors="#d7e3f4")
        ax.legend(fontsize=7, facecolor="#101a2c", labelcolor="#d7e3f4")
        fig.tight_layout()
        fig.savefig(os.path.join(out, "roc_curve.png"), dpi=120, facecolor="#0b1220")
        plt.close(fig)

    # 4. Model Comparison Chart
    if model_comparisons:
        names = [v["display_name"] for v in model_comparisons.values()]
        metric_keys = ["accuracy", "precision", "recall", "f1"]
        colors = ["#00e676", "#22d3ee", "#ffb300", "#e040fb"]
        x = np.arange(len(names))
        width = 0.19

        fig, ax = plt.subplots(figsize=(8.4, 5.2), facecolor="#0b1220")
        ax.set_facecolor("#0b1220")
        for idx, (m_key, color) in enumerate(zip(metric_keys, colors)):
            vals = [v["metrics"][m_key] * 100 for v in model_comparisons.values()]
            ax.bar(x + (idx - 1.5) * width, vals, width, label=m_key.capitalize(), color=color)

        ax.set_xticks(x, names, color="#d7e3f4")
        ax.set_ylim(0, 108)
        ax.set_ylabel("Score (%)", color="#d7e3f4")
        ax.set_title("Phase 1 Model Comparison", color="#00e676")
        ax.tick_params(colors="#d7e3f4")
        ax.legend(facecolor="#101a2c", labelcolor="#d7e3f4", fontsize=8)
        fig.tight_layout()
        fig.savefig(os.path.join(out, "model_comparison.png"), dpi=120, facecolor="#0b1220")
        plt.close(fig)
