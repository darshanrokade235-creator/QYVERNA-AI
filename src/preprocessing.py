"""
QYVERNA AI - Module A: Dataset Management & Preprocessing.

Responsibilities:
- Load CSV intrusion datasets using Pandas (genuine CIC-IDS2017 CSVs from
  dataset/raw/ when available, or clearly labeled synthetic fallback data).
- Normalize CIC-IDS2017 column names without conflating distinct features.
- Handle infinite and missing values safely (avoiding train/test leakage).
- Remove duplicate rows and verify label coverage across supported classes.
- Provide label encoding utilities and reproducible stratified train/test splits.
- Compute transparent dataset statistics and class distributions.
"""
import glob
import logging
import os
import re
from typing import Optional

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from config import Config, ensure_dirs
from src.attacks import CLASSES

log = logging.getLogger("qyverna.preprocessing")

# 14 flow-level features aligned with CIC-IDS2017 network flow exports
FEATURES = [
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
    "flow_bytes_s",
    "flow_packets_s",
    "flow_iat_mean",
    "fwd_iat_mean",
    "syn_flag_count",
    "ack_flag_count",
    "psh_flag_count",
    "packet_length_std",
    "average_packet_size",
]

# Explicit CIC-IDS2017 column aliases after snake_case normalization
COLUMN_ALIASES = {
    "total_backward_packets": "total_bwd_packets",
    "total_bwd_packet": "total_bwd_packets",
    "total_fwd_packet": "total_fwd_packets",
    "fwd_packet_len_mean": "fwd_packet_length_mean",
    "bwd_packet_len_mean": "bwd_packet_length_mean",
    "flow_byts_s": "flow_bytes_s",
    "flow_pkts_s": "flow_packets_s",
    "pkt_len_std": "packet_length_std",
    "pkt_size_avg": "average_packet_size",
    "avg_packet_size": "average_packet_size",
}

# Mapping from raw CIC-IDS2017 / NIDS labels to supported QYVERNA AI classes
LABEL_MAP = {
    "benign": "BENIGN",
    "normal": "BENIGN",
    "ddos": "DDoS",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "heartbleed": "DoS",
    "dos": "DoS",
    "portscan": "PortScan",
    "port scan": "PortScan",
    "ftp-patator": "Brute Force",
    "ssh-patator": "Brute Force",
    "brute force": "Brute Force",
    "web attack - brute force": "Brute Force",
    "web attack brute force": "Brute Force",
    "bot": "Bot",
    "botnet": "Bot",
    "web attack": "Web Attack",
    "web attack - sql injection": "Web Attack",
    "web attack sql injection": "Web Attack",
    "web attack - xss": "Web Attack",
    "web attack xss": "Web Attack",
    "sql injection": "Web Attack",
    "xss": "Web Attack",
}


def normalise_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Normalise CSV headers to lowercase snake_case and apply known CIC-IDS2017 aliases."""
    out = df.copy()
    cleaned_cols = []
    for col in out.columns:
        c = str(col).strip().lower()
        c = re.sub(r"[/.\-\s]+", "_", c)
        c = re.sub(r"_+", "_", c).strip("_")
        cleaned_cols.append(COLUMN_ALIASES.get(c, c))
    out.columns = cleaned_cols
    return out


def map_label(value: object) -> Optional[str]:
    """
    Map a raw dataset label onto QYVERNA AI's supported threat classes.
    Returns None for unmapped labels so unknown classes are never silently
    misclassified as BENIGN.
    """
    raw = str(value).strip().lower()
    # Replace mojibake / replacement chars common in CIC-IDS2017 Web Attack CSVs
    raw = raw.replace("\ufffd", "-").replace("\xef\xbf\xbd", "-")
    raw = re.sub(r"\s+", " ", raw)
    if raw in LABEL_MAP:
        return LABEL_MAP[raw]
    for key, mapped in LABEL_MAP.items():
        if key in raw:
            return mapped
    return None


def synth_dataset(n_per_class: int = 2200, seed: int = 42) -> pd.DataFrame:
    """
    Generate a synthetic CIC-IDS2017-shaped fallback dataset for development
    when genuine CIC-IDS2017 CSVs are not yet placed in dataset/raw/.
    Clearly marked as synthetic and never presented as real network captures.
    """
    rng = np.random.default_rng(seed)
    profiles = {
        "BENIGN":      [(6e6, 2e6), (12, 5), (11, 5), (420, 120), (510, 140), (9e3, 3e3), (28, 9), (5e5, 2e5), (4e5, 1e5), (1, 0.6), (10, 4), (4, 2), (230, 70), (480, 120)],
        "DDoS":        [(2e5, 8e4), (900, 260), (5, 3), (1100, 260), (60, 30), (9e6, 2e6), (4200, 900), (250, 120), (200, 90), (40, 12), (3, 2), (2, 1), (60, 25), (1150, 220)],
        "DoS":         [(4.2e6, 1e6), (280, 90), (20, 10), (860, 210), (140, 60), (1.4e6, 4e5), (900, 260), (1.6e4, 6e3), (1.2e4, 5e3), (26, 9), (8, 4), (14, 6), (140, 50), (700, 180)],
        "PortScan":    [(1.2e4, 6e3), (2, 1), (1, 1), (40, 14), (0, 1), (1.1e3, 500), (150, 60), (6e3, 2e3), (5e3, 2e3), (1, 0.4), (0.4, 0.3), (0, 0.2), (8, 4), (44, 12)],
        "Brute Force": [(9e6, 3e6), (34, 12), (32, 12), (210, 60), (260, 70), (2.2e4, 8e3), (70, 25), (2.6e5, 9e4), (2.2e5, 8e4), (2, 1), (30, 10), (22, 8), (110, 40), (240, 60)],
        "Bot":         [(2.4e7, 6e6), (9, 4), (8, 4), (150, 45), (180, 55), (900, 350), (2.5, 1.2), (2.4e6, 7e5), (2.0e6, 6e5), (1, 0.5), (7, 3), (6, 3), (70, 25), (170, 45)],
        "Web Attack":  [(3.1e6, 1e6), (26, 9), (24, 9), (1250, 320), (2100, 600), (7.4e4, 2e4), (46, 16), (1.2e5, 4e4), (1.0e5, 4e4), (2, 1), (24, 8), (20, 7), (620, 180), (1600, 380)],
    }

    rows, labels = [], []
    for cls, stats in profiles.items():
        n = int(n_per_class * (2.2 if cls == "BENIGN" else 1.0))
        block = np.column_stack([np.abs(rng.normal(m, s, n)) for m, s in stats])
        rows.append(block)
        labels += [cls] * n

    df = pd.DataFrame(np.vstack(rows), columns=FEATURES)
    df["label"] = labels
    noise_idx = rng.choice(len(df), size=int(0.03 * len(df)), replace=False)
    df.loc[noise_idx, "label"] = rng.choice(CLASSES, size=len(noise_idx))
    return df.sample(frac=1, random_state=seed).reset_index(drop=True)


def clean_intrusion_dataframe(df: pd.DataFrame, min_class_samples: int = 10) -> tuple[pd.DataFrame, dict]:
    """
    Clean a raw intrusion dataframe:
    - Normalize columns
    - Verify label column and map supported classes (drop unmapped labels)
    - Coerce features to numeric and convert inf/-inf to NaN
    - Remove duplicate rows
    - Drop rows where all features or label are missing, and drop rare classes
      that cannot support stratified splitting.

    Returns (cleaned_df, preprocessing_stats).
    """
    raw_rows = int(len(df))
    norm_df = normalise_columns(df)
    if "label" not in norm_df.columns:
        raise ValueError("Dataset must contain a 'Label' column.")

    norm_df["label"] = norm_df["label"].apply(map_label)
    unmapped_dropped = int(norm_df["label"].isna().sum())
    norm_df = norm_df.dropna(subset=["label"]).copy()

    missing_feature_cols = [f for f in FEATURES if f not in norm_df.columns]
    for feat in missing_feature_cols:
        norm_df[feat] = np.nan

    selected = norm_df[FEATURES + ["label"]].copy()
    for feat in FEATURES:
        selected[feat] = pd.to_numeric(selected[feat], errors="coerce")

    selected = selected.replace([np.inf, -np.inf], np.nan)
    missing_cells_before = int(selected[FEATURES].isna().sum().sum())

    # Drop rows where every feature is missing
    all_nan_mask = selected[FEATURES].isna().all(axis=1)
    all_nan_dropped = int(all_nan_mask.sum())
    selected = selected.loc[~all_nan_mask].copy()

    # Remove exact duplicate flow records
    before_dedup = len(selected)
    selected = selected.drop_duplicates().reset_index(drop=True)
    duplicates_removed = int(before_dedup - len(selected))

    # Verify class coverage and filter classes too small to stratify/evaluate
    counts = selected["label"].value_counts()
    underrepresented = counts[counts < min_class_samples].to_dict()
    if underrepresented:
        selected = selected[~selected["label"].isin(underrepresented.keys())].reset_index(drop=True)

    present_classes = [c for c in CLASSES if c in set(selected["label"])]
    stats = {
        "raw_rows": raw_rows,
        "cleaned_rows": int(len(selected)),
        "unmapped_labels_dropped": unmapped_dropped,
        "missing_feature_columns": missing_feature_cols,
        "missing_or_inf_cells": missing_cells_before,
        "all_nan_rows_dropped": all_nan_dropped,
        "duplicates_removed": duplicates_removed,
        "underrepresented_classes_dropped": {k: int(v) for k, v in underrepresented.items()},
        "present_classes": present_classes,
        "class_distribution": {k: int(v) for k, v in selected["label"].value_counts().to_dict().items()},
    }
    return selected, stats


def load_training_dataset(min_class_samples: int = 10) -> tuple[pd.DataFrame, dict]:
    """
    Load genuine CSVs from dataset/raw/ when available; otherwise fall back to the
    explicitly labeled synthetic development dataset in dataset/processed/.
    """
    ensure_dirs()
    raw_files = sorted(glob.glob(os.path.join(Config.DATASET_RAW_DIR, "*.csv")))

    if raw_files:
        frames = []
        used_files = []
        for path in raw_files:
            log.info("Loading genuine dataset file: %s", os.path.basename(path))
            df = pd.read_csv(path, low_memory=False)
            norm = normalise_columns(df)
            if "label" not in norm.columns:
                log.warning("Skipping %s: no 'Label' column found", path)
                continue
            frames.append(df)
            used_files.append(os.path.basename(path))

        if frames:
            combined = pd.concat(frames, ignore_index=True)
            cleaned, stats = clean_intrusion_dataframe(combined, min_class_samples=min_class_samples)
            cleaned.to_csv(os.path.join(Config.DATASET_PROCESSED_DIR, "cleaned_dataset.csv"), index=False)
            stats.update({
                "dataset_type": "genuine_csv",
                "is_synthetic": False,
                "source_files": used_files,
                "dataset_note": "Trained on CSV dataset(s) from dataset/raw/.",
            })
            return cleaned, stats

    # Fallback: synthetic development dataset (transparently labeled as synthetic)
    synth_path = os.path.join(Config.DATASET_PROCESSED_DIR, "synthetic_cicids2017_sample.csv")
    bundled_synth_path = os.path.join(
        Config.BUNDLED_DATASET_PROCESSED_DIR, "synthetic_cicids2017_sample.csv"
    )
    if os.path.exists(synth_path):
        log.warning("No genuine CSV in dataset/raw/ - loading synthetic fallback: %s", synth_path)
        raw_df = pd.read_csv(synth_path, low_memory=False)
    elif os.path.exists(bundled_synth_path):
        log.warning("No genuine CSV in dataset/raw/ - loading synthetic fallback: %s", bundled_synth_path)
        raw_df = pd.read_csv(bundled_synth_path, low_memory=False)
    else:
        log.warning("No genuine CSV in dataset/raw/ - generating synthetic fallback dataset")
        raw_df = synth_dataset()
        raw_df.to_csv(synth_path, index=False)

    cleaned, stats = clean_intrusion_dataframe(raw_df, min_class_samples=min_class_samples)
    stats.update({
        "dataset_type": "synthetic_fallback",
        "is_synthetic": True,
        "source_files": [os.path.basename(synth_path)],
        "dataset_note": (
            "Synthetic CIC-IDS2017-shaped fallback dataset used because dataset/raw/ "
            "contains no genuine CSV files. Not real-world captured network traffic."
        ),
    })
    return cleaned, stats


def prepare_inference_frame(df: pd.DataFrame) -> pd.DataFrame:
    """
    Normalise an inference/upload DataFrame to the exact feature schema expected
    by the trained model pipeline (missing values are passed as NaN so the
    pipeline's fitted median imputer handles them consistently).
    """
    norm = normalise_columns(df)
    for feat in FEATURES:
        if feat not in norm.columns:
            norm[feat] = np.nan
    out = norm[FEATURES].apply(pd.to_numeric, errors="coerce")
    return out.replace([np.inf, -np.inf], np.nan)


def encode_labels(y: pd.Series) -> tuple[np.ndarray, LabelEncoder]:
    """Encode string threat labels into integer indices using sklearn LabelEncoder."""
    encoder = LabelEncoder()
    encoded = encoder.fit_transform(y.astype(str))
    return encoded, encoder


def split_dataset(
    df: pd.DataFrame, test_size: float = 0.25, random_state: int = 42
) -> tuple[pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
    """Reproducible stratified train/test split."""
    X = df[FEATURES].astype(float)
    y = df["label"].astype(str)
    return train_test_split(X, y, test_size=test_size, random_state=random_state, stratify=y)
