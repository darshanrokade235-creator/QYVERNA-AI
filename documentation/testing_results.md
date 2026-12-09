# QYVERNA AI — Phase 1 Testing & Evaluation Results

**Test Date:** 2026-12-07  
**Python Environment:** `.venv314` (`Python 3.14.3` on Windows 11)  
**Dataset Evaluated:** `dataset/processed/synthetic_cicids2017_sample.csv` (`dataset_type = synthetic_fallback`, `18,040` rows, `0` duplicates removed, `0` missing/inf cells; stratified split: `13,530` train / `4,510` test across 7 classes).  
> **Transparency Note:** Because `dataset/raw/` contained no genuine CIC-IDS2017 CSV files during Phase 1 testing, these metrics reflect evaluation on the synthetic CIC-IDS2017-shaped fallback dataset and are explicitly labeled as such in the application UI and reports.

---

## 1. Machine Learning Model Training & Evaluation (`python train_model.py`)

Command executed:
```powershell
.\.venv314\Scripts\python.exe -u train_model.py
```

### Multi-Model Comparison on Held-Out Test Split (`4,510` samples)

| Model | Accuracy | Precision (Weighted) | Recall (Weighted) | F1-Score (Weighted) | Train Time | Status |
|---|---:|---:|---:|---:|---:|---|
| **Random Forest** (220 trees) | **97.32%** | **97.32%** | **97.32%** | **97.31%** | 6.364s | Active (`models/model.pkl`) |
| **Decision Tree** (`max_depth=18`) | 95.21% | 95.21% | 95.21% | 95.21% | 0.250s | Saved (`models/decision_tree.pkl`) |
| **Logistic Regression** (`max_iter=1000`) | 97.16% | 97.17% | 97.16% | 97.16% | 0.138s | Saved (`models/logistic_regression.pkl`) |

### Per-Class Classification Report (Active Model: Random Forest)
- `BENIGN` (`1,190` support): Precision `0.97`, Recall `0.99`, F1 `0.98`
- `DDoS` (`557` support): Precision `0.97`, Recall `0.95`, F1 `0.96`
- `DoS` (`548` support): Precision `0.97`, Recall `0.97`, F1 `0.97`
- `PortScan` (`552` support): Precision `0.98`, Recall `0.98`, F1 `0.98`
- `Brute Force` (`555` support): Precision `0.97`, Recall `0.97`, F1 `0.97`
- `Bot` (`550` support): Precision `0.97`, Recall `0.98`, F1 `0.98`
- `Web Attack` (`558` support): Precision `0.99`, Recall `0.96`, F1 `0.97`

Generated evaluation artifacts:
- `static/images/confusion_matrix.png`
- `static/images/feature_importance.png`
- `static/images/roc_curve.png`
- `static/images/model_comparison.png`

---

## 2. Automated Unit & Integration Test Suite (`unittest`)

Command executed:
```powershell
.\.venv314\Scripts\python.exe -m unittest discover -s tests -v
```

Result: **`Ran 9 tests in 3.139s — OK`** (all 9 tests passed with no skipped or relaxed assertions):

1. `test_column_normalisation_and_aliases` — Verified CIC-IDS2017 header normalization and confirmed `Total Length of Fwd Packets` does not overwrite `fwd_packet_length_mean`.
2. `test_label_mapping_does_not_default_unknown_to_benign` — Verified attack label mappings (including mojibake dashes) and confirmed unmapped labels return `None`.
3. `test_clean_dataframe_removes_duplicates_and_handles_inf_nan` — Verified duplicate removal, `inf` conversion, unknown-label exclusion, and all-`NaN` row dropping.
4. `test_encode_labels_and_stratified_split` — Verified `LabelEncoder` and stratified 75/25 split preservation.
5. `test_three_models_train_and_evaluate` — Verified all 3 pipelines fit, predict, compute metrics, confusion matrix, and feature importance.
6. `test_binary_class_roc_edge_case` — Verified ROC computation handles 2-class datasets without `label_binarize` shape errors.
7. `test_risk_rules_and_simulated_response` — Verified `BENIGN` -> `Low`, `<0.60` score softening, `>=0.90` escalation, `confidence_calibrated == False`, and `SIMULATED` non-destructive response metadata.
8. `test_trained_model_prediction_and_simulated_live_flow` — Verified single-flow prediction and `sample_live_flow()` simulation flags.
9. `test_full_user_workflow` — End-to-end Flask test client verification across `/`, `/register`, `/login`, `/dashboard`, `/upload`, `/prediction/1`, `/prediction` (POST), `/responses`, `/history`, `/model`, `/attack/DDoS`, `/monitor`, `/admin`, `/report/generate/csv`, `/report/generate/pdf`, `/api/stats`, `/api/heatmap`, `/api/live`, `/api/chat`, `404`, and invalid file extension rejection.

---

## 3. Live Flask Server & Browser Verification

- Started `app.py` against SQLite and verified HTTP `200` on `/` and all authenticated routes via live headless Chrome DevTools Protocol (CDP) at `1440x900`.
- Verified live Chart.js rendering (Attack Distribution, Detections by Class, Monthly Detection Trend, Risk Severity Distribution, Model Feature Importance, ROC Curves, Live Traffic Stream), CSV upload preview, batch detection, Simulated Response Log (`/responses`), PDF report generation, and Admin Panel.
- Captured 12 live screenshots in `screenshots/01_home.png` through `screenshots/12_responses.png`.
