# QYVERNA AI — Phase 1 System Architecture & Technical Documentation

**Project Title:** QYVERNA AI: An AI-Powered Cyber Threat Detection, Risk Analysis and Automated Response Platform  
**Stage:** Phase 1 Implementation (College Presentation Milestone)  
**Target Platform:** Windows 11 / Python 3.11+ (tested on Python 3.14.3)

---

## 1. Problem Statement
Modern enterprise and academic networks experience high-volume, multi-vector cyber threats—including Distributed Denial of Service (DDoS), single-source DoS floods, automated port reconnaissance, credential brute-forcing, botnet command-and-control (C2) beaconing, and web application attacks (SQLi/XSS). Traditional signature-based Intrusion Detection Systems (IDS) struggle to classify multi-dimensional flow anomalies, while raw classifier outputs lack actionable risk prioritization, analyst explanations, and safe incident logging.

## 2. Project Objectives
1. Build a modular, leak-free Python machine learning pipeline for multi-class network flow intrusion detection compatible with CIC-IDS2017 flow features.
2. Benchmark multiple supervised ML classifiers (**Random Forest**, **Decision Tree**, and **Logistic Regression** baseline) with reproducible evaluation metrics and visualizations.
3. Implement a transparent, rule-based **Risk Analysis** engine that maps raw predictions and uncalibrated classifier scores into structured risk summaries and defensive recommendations.
4. Provide a **Safe Simulated Automated Response** subsystem that logs threat alerts and recommended actions without executing destructive host or firewall mutations in Phase 1.
5. Deliver a cybersecurity-themed **Flask Web Dashboard** with CSV upload, single-flow inspection, history filtering, simulated monitoring, PDF/CSV reporting, and role-based administration.

## 3. Existing System Limitations (Pre-Optimization Audit)
During the initial repository audit of the baseline codebase (`CyberGuard IDS`), the following gaps were identified:
- **Flat, coupled file layout:** Business logic, database access, ML training, and prediction sat in root-level scripts without separation of concerns or automated tests.
- **Preprocessing gaps:** Duplicate rows were not removed; missing/infinite values were blindly replaced with `0` outside the ML pipeline; `total_length_of_fwd_packets` was erroneously aliased to `fwd_packet_length_mean`; and unmapped attack labels silently defaulted to `BENIGN`.
- **Single model only:** Only Random Forest was trained, with no Decision Tree or Logistic Regression baseline comparison, and ROC plotting assumed more than two classes.
- **Minimal risk & response tracking:** Risk scoring consisted of a single 10-line helper without structured risk summaries, timestamps, uncalibrated-score disclaimers, or persistent automated response logs.
- **Unmarked synthetic dataset:** The included `cicids2017_sample.csv` (`18,040` rows) was synthetically generated without prominent provenance warnings in the dashboard or reports.

## 4. Proposed QYVERNA AI System
QYVERNA AI refactors the codebase into clean, single-responsibility modules under `src/` backed by centralized configuration (`config.py`), SQLite/MySQL persistence (`src/db.py`), an automated `unittest` suite (`tests/test_phase1.py`), and explicit dataset provenance tracking.

## 5. System Architecture

```mermaid
flowchart LR
    A["CSV Dataset (dataset/raw or synthetic fallback)"] --> B["Module A: Preprocessing (src/preprocessing.py)"]
    B --> C["Module B: Multi-Model Training (src/train_model.py)"]
    C --> D["Module B: Evaluation & Plots (src/evaluation.py)"]
    C --> E["Persisted Pipelines (models/*.pkl)"]
    F["Flask Web App (app.py)"] --> G["Prediction Engine (src/predict.py)"]
    E --> G
    G --> H["Module C & D: Threat Class & Risk Analysis (src/attacks.py, src/risk_analysis.py)"]
    H --> I["Module F: Safe Simulated Response Log (responses table)"]
    H --> J["SQLite / MySQL (src/db.py)"]
    J --> K["Module E: QYVERNA AI Dashboard & PDF/CSV Reports (src/reports.py)"]
```

### Repository Structure
- `app.py` — Flask routes, authentication, RBAC, JSON APIs, error handlers.
- `config.py` — Paths, limits, database settings, `RESPONSE_MODE = "SIMULATED"`.
- `train_model.py` — CLI wrapper invoking `src.train_model.main()`.
- `src/preprocessing.py` — Dataset loading, header normalization, deduplication, missing/inf handling, label mapping/encoding, stratified splitting.
- `src/train_model.py` — Trains Random Forest, Decision Tree, and Logistic Regression pipelines and selects the best active model.
- `src/evaluation.py` — Computes Accuracy, Precision, Recall, F1, Macro F1, Confusion Matrix, Feature Importance, ROC-AUC, and PNG charts.
- `src/predict.py` — Lazy model loading, batch/single prediction, and clearly marked simulated live flow generation.
- `src/attacks.py` — Threat intelligence knowledge base (`BENIGN`, `DDoS`, `DoS`, `PortScan`, `Brute Force`, `Bot`, `Web Attack`).
- `src/risk_analysis.py` — Transparent rule-based risk assessment and safe simulated response generator.
- `src/db.py` — SQLite (default) and MySQL (optional) database layer (`users`, `uploads`, `predictions`, `activities`, `reports`, `responses`).
- `src/reports.py` — ReportLab PDF and CSV export builders.
- `src/chatbot.py`, `src/mailer.py` — Rule-based security assistant and optional SMTP alerting.

## 6. Dataset Description
- **Genuine Dataset Support (`dataset/raw/`):** Dropping any genuine CIC-IDS2017 CSV file(s) into `dataset/raw/` causes `load_training_dataset()` to automatically load, merge, clean, and train on real captured traffic.
- **Synthetic Fallback (`dataset/processed/synthetic_cicids2017_sample.csv`):** Because `dataset/raw/` currently contains no genuine CIC-IDS2017 CSV files, the current Phase 1 baseline is trained on the `18,040`-row synthetic CIC-IDS2017-shaped fallback dataset (`4,761` BENIGN and `~2,200` per attack class, with 3% injected label noise). Both the UI and PDF reports explicitly label this dataset as `synthetic_fallback` and never present it as real-world captured traffic.
- **14 Flow Features:** `flow_duration`, `total_fwd_packets`, `total_bwd_packets`, `fwd_packet_length_mean`, `bwd_packet_length_mean`, `flow_bytes_s`, `flow_packets_s`, `flow_iat_mean`, `fwd_iat_mean`, `syn_flag_count`, `ack_flag_count`, `psh_flag_count`, `packet_length_std`, `average_packet_size`.

## 7. Data Preprocessing Methodology
Implemented in `src/preprocessing.py`:
1. **Header Normalization:** Converts headers to lowercase `snake_case` and applies verified CIC-IDS2017 aliases (`Total Backward Packets` -> `total_bwd_packets`, `Flow Bytes/s` -> `flow_bytes_s`, etc.) without conflating total-length and mean-length columns.
2. **Label Mapping & Verification:** Maps raw CIC-IDS2017 labels (including mojibake dashes in `Web Attack` labels) to supported classes. Unrecognized labels return `None` and are dropped rather than silently labeled `BENIGN`.
3. **Numeric Coercion & Inf/NaN Handling:** Converts `inf`/`-inf` to `NaN`, drops all-`NaN` feature rows, and defers numeric imputation to `SimpleImputer(strategy="median")` fitted **exclusively on `X_train`** inside each scikit-learn `Pipeline` to prevent train/test leakage.
4. **Deduplication & Stratification:** Removes exact duplicate rows, verifies minimum per-class representation, supports `LabelEncoder`, and splits 75% train / 25% test with `stratify=y, random_state=42`.

## 8. Machine Learning Methodology
Three scikit-learn `Pipeline` models are trained and benchmarked on the identical stratified split (`13,530` train / `4,510` test):
1. **Random Forest (`random_forest.pkl`):** `SimpleImputer(median)` -> `StandardScaler` -> `RandomForestClassifier(n_estimators=220, min_samples_split=3, class_weight="balanced_subsample", random_state=42)`.
2. **Decision Tree (`decision_tree.pkl`):** `SimpleImputer(median)` -> `DecisionTreeClassifier(max_depth=18, min_samples_split=4, class_weight="balanced", random_state=42)`.
3. **Logistic Regression (`logistic_regression.pkl`):** `SimpleImputer(median)` -> `StandardScaler` -> `LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)` (baseline).

## 9. Model Evaluation
`src/evaluation.py` computes Accuracy, weighted Precision, weighted Recall, weighted F1, macro F1, per-class precision/recall/F1, Confusion Matrix, Feature Importance (Gini importance for tree models, normalized `|coef|` for linear baseline), and One-vs-Rest ROC curves (`auc`) with safe handling for 2-class and multi-class targets. Visual plots are generated in `static/images/`.

## 10. Threat Classification
Supported classes (verified dynamically against present dataset labels):
- `BENIGN` (Normal Traffic)
- `DDoS` (Distributed Denial of Service)
- `DoS` (Denial of Service)
- `PortScan` (Port Scan / Reconnaissance)
- `Brute Force` (Brute Force / Credential Stuffing)
- `Bot` (Botnet Activity)
- `Web Attack` (Web Application Attack)

## 11. Risk Analysis
Implemented in `src/risk_analysis.py` with transparent, documented rules:
- **Uncalibrated Score Handling:** Classifier `predict_proba` max output is recorded as `detection_confidence` with `confidence_calibrated = False` and explicitly noted as an uncalibrated classifier score, not a calibrated probability.
- **Severity Rules:**
  - `BENIGN` -> Always `Low`.
  - Non-benign base severities: `DDoS`/`Bot` = `Critical`; `DoS`/`Brute Force`/`Web Attack` = `High`; `PortScan` = `Medium`.
  - Score `< 0.60` -> Soften by 1 level (floor `Medium`) for analyst verification.
  - `0.60 <= Score < 0.90` -> Retain base severity.
  - Score `>= 0.90` -> Escalate by 1 level (ceiling `Critical`).
- Each record includes `threat_category`, `risk_severity`, `detection_confidence`, `risk_summary`, `timestamp`, and `recommended_action`.

## 12. Implemented Features (Phase 1) vs. Planned Features (Phase 2)

| Feature Area | Implemented in Phase 1 | Planned for Phase 2 |
|---|---|---|
| **Dataset Pipeline** | Pandas CSV ingestion, normalization, deduplication, leak-free imputation, synthetic fallback | Automated ingestion of full multi-day CIC-IDS2017 / UNSW-NB15 datasets & feature selection studies |
| **ML Models** | Random Forest, Decision Tree, Logistic Regression comparison + saved `.pkl` pipelines | XGBoost / LightGBM / Neural anomaly detectors, hyperparameter tuning, probability calibration (`CalibratedClassifierCV`) |
| **Threat Monitoring** | Batch CSV prediction, manual single-flow entry, clearly labeled simulated live monitor | Real-time packet/flow capture (`scapy` / `pyshark` / NetFlow collector) |
| **Risk & Response** | Transparent rule-based risk engine + safe `SIMULATED` alert & response logging | SIEM webhook integration, playbooks with human-in-the-loop approval before active firewall enforcement |
| **Dashboard & Reports** | Multi-chart Flask SOC dashboard, response log, PDF/CSV reports, RBAC admin panel | Multi-tenant SOC alerts, scheduled automated email digests, WSGI production deployment |

## 13. Testing and Results
All observed model training benchmarks, `unittest` suite results (`9/9` passing), and live browser verification results are documented in [testing_results.md](file:///c:/Users/darsh/OneDrive/AI_Cyber_Threat_Detection-using-python/documentation/testing_results.md).

## 14. Limitations
1. Current model metrics (`97.32%` RF accuracy) were measured on the `18,040`-row synthetic fallback dataset because no genuine CIC-IDS2017 CSV files were present in `dataset/raw/`.
2. Model scores (`predict_proba`) are uncalibrated vote/logistic scores rather than calibrated probabilities.
3. Live network monitoring (`/monitor`) uses a synthetic flow generator rather than live NIC packet capture.
4. Automated response is strictly non-destructive (`SIMULATED` mode) in Phase 1.

## 15. Future Scope (Phase 2)
- Evaluate and benchmark all models on genuine multi-day CIC-IDS2017 PCAP/CSV datasets placed in `dataset/raw/`.
- Add probability calibration (`CalibratedClassifierCV`) and deep-learning / gradient-boosted detectors.
- Integrate real packet capture (`scapy` / `pyshark`) and optional human-approved firewall/SOAR connectors.
- Add CSRF protection (`Flask-WTF`), HTTPS reverse proxy, and containerized WSGI deployment.
