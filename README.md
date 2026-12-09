# QYVERNA AI: An AI-Powered Cyber Threat Detection, Risk Analysis and Automated Response Platform (Phase 1)

QYVERNA AI is a modular Python, Scikit-Learn, and Flask cybersecurity platform for network flow intrusion detection, transparent rule-based risk analysis, safe simulated automated response logging, and interactive SOC visualization.

**Stack:** Python 3.11+ (tested on 3.14.3) · Flask · Scikit-learn · Pandas · NumPy · Joblib · Matplotlib · ReportLab · Bootstrap 5 · Chart.js · SQLite / MySQL

---

## 1. Phase 1 Modules Implemented

| Module | Implementation | Summary |
|---|---|---|
| **A. Dataset Management** | `src/preprocessing.py` | Pandas CSV loading, CIC-IDS2017 header normalization, missing/`inf` handling, duplicate removal, unmapped-label protection, `LabelEncoder`, stratified train/test split, dataset provenance tracking |
| **B. Machine Learning** | `src/train_model.py`, `src/evaluation.py` | Leak-free pipelines for **Random Forest**, **Decision Tree**, and **Logistic Regression** (baseline); Accuracy, Precision, Recall, F1, Macro F1, Confusion Matrix, Feature Importance, ROC-AUC, and PNG comparison plots |
| **C. Threat Classification** | `src/attacks.py` | Multi-class support for `BENIGN`, `DDoS`, `DoS`, `PortScan`, `Brute Force`, `Bot`, `Web Attack` with dataset coverage verification |
| **D. Risk Analysis** | `src/risk_analysis.py` | Transparent rule-based severity scoring, explicit uncalibrated classifier score note, risk summary, timestamp, and recommended defensive action |
| **E. Flask Dashboard** | `app.py`, `templates/`, `static/` | Cybersecurity dashboard showing analyzed records, normal vs. threat counts, attack/risk distributions, model comparison metrics, detection history, and PDF/CSV reports |
| **F. Simulated Response** | `src/risk_analysis.py`, `src/db.py`, `/responses` | Safe Phase 1 `SIMULATED` mode: generates threat alerts, logs incidents and recommended actions in SQLite/MySQL without altering firewalls or killing processes |

---

## 2. Project Structure

```text
QYVERNA_AI/
├── app.py                     # Flask entry point, auth, dashboard, APIs
├── config.py                  # Paths, DB config, RESPONSE_MODE="SIMULATED"
├── train_model.py             # CLI wrapper for src/train_model.py
├── requirements.txt
├── README.md
├── src/
│   ├── __init__.py
│   ├── attacks.py             # Threat class knowledge base
│   ├── chatbot.py             # Rule-based QYVERNA AI security assistant
│   ├── db.py                  # SQLite / MySQL persistence + responses table
│   ├── evaluation.py          # Metrics, ROC, confusion matrix & PNG charts
│   ├── mailer.py              # Optional SMTP email alerting
│   ├── predict.py             # Model inference & simulated live flow helper
│   ├── preprocessing.py       # Dataset cleaning, encoding & splitting
│   ├── reports.py             # PDF (ReportLab) & CSV report builders
│   ├── risk_analysis.py       # Transparent risk rules & simulated response
│   └── train_model.py         # Multi-model training & benchmarking
├── dataset/
│   ├── raw/                   # Place genuine CIC-IDS2017 CSV files here
│   └── processed/             # Cleaned datasets & synthetic fallback CSV
├── models/                    # model.pkl, random_forest.pkl, decision_tree.pkl, logistic_regression.pkl, model_meta.pkl
├── templates/                 # 15 Jinja2 templates (incl. dashboard, model, prediction, responses)
├── static/                    # CSS, JS, and generated evaluation PNGs
├── reports/                   # Generated PDF/CSV reports
├── screenshots/               # Verified Phase 1 UI screenshots (01–12)
├── tests/
│   └── test_phase1.py         # Automated unit & Flask integration test suite
└── documentation/
    ├── system_architecture.md
    ├── phase1_progress.md
    └── testing_results.md
```

---

## 3. Setup & Usage (Windows 11)

```powershell
# 1. Activate virtual environment (or create one)
.\.venv314\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. (Optional) Place genuine CIC-IDS2017 CSV files in dataset\raw\
#    If dataset\raw\ is empty, a clearly labeled synthetic fallback dataset is used.

# 4. Train & evaluate all 3 ML models
python train_model.py

# 5. Run automated tests
python -m unittest discover -s tests -v

# 6. Start the Flask web application
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## 4. Documentation

- [System Architecture & Methodology](documentation/system_architecture.md)
- [Phase 1 Completion & Progress Report](documentation/phase1_progress.md)
- [Testing & Evaluation Results](documentation/testing_results.md)
