"""
QYVERNA AI - Phase 1 Automated Test Suite.

Covers:
1. Module A: Dataset preprocessing, column normalization, duplicate/NaN handling,
   label mapping & encoding, and stratified train/test splitting.
2. Module B: Random Forest, Decision Tree, and Logistic Regression training
   and evaluation metrics (including binary-class ROC edge case).
3. Module D & F: Transparent rule-based risk analysis and safe simulated
   automated response generation.
4. Prediction Engine: Batch CSV, single-flow prediction, and simulated live flow.
5. Flask Web Application: Auth, dashboard, CSV upload, predictions, response
   log, history filtering, PDF/CSV report generation, APIs, and error handling.
"""
import io
import os
import shutil
import tempfile
import unittest

import numpy as np
import pandas as pd

from config import Config
from src import db
from src.attacks import CLASSES
from src.evaluation import evaluate_model
from src.predict import predict_frame, predict_single, sample_live_flow
from src.preprocessing import (
    FEATURES,
    clean_intrusion_dataframe,
    encode_labels,
    map_label,
    normalise_columns,
    prepare_inference_frame,
    split_dataset,
    synth_dataset,
)
from src.risk_analysis import assess_risk, compute_risk_severity
from src.train_model import build_candidate_pipelines


class TestPreprocessing(unittest.TestCase):
    def test_column_normalisation_and_aliases(self):
        df = pd.DataFrame({
            " Flow Duration ": [100],
            "Total Fwd Packets": [10],
            "Total Backward Packets": [8],
            "Total Length of Fwd Packets": [5000],
            "Fwd Packet Length Mean": [500],
            "Flow Bytes/s": [1200.5],
            "Flow Packets/s": [25.0],
            " Label ": ["BENIGN"],
        })
        norm = normalise_columns(df)
        self.assertIn("flow_duration", norm.columns)
        self.assertIn("total_bwd_packets", norm.columns)
        self.assertIn("fwd_packet_length_mean", norm.columns)
        # Ensure Total Length of Fwd Packets did NOT overwrite fwd_packet_length_mean
        self.assertEqual(norm["fwd_packet_length_mean"].iloc[0], 500)
        self.assertIn("total_length_of_fwd_packets", norm.columns)

    def test_label_mapping_does_not_default_unknown_to_benign(self):
        self.assertEqual(map_label("BENIGN"), "BENIGN")
        self.assertEqual(map_label("DoS Hulk"), "DoS")
        self.assertEqual(map_label("FTP-Patator"), "Brute Force")
        self.assertEqual(map_label("Web Attack \ufffd XSS"), "Web Attack")
        self.assertIsNone(map_label("COMPLETELY_UNKNOWN_ATTACK"))

    def test_clean_dataframe_removes_duplicates_and_handles_inf_nan(self):
        base = synth_dataset(n_per_class=20, seed=7).head(30).copy()
        # Inject duplicate, inf, unknown label, and all-NaN row
        dup_row = base.iloc[[0]].copy()
        unknown_row = base.iloc[[1]].copy()
        unknown_row["label"] = "UNMAPPED_CLASS"
        inf_row = base.iloc[[2]].copy()
        inf_row["flow_bytes_s"] = np.inf
        all_nan_row = base.iloc[[3]].copy()
        all_nan_row[FEATURES] = np.nan

        dirty = pd.concat([base, dup_row, unknown_row, inf_row, all_nan_row], ignore_index=True)
        cleaned, stats = clean_intrusion_dataframe(dirty, min_class_samples=1)

        self.assertEqual(stats["unmapped_labels_dropped"], 1)
        self.assertGreaterEqual(stats["duplicates_removed"], 1)
        self.assertEqual(stats["all_nan_rows_dropped"], 1)
        self.assertFalse(np.isinf(cleaned[FEATURES].fillna(0).values).any())

    def test_encode_labels_and_stratified_split(self):
        df = synth_dataset(n_per_class=40, seed=11)
        cleaned, _ = clean_intrusion_dataframe(df, min_class_samples=5)
        encoded, encoder = encode_labels(cleaned["label"])
        self.assertEqual(len(encoded), len(cleaned))
        self.assertGreaterEqual(len(encoder.classes_), 2)

        X_train, X_test, y_train, y_test = split_dataset(cleaned, test_size=0.25, random_state=42)
        self.assertEqual(len(X_train) + len(X_test), len(cleaned))
        self.assertEqual(set(y_train), set(y_test))


class TestMLAndEvaluation(unittest.TestCase):
    def test_three_models_train_and_evaluate(self):
        df = synth_dataset(n_per_class=45, seed=99)
        cleaned, stats = clean_intrusion_dataframe(df, min_class_samples=5)
        X_train, X_test, y_train, y_test = split_dataset(cleaned, test_size=0.25, random_state=42)
        classes = stats["present_classes"]

        candidates = build_candidate_pipelines()
        self.assertEqual(
            set(candidates.keys()),
            {"random_forest", "decision_tree", "logistic_regression"},
        )
        for key, spec in candidates.items():
            pipe = spec["pipeline"]
            pipe.fit(X_train, y_train)
            ev = evaluate_model(pipe, X_test, y_test, classes=classes, train_time_s=0.1)
            for metric in ("accuracy", "precision", "recall", "f1"):
                self.assertGreaterEqual(ev["metrics"][metric], 0.0)
                self.assertLessEqual(ev["metrics"][metric], 1.0)
            self.assertEqual(len(ev["confusion_matrix"]), len(classes))
            self.assertTrue(len(ev["feature_importance"]) > 0)

    def test_binary_class_roc_edge_case(self):
        df = synth_dataset(n_per_class=30, seed=5)
        binary_df = df[df["label"].isin(["BENIGN", "DDoS"])].reset_index(drop=True)
        X_train, X_test, y_train, y_test = split_dataset(binary_df, test_size=0.25, random_state=42)
        pipe = build_candidate_pipelines()["decision_tree"]["pipeline"]
        pipe.fit(X_train, y_train)
        ev = evaluate_model(pipe, X_test, y_test, classes=["BENIGN", "DDoS"])
        self.assertIn("DDoS", ev["roc"])


class TestRiskAnalysisAndPrediction(unittest.TestCase):
    def test_risk_rules_and_simulated_response(self):
        sev_benign, _ = compute_risk_severity("BENIGN", 0.99)
        self.assertEqual(sev_benign, "Low")

        sev_low_conf, _ = compute_risk_severity("DoS", 0.45)
        self.assertEqual(sev_low_conf, "Medium")

        sev_high_conf, _ = compute_risk_severity("DoS", 0.95)
        self.assertEqual(sev_high_conf, "Critical")

        record = assess_risk("DDoS", 0.94, source="test.csv", src_ip="192.168.1.50")
        self.assertEqual(record["threat_category"], "DDoS")
        self.assertEqual(record["risk_severity"], "Critical")
        self.assertFalse(record["confidence_calibrated"])
        self.assertEqual(record["response_mode"], "SIMULATED")
        self.assertTrue(record["simulated_response"]["alert_generated"])
        self.assertIn("No host/firewall modification", record["simulated_response"]["detail"])

    def test_trained_model_prediction_and_simulated_live_flow(self):
        if not os.path.exists(Config.MODEL_PATH):
            self.skipTest("models/model.pkl not present yet")
        sample_ddos = {
            "flow_duration": 190000,
            "total_fwd_packets": 940,
            "total_bwd_packets": 4,
            "fwd_packet_length_mean": 1120,
            "bwd_packet_length_mean": 55,
            "flow_bytes_s": 9200000,
            "flow_packets_s": 4300,
            "flow_iat_mean": 240,
            "fwd_iat_mean": 190,
            "syn_flag_count": 42,
            "ack_flag_count": 3,
            "psh_flag_count": 2,
            "packet_length_std": 58,
            "average_packet_size": 1160,
        }
        res = predict_single(sample_ddos)
        self.assertIn(res["label"], CLASSES)
        self.assertIn("risk_summary", res)
        self.assertIn("recommended_action", res)

        live = sample_live_flow()
        self.assertTrue(live["simulated"])
        self.assertEqual(live["data_origin"], "synthetic_simulator")


class TestFlaskAppEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(Config.MODEL_PATH):
            raise unittest.SkipTest("models/model.pkl must be trained before Flask integration tests")
        cls.tmp_dir = tempfile.mkdtemp(prefix="qyverna_test_")
        cls.orig_sqlite = Config.SQLITE_PATH
        cls.orig_upload = Config.UPLOAD_DIR
        cls.orig_report = Config.REPORT_DIR

        Config.SQLITE_PATH = os.path.join(cls.tmp_dir, "test_app.db")
        Config.UPLOAD_DIR = os.path.join(cls.tmp_dir, "uploads")
        Config.REPORT_DIR = os.path.join(cls.tmp_dir, "reports")
        os.makedirs(Config.UPLOAD_DIR, exist_ok=True)
        os.makedirs(Config.REPORT_DIR, exist_ok=True)
        db.init_db()

        import app as flask_module
        flask_module.app.config["TESTING"] = True
        cls.client = flask_module.app.test_client()

    @classmethod
    def tearDownClass(cls):
        Config.SQLITE_PATH = cls.orig_sqlite
        Config.UPLOAD_DIR = cls.orig_upload
        Config.REPORT_DIR = cls.orig_report
        shutil.rmtree(cls.tmp_dir, ignore_errors=True)

    def test_full_user_workflow(self):
        # 1. Public home page
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"QYVERNA AI", r.data)

        # 2. Register first user (becomes admin) + login
        r = self.client.post(
            "/register",
            data={
                "username": "analyst1",
                "email": "analyst1@qyverna.test",
                "password": "Password123",
                "confirm": "Password123",
            },
            follow_redirects=True,
        )
        self.assertEqual(r.status_code, 200)
        r = self.client.post(
            "/login",
            data={"username": "analyst1", "password": "Password123"},
            follow_redirects=True,
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"QYVERNA AI Security Dashboard", r.data)

        # 3. Upload CSV & run batch prediction
        sample_df = synth_dataset(n_per_class=2, seed=3).head(10)
        csv_bytes = sample_df.to_csv(index=False).encode("utf-8")
        r = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(csv_bytes), "test_flows.csv")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"uploaded successfully", r.data)

        r = self.client.get("/prediction/1", follow_redirects=True)
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Results for test_flows.csv", r.data)

        # 4. Manual prediction (DDoS-like sample)
        r = self.client.post(
            "/prediction",
            data={
                "flow_duration": "190000",
                "total_fwd_packets": "940",
                "total_bwd_packets": "4",
                "fwd_packet_length_mean": "1120",
                "bwd_packet_length_mean": "55",
                "flow_bytes_s": "9200000",
                "flow_packets_s": "4300",
                "flow_iat_mean": "240",
                "fwd_iat_mean": "190",
                "syn_flag_count": "42",
                "ack_flag_count": "3",
                "psh_flag_count": "2",
                "packet_length_std": "58",
                "average_packet_size": "1160",
            },
            follow_redirects=True,
        )
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"Risk Summary", r.data)

        # 5. Simulated Response Log, History, Model, Attack Intel, Monitor, Admin
        for path in ("/responses", "/history", "/model", "/attack/DDoS", "/monitor", "/admin", "/report"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Route failed: {path}")

        # 6. Generate CSV and PDF reports
        r_csv = self.client.get("/report/generate/csv", follow_redirects=True)
        self.assertEqual(r_csv.status_code, 200)
        r_pdf = self.client.get("/report/generate/pdf", follow_redirects=True)
        self.assertEqual(r_pdf.status_code, 200)
        self.assertTrue(r_pdf.data.startswith(b"%PDF"))

        # 7. JSON APIs
        self.assertEqual(self.client.get("/api/stats").status_code, 200)
        self.assertEqual(self.client.get("/api/heatmap").status_code, 200)
        self.assertEqual(self.client.get("/api/live").status_code, 200)
        chat = self.client.post("/api/chat", json={"message": "how do I stop ddos?"})
        self.assertEqual(chat.status_code, 200)

        # 8. Error handling (404 & invalid upload extension)
        self.assertEqual(self.client.get("/nonexistent-route").status_code, 404)
        bad_up = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(b"not csv"), "malware.exe")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Only .csv files are accepted", bad_up.data)


if __name__ == "__main__":
    unittest.main()
