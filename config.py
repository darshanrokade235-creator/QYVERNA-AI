"""
QYVERNA AI - Application Configuration.

Database:
    By default the app uses SQLite (zero setup, file in database/app.db).
    To use MySQL instead, set USE_MYSQL=1 and configure MYSQL_* environment
    variables.
"""
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    # ---------------- Core ----------------
    APP_NAME = "QYVERNA AI"
    APP_SUBTITLE = "CYBER THREAT DETECTION & RESPONSE"
    PHASE = "Phase 1"
    SECRET_KEY = os.environ.get("SECRET_KEY", "qyverna-ai-dev-secret-change-in-prod")
    DEBUG = os.environ.get("FLASK_DEBUG", "1") == "1"

    # ---------------- Paths ----------------
    BASE_DIR = BASE_DIR
    MODEL_DIR = os.path.join(BASE_DIR, "models")
    MODEL_PATH = os.path.join(MODEL_DIR, "model.pkl")
    META_PATH = os.path.join(MODEL_DIR, "model_meta.pkl")
    DATASET_DIR = os.path.join(BASE_DIR, "dataset")
    DATASET_RAW_DIR = os.path.join(DATASET_DIR, "raw")
    DATASET_PROCESSED_DIR = os.path.join(DATASET_DIR, "processed")
    UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
    REPORT_DIR = os.path.join(BASE_DIR, "reports")
    DATABASE_DIR = os.path.join(BASE_DIR, "database")
    STATIC_IMG_DIR = os.path.join(BASE_DIR, "static", "images")

    ALLOWED_EXTENSIONS = {"csv"}
    MAX_CONTENT_LENGTH = 64 * 1024 * 1024  # 64 MB uploads

    # ---------------- Automated Response (Phase 1 Safe Mode) ----------------
    # Phase 1 strictly restricts automated response to alert generation,
    # logging, and defensive recommendations (never blocks IPs/firewalls).
    RESPONSE_MODE = "SIMULATED"

    # ---------------- Database ----------------
    USE_MYSQL = os.environ.get("USE_MYSQL", "0") == "1"

    MYSQL = {
        "host": os.environ.get("MYSQL_HOST", "localhost"),
        "port": int(os.environ.get("MYSQL_PORT", 3306)),
        "user": os.environ.get("MYSQL_USER", "root"),
        "password": os.environ.get("MYSQL_PASSWORD", ""),
        "database": os.environ.get("MYSQL_DB", "qyverna_ai_db"),
    }

    SQLITE_PATH = os.path.join(DATABASE_DIR, "app.db")

    # ---------------- Email alerts ----------------
    MAIL_ENABLED = os.environ.get("MAIL_ENABLED", "0") == "1"
    MAIL_HOST = os.environ.get("MAIL_HOST", "smtp.gmail.com")
    MAIL_PORT = int(os.environ.get("MAIL_PORT", 587))
    MAIL_USER = os.environ.get("MAIL_USER", "")
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_TO = os.environ.get("MAIL_TO", "")

    # First registered user becomes admin; you can also force one here.
    ADMIN_EMAILS = {"admin@qyverna.local"}


def ensure_dirs():
    for d in (
        Config.MODEL_DIR,
        Config.DATASET_DIR,
        Config.DATASET_RAW_DIR,
        Config.DATASET_PROCESSED_DIR,
        Config.UPLOAD_DIR,
        Config.REPORT_DIR,
        Config.DATABASE_DIR,
        Config.STATIC_IMG_DIR,
    ):
        os.makedirs(d, exist_ok=True)
