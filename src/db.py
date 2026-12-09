"""
QYVERNA AI - Database Layer.

Supports SQLite (default, zero-config) and optional MySQL (USE_MYSQL=1).
Includes persistent storage for users, uploads, predictions, activities,
reports, and Phase 1 safe simulated automated responses/alerts.
"""
import logging
import sqlite3
from datetime import datetime

from config import Config, ensure_dirs

log = logging.getLogger("qyverna.db")

MYSQL_AVAILABLE = False
if Config.USE_MYSQL:
    try:
        import pymysql
        MYSQL_AVAILABLE = True
    except ImportError:  # pragma: no cover
        log.warning("PyMySQL not installed - falling back to SQLite")


def using_mysql() -> bool:
    return Config.USE_MYSQL and MYSQL_AVAILABLE


def _q(sql: str) -> str:
    """Translate ? placeholders to %s when running against MySQL."""
    return sql.replace("?", "%s") if using_mysql() else sql


def get_connection():
    """Open a database connection whose rows behave like dictionaries."""
    if using_mysql():
        cfg = Config.MYSQL
        root = pymysql.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=cfg["user"],
            password=cfg["password"],
            charset="utf8mb4",
        )
        with root.cursor() as cur:
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS {cfg['database']} CHARACTER SET utf8mb4"
            )
        root.close()
        return pymysql.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=cfg["user"],
            password=cfg["password"],
            database=cfg["database"],
            charset="utf8mb4",
            cursorclass=pymysql.cursors.DictCursor,
            autocommit=False,
        )

    ensure_dirs()
    conn = sqlite3.connect(Config.SQLITE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def query(sql, params=(), one=False):
    """Run a SELECT and return list[dict] (or a single dict when one=True)."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(_q(sql), params)
        rows = [dict(r) for r in cur.fetchall()]
        cur.close()
        return (rows[0] if rows else None) if one else rows
    finally:
        conn.close()


def execute(sql, params=()):
    """Run an INSERT/UPDATE/DELETE and return lastrowid."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(_q(sql), params)
        conn.commit()
        last_id = cur.lastrowid
        cur.close()
        return last_id
    finally:
        conn.close()


def execute_many(sql, rows_params):
    """Run a batched INSERT/UPDATE inside one transaction."""
    if not rows_params:
        return 0
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.executemany(_q(sql), rows_params)
        conn.commit()
        count = cur.rowcount
        cur.close()
        return count
    finally:
        conn.close()


SQLITE_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS uploads (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        filename TEXT NOT NULL,
        stored_name TEXT NOT NULL,
        rows_count INTEGER DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS predictions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        source TEXT NOT NULL,
        label TEXT NOT NULL,
        confidence REAL NOT NULL,
        risk TEXT NOT NULL,
        src_ip TEXT,
        details TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
    """CREATE TABLE IF NOT EXISTS activities (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        action TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        filename TEXT NOT NULL,
        kind TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS responses (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        source TEXT NOT NULL,
        threat_category TEXT NOT NULL,
        risk_severity TEXT NOT NULL,
        confidence REAL NOT NULL,
        risk_summary TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        response_mode TEXT NOT NULL DEFAULT 'SIMULATED',
        status TEXT NOT NULL DEFAULT 'SIMULATED_ALERT_LOGGED',
        src_ip TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )""",
]

MYSQL_SCHEMA = [
    """CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(80) UNIQUE NOT NULL,
        email VARCHAR(180) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        role VARCHAR(20) NOT NULL DEFAULT 'user',
        created_at VARCHAR(32) NOT NULL
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS uploads (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        filename VARCHAR(255) NOT NULL,
        stored_name VARCHAR(255) NOT NULL,
        rows_count INT DEFAULT 0,
        created_at VARCHAR(32) NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS predictions (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        source VARCHAR(255) NOT NULL,
        label VARCHAR(60) NOT NULL,
        confidence DOUBLE NOT NULL,
        risk VARCHAR(20) NOT NULL,
        src_ip VARCHAR(64),
        details TEXT,
        created_at VARCHAR(32) NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS activities (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT,
        action VARCHAR(255) NOT NULL,
        created_at VARCHAR(32) NOT NULL
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS reports (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        filename VARCHAR(255) NOT NULL,
        kind VARCHAR(20) NOT NULL,
        created_at VARCHAR(32) NOT NULL
    ) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS responses (
        id INT AUTO_INCREMENT PRIMARY KEY,
        user_id INT NOT NULL,
        source VARCHAR(255) NOT NULL,
        threat_category VARCHAR(60) NOT NULL,
        risk_severity VARCHAR(20) NOT NULL,
        confidence DOUBLE NOT NULL,
        risk_summary TEXT NOT NULL,
        recommended_action TEXT NOT NULL,
        response_mode VARCHAR(32) NOT NULL DEFAULT 'SIMULATED',
        status VARCHAR(48) NOT NULL DEFAULT 'SIMULATED_ALERT_LOGGED',
        src_ip VARCHAR(64),
        created_at VARCHAR(32) NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB""",
]


def init_db():
    """Create all tables safely on startup."""
    ensure_dirs()
    schema = MYSQL_SCHEMA if using_mysql() else SQLITE_SCHEMA
    conn = get_connection()
    try:
        cur = conn.cursor()
        for stmt in schema:
            cur.execute(stmt)
        conn.commit()
        cur.close()
        log.info("Database ready (%s)", "MySQL" if using_mysql() else "SQLite")
    finally:
        conn.close()


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log_activity(user_id, action: str):
    execute(
        "INSERT INTO activities (user_id, action, created_at) VALUES (?,?,?)",
        (user_id, action, now()),
    )
