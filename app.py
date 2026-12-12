"""
QYVERNA AI: An AI-Powered Cyber Threat Detection, Risk Analysis and
Automated Response Platform (Phase 1)
==================================================================
Flask application entry point.

Run:
    python train_model.py
    python app.py     ->  http://127.0.0.1:5000
"""
import io
import logging
import os
import time
from datetime import datetime, timedelta
from functools import wraps

import pandas as pd
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

from config import Config, ensure_dirs
from src import chatbot, db
from src import predict as engine
from src import reports as report_builder
from src.attacks import ATTACK_INFO, CLASSES, get_attack
from src.mailer import send_alert
from src.preprocessing import FEATURES

# --------------------------------------------------------------------------
# App setup + logging
# --------------------------------------------------------------------------
ensure_dirs()
_log_handlers: list[logging.Handler] = [logging.StreamHandler()]
if not Config.IS_VERCEL:
    try:
        _log_handlers.insert(0, logging.FileHandler(Config.LOG_PATH, encoding="utf-8"))
    except OSError:
        pass
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=_log_handlers,
)
log = logging.getLogger("qyverna.app")

app = Flask(__name__)
app.config.from_object(Config)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.permanent_session_lifetime = timedelta(hours=8)

db.init_db()


@app.before_request
def _ensure_runtime_db():
    """Ensure SQLite schema exists if a serverless /tmp directory was recycled."""
    if not db.using_mysql() and not os.path.exists(Config.SQLITE_PATH):
        db.init_db()


# --------------------------------------------------------------------------
# Auth helpers
# --------------------------------------------------------------------------
def current_user():
    """Return the logged-in user row (or None)."""
    uid = session.get("user_id")
    if not uid:
        return None
    return db.query("SELECT * FROM users WHERE id = ?", (uid,), one=True)


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user or user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_globals():
    """Values available in every template."""
    return {
        "app_name": Config.APP_NAME,
        "app_subtitle": Config.APP_SUBTITLE,
        "app_phase": Config.PHASE,
        "response_mode": Config.RESPONSE_MODE,
        "user": current_user(),
        "attack_classes": CLASSES,
        "year": datetime.now().year,
        "model_ready": engine.model_exists(),
    }


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in Config.ALLOWED_EXTENSIONS


def _persist_predictions_and_responses(uid: int, source: str, results: list[dict]):
    """Batch-insert prediction records and simulated automated response alerts."""
    if not results:
        return
    now_ts = db.now()
    pred_rows = [
        (
            uid,
            source,
            r["label"],
            r["confidence"],
            r["risk"],
            r.get("src_ip"),
            r.get("risk_summary") or r["severity"],
            r.get("timestamp") or now_ts,
        )
        for r in results
    ]
    db.execute_many(
        "INSERT INTO predictions (user_id, source, label, confidence, risk, "
        "src_ip, details, created_at) VALUES (?,?,?,?,?,?,?,?)",
        pred_rows,
    )

    attack_rows = [r for r in results if r["label"] != "BENIGN"]
    if attack_rows:
        resp_rows = [
            (
                uid,
                source,
                r["label"],
                r["risk"],
                r["confidence"],
                r.get("risk_summary", ""),
                r.get("recommended_action", get_attack(r["label"])["action"]),
                r.get("response_mode", Config.RESPONSE_MODE),
                "SIMULATED_ALERT_LOGGED",
                r.get("src_ip"),
                r.get("timestamp") or now_ts,
            )
            for r in attack_rows
        ]
        db.execute_many(
            "INSERT INTO responses (user_id, source, threat_category, risk_severity, "
            "confidence, risk_summary, recommended_action, response_mode, status, "
            "src_ip, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            resp_rows,
        )


# --------------------------------------------------------------------------
# Public pages
# --------------------------------------------------------------------------
@app.route("/")
def index():
    meta = engine.get_meta()
    return render_template(
        "index.html",
        metrics=meta.get("metrics", {}),
        meta=meta,
        attacks=ATTACK_INFO,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm") or ""

        errors = []
        if len(username) < 3:
            errors.append("Username must be at least 3 characters.")
        if "@" not in email or "." not in email:
            errors.append("Enter a valid email address.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        if db.query("SELECT id FROM users WHERE username = ?", (username,), one=True):
            errors.append("That username is already taken.")
        if db.query("SELECT id FROM users WHERE email = ?", (email,), one=True):
            errors.append("That email is already registered.")

        if errors:
            for e in errors:
                flash(e, "danger")
            return render_template("register.html", username=username, email=email)

        is_first = not db.query("SELECT id FROM users LIMIT 1", one=True)
        role = "admin" if (is_first or email in Config.ADMIN_EMAILS) else "user"

        uid = db.execute(
            "INSERT INTO users (username, email, password_hash, role, created_at) "
            "VALUES (?,?,?,?,?)",
            (username, email, generate_password_hash(password), role, db.now()),
        )
        db.log_activity(uid, f"New account created ({role})")
        log.info("Registered user %s (%s)", username, role)
        flash(f"Account created. You are registered as {role}. Please log in.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        identifier = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = db.query(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (identifier, identifier.lower()),
            one=True,
        )
        if user and check_password_hash(user["password_hash"], password):
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            db.log_activity(user["id"], "Logged in")
            flash(f"Welcome back to QYVERNA AI, {user['username']}!", "success")
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("Invalid credentials. Please try again.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    if session.get("user_id"):
        db.log_activity(session["user_id"], "Logged out")
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    meta = engine.get_meta()

    total_uploads = db.query(
        "SELECT COUNT(*) AS c FROM uploads WHERE user_id = ?", (uid,), one=True
    )["c"]
    total_preds = db.query(
        "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ?", (uid,), one=True
    )["c"]
    normal = db.query(
        "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ? AND label = 'BENIGN'",
        (uid,),
        one=True,
    )["c"]
    attacks = total_preds - normal
    critical = db.query(
        "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ? AND risk = 'Critical'",
        (uid,),
        one=True,
    )["c"]
    alerts_logged = db.query(
        "SELECT COUNT(*) AS c FROM responses WHERE user_id = ?", (uid,), one=True
    )["c"]

    distribution = db.query(
        "SELECT label, COUNT(*) AS c FROM predictions WHERE user_id = ? "
        "GROUP BY label ORDER BY c DESC",
        (uid,),
    )
    recent = db.query(
        "SELECT * FROM activities WHERE user_id = ? ORDER BY id DESC LIMIT 8", (uid,)
    )
    latest = db.query(
        "SELECT * FROM predictions WHERE user_id = ? ORDER BY id DESC LIMIT 8", (uid,)
    )
    latest_responses = db.query(
        "SELECT * FROM responses WHERE user_id = ? ORDER BY id DESC LIMIT 5", (uid,)
    )

    months, month_attacks, month_normal = [], [], []
    today = datetime.now().replace(day=1)
    for i in range(5, -1, -1):
        m = (today - timedelta(days=31 * i)).strftime("%Y-%m")
        months.append(m)
        month_attacks.append(
            db.query(
                "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ? AND "
                "created_at LIKE ? AND label <> 'BENIGN'",
                (uid, m + "%"),
                one=True,
            )["c"]
        )
        month_normal.append(
            db.query(
                "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ? AND "
                "created_at LIKE ? AND label = 'BENIGN'",
                (uid, m + "%"),
                one=True,
            )["c"]
        )

    return render_template(
        "dashboard.html",
        stats={
            "uploads": total_uploads,
            "predictions": total_preds,
            "normal": normal,
            "attacks": attacks,
            "critical": critical,
            "alerts": alerts_logged,
            "accuracy": round(meta.get("metrics", {}).get("accuracy", 0) * 100, 2),
        },
        metrics=meta.get("metrics", {}),
        meta=meta,
        distribution=distribution,
        recent=recent,
        latest=latest,
        latest_responses=latest_responses,
        months=months,
        month_attacks=month_attacks,
        month_normal=month_normal,
    )


# --------------------------------------------------------------------------
# Upload
# --------------------------------------------------------------------------
@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():
    uid = session["user_id"]
    preview, columns, upload_id = None, None, None

    if request.method == "POST":
        file = request.files.get("file")
        if not file or not file.filename:
            flash("Please choose a CSV file first.", "danger")
            return redirect(url_for("upload"))
        if not allowed_file(file.filename):
            flash("Invalid file type. Only .csv files are accepted.", "danger")
            return redirect(url_for("upload"))

        raw = file.read()
        if not raw:
            flash("The uploaded file is empty.", "danger")
            return redirect(url_for("upload"))
        try:
            df = pd.read_csv(io.BytesIO(raw), low_memory=False)
        except Exception as exc:
            log.exception("CSV parse failure")
            flash(f"Could not read the CSV: {exc}", "danger")
            return redirect(url_for("upload"))
        if df.empty:
            flash("The CSV contains no rows.", "danger")
            return redirect(url_for("upload"))

        safe = secure_filename(file.filename)
        stored = f"{uid}_{int(time.time())}_{safe}"
        ensure_dirs()
        path = os.path.join(Config.UPLOAD_DIR, stored)
        with open(path, "wb") as fh:
            fh.write(raw)

        upload_id = db.execute(
            "INSERT INTO uploads (user_id, filename, stored_name, rows_count, created_at) "
            "VALUES (?,?,?,?,?)",
            (uid, safe, stored, len(df), db.now()),
        )
        db.log_activity(uid, f"Uploaded dataset {safe} ({len(df)} rows)")
        flash(f"'{safe}' uploaded successfully - {len(df)} rows detected.", "success")

        preview = df.head(10).fillna("").astype(str).values.tolist()
        columns = list(df.columns)[:14]
        preview = [row[:14] for row in preview]

    history = db.query(
        "SELECT * FROM uploads WHERE user_id = ? ORDER BY id DESC LIMIT 15", (uid,)
    )
    return render_template(
        "upload.html",
        preview=preview,
        columns=columns,
        upload_id=upload_id,
        history=history,
    )


# --------------------------------------------------------------------------
# Prediction
# --------------------------------------------------------------------------
@app.route("/prediction", methods=["GET", "POST"])
@app.route("/prediction/<int:upload_id>")
@login_required
def prediction(upload_id=None):
    uid = session["user_id"]
    if not engine.model_exists():
        flash("Model not trained yet. Run 'python train_model.py' or use Retrain.", "warning")
        return redirect(url_for("model_page"))

    results, source = [], None

    if upload_id:
        up = db.query(
            "SELECT * FROM uploads WHERE id = ? AND user_id = ?",
            (upload_id, uid),
            one=True,
        )
        if not up:
            abort(404)
        path = os.path.join(Config.UPLOAD_DIR, up["stored_name"])
        if not os.path.exists(path):
            flash("Uploaded file is no longer available on this server instance. Please upload it again.", "warning")
            return redirect(url_for("upload"))
        try:
            df = pd.read_csv(path, low_memory=False)
            source = up["filename"]
            results = engine.predict_frame(df, limit=500, source=source)
        except Exception as exc:
            log.exception("Batch prediction failed")
            flash(f"Prediction failed: {exc}", "danger")
            return redirect(url_for("upload"))

    elif request.method == "POST":
        try:
            source = "Manual entry"
            res = engine.predict_single(request.form.to_dict(), source=source)
            results = [res]
        except Exception as exc:
            log.exception("Manual prediction failed")
            flash(f"Prediction failed: {exc}", "danger")
            return redirect(url_for("prediction"))

    if results:
        _persist_predictions_and_responses(uid, source, results)
        attack_rows = [r for r in results if r["label"] != "BENIGN"]
        db.log_activity(
            uid,
            f"Ran prediction on {source}: {len(attack_rows)} threats in {len(results)} flows",
        )
        if attack_rows:
            send_alert(
                subject=f"[QYVERNA AI] {len(attack_rows)} threats detected in {source}",
                body="\n".join(
                    f"{r['label']} - score {r['confidence']}% - risk {r['risk']} - {r['recommended_action']}"
                    for r in attack_rows[:25]
                ),
            )

    summary = {}
    for r in results:
        summary[r["label"]] = summary.get(r["label"], 0) + 1

    return render_template(
        "prediction.html",
        results=results,
        source=source,
        summary=summary,
        features=FEATURES,
        attack_info=ATTACK_INFO,
    )


# --------------------------------------------------------------------------
# History & Simulated Responses
# --------------------------------------------------------------------------
@app.route("/history")
@login_required
def history():
    uid = session["user_id"]
    q = (request.args.get("q") or "").strip()
    label = request.args.get("label") or ""
    risk = request.args.get("risk") or ""
    date_from = request.args.get("from") or ""
    date_to = request.args.get("to") or ""

    sql = "SELECT * FROM predictions WHERE user_id = ?"
    params = [uid]
    if q:
        sql += " AND (source LIKE ? OR label LIKE ? OR src_ip LIKE ?)"
        params += [f"%{q}%", f"%{q}%", f"%{q}%"]
    if label:
        sql += " AND label = ?"
        params.append(label)
    if risk:
        sql += " AND risk = ?"
        params.append(risk)
    if date_from:
        sql += " AND created_at >= ?"
        params.append(date_from + " 00:00:00")
    if date_to:
        sql += " AND created_at <= ?"
        params.append(date_to + " 23:59:59")
    sql += " ORDER BY id DESC LIMIT 500"

    rows = db.query(sql, tuple(params))
    return render_template(
        "history.html",
        rows=rows,
        q=q,
        label=label,
        risk=risk,
        date_from=date_from,
        date_to=date_to,
    )


@app.route("/responses")
@login_required
def responses():
    uid = session["user_id"]
    rows = db.query(
        "SELECT * FROM responses WHERE user_id = ? ORDER BY id DESC LIMIT 300", (uid,)
    )
    return render_template("responses.html", rows=rows)


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
@app.route("/report")
@login_required
def report():
    uid = session["user_id"]
    rows = db.query("SELECT * FROM reports WHERE user_id = ? ORDER BY id DESC", (uid,))
    preds = db.query(
        "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ?", (uid,), one=True
    )["c"]
    return render_template(
        "report.html",
        rows=rows,
        prediction_count=preds,
        meta=engine.get_meta(),
    )


@app.route("/report/generate/<kind>")
@login_required
def generate_report(kind):
    if kind not in ("pdf", "csv"):
        abort(404)
    uid = session["user_id"]
    rows = db.query(
        "SELECT * FROM predictions WHERE user_id = ? ORDER BY id DESC LIMIT 1000", (uid,)
    )
    if not rows:
        flash("No predictions yet - run a prediction before generating a report.", "warning")
        return redirect(url_for("report"))

    meta = engine.get_meta()
    username = session.get("username", "user")
    fname = (
        report_builder.build_pdf(rows, username, meta)
        if kind == "pdf"
        else report_builder.build_csv(rows, username)
    )
    db.execute(
        "INSERT INTO reports (user_id, filename, kind, created_at) VALUES (?,?,?,?)",
        (uid, fname, kind, db.now()),
    )
    db.log_activity(uid, f"Generated {kind.upper()} report ({fname})")
    flash(f"{kind.upper()} report generated successfully.", "success")
    return redirect(url_for("download_report", filename=fname))


@app.route("/report/download/<path:filename>")
@login_required
def download_report(filename):
    path = os.path.join(Config.REPORT_DIR, filename)
    if not os.path.exists(path):
        flash("Report file is no longer available on this server instance. Please regenerate it.", "warning")
        return redirect(url_for("report"))
    return send_from_directory(Config.REPORT_DIR, filename, as_attachment=True)


@app.route("/report/delete/<int:report_id>")
@login_required
def delete_report(report_id):
    uid = session["user_id"]
    row = db.query("SELECT * FROM reports WHERE id = ?", (report_id,), one=True)
    user = current_user()
    if not row or (row["user_id"] != uid and user["role"] != "admin"):
        abort(403)
    path = os.path.join(Config.REPORT_DIR, row["filename"])
    if os.path.exists(path):
        os.remove(path)
    db.execute("DELETE FROM reports WHERE id = ?", (report_id,))
    db.log_activity(uid, f"Deleted report {row['filename']}")
    flash("Report deleted.", "info")
    return redirect(request.referrer or url_for("report"))


# --------------------------------------------------------------------------
# Attack details / model / live monitor
# --------------------------------------------------------------------------
@app.route("/attack")
@app.route("/attack/<label>")
@login_required
def attack_details(label=None):
    label = label or "DDoS"
    if label not in ATTACK_INFO:
        abort(404)
    counts = {
        a: db.query(
            "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ? AND label = ?",
            (session["user_id"], a),
            one=True,
        )["c"]
        for a in ATTACK_INFO
    }
    return render_template(
        "attack_details.html",
        label=label,
        info=get_attack(label),
        all_attacks=ATTACK_INFO,
        counts=counts,
    )


@app.route("/model")
@login_required
def model_page():
    return render_template("model.html", meta=engine.get_meta())


@app.route("/model/retrain", methods=["POST"])
@login_required
def retrain():
    try:
        from src import train_model

        train_model.main()
        engine.load_model(force=True)
        db.log_activity(session["user_id"], "Retrained Phase 1 ML models")
        flash("All Phase 1 models retrained and evaluated successfully.", "success")
    except Exception as exc:
        log.exception("Retraining failed")
        flash(f"Retraining failed: {exc}", "danger")
    return redirect(url_for("model_page"))


@app.route("/monitor")
@login_required
def monitor():
    return render_template("monitor.html")


# --------------------------------------------------------------------------
# JSON APIs
# --------------------------------------------------------------------------
@app.route("/api/live")
@login_required
def api_live():
    """One simulated live flow, classified by the trained model (used by /monitor)."""
    try:
        flow = engine.sample_live_flow()
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400
    if flow["label"] != "BENIGN":
        _persist_predictions_and_responses(
            session["user_id"], "Simulated Live Monitor", [flow]
        )
    return jsonify(flow)


@app.route("/api/stats")
@login_required
def api_stats():
    """Aggregated data for dashboard charts."""
    uid = session["user_id"]
    dist = db.query(
        "SELECT label, COUNT(*) AS c FROM predictions WHERE user_id = ? GROUP BY label",
        (uid,),
    )
    risks = db.query(
        "SELECT risk, COUNT(*) AS c FROM predictions WHERE user_id = ? GROUP BY risk",
        (uid,),
    )
    return jsonify({
        "distribution": {r["label"]: r["c"] for r in dist},
        "risks": {r["risk"]: r["c"] for r in risks},
        "colors": {k: v["color"] for k, v in ATTACK_INFO.items()},
    })


@app.route("/api/heatmap")
@login_required
def api_heatmap():
    """Hour x weekday threat heatmap for the last 500 detections."""
    uid = session["user_id"]
    rows = db.query(
        "SELECT created_at, label FROM predictions WHERE user_id = ? "
        "ORDER BY id DESC LIMIT 500",
        (uid,),
    )
    grid = [[0] * 24 for _ in range(7)]
    for r in rows:
        if r["label"] == "BENIGN":
            continue
        try:
            dt = datetime.strptime(r["created_at"], "%Y-%m-%d %H:%M:%S")
            grid[dt.weekday()][dt.hour] += 1
        except Exception:
            continue
    return jsonify({"grid": grid})


@app.route("/api/chat", methods=["POST"])
@login_required
def api_chat():
    data = request.get_json(silent=True) or {}
    return jsonify({"reply": chatbot.reply(data.get("message", ""))})


# --------------------------------------------------------------------------
# Admin panel
# --------------------------------------------------------------------------
@app.route("/admin")
@login_required
@admin_required
def admin():
    stats = {
        "users": db.query("SELECT COUNT(*) AS c FROM users", one=True)["c"],
        "uploads": db.query("SELECT COUNT(*) AS c FROM uploads", one=True)["c"],
        "predictions": db.query("SELECT COUNT(*) AS c FROM predictions", one=True)["c"],
        "attacks": db.query(
            "SELECT COUNT(*) AS c FROM predictions WHERE label <> 'BENIGN'", one=True
        )["c"],
        "reports": db.query("SELECT COUNT(*) AS c FROM reports", one=True)["c"],
        "responses": db.query("SELECT COUNT(*) AS c FROM responses", one=True)["c"],
    }
    users = db.query(
        "SELECT id, username, email, role, created_at FROM users ORDER BY id"
    )
    for u in users:
        u["predictions"] = db.query(
            "SELECT COUNT(*) AS c FROM predictions WHERE user_id = ?",
            (u["id"],),
            one=True,
        )["c"]
    all_reports = db.query(
        "SELECT r.*, u.username FROM reports r JOIN users u ON u.id = r.user_id "
        "ORDER BY r.id DESC LIMIT 100"
    )
    activities = db.query(
        "SELECT a.*, u.username FROM activities a LEFT JOIN users u ON u.id = a.user_id "
        "ORDER BY a.id DESC LIMIT 20"
    )
    dist = db.query("SELECT label, COUNT(*) AS c FROM predictions GROUP BY label")
    return render_template(
        "admin.html",
        stats=stats,
        users=users,
        reports=all_reports,
        activities=activities,
        distribution=dist,
    )


@app.route("/admin/user/<int:user_id>/role/<role>")
@login_required
@admin_required
def change_role(user_id, role):
    if role not in ("user", "admin"):
        abort(400)
    db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    db.log_activity(session["user_id"], f"Changed role of user #{user_id} to {role}")
    flash("User role updated.", "success")
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:user_id>/delete")
@login_required
@admin_required
def delete_user(user_id):
    if user_id == session["user_id"]:
        flash("You cannot delete your own account while logged in.", "danger")
        return redirect(url_for("admin"))
    db.execute("DELETE FROM responses WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM predictions WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM uploads WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM reports WHERE user_id = ?", (user_id,))
    db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    db.log_activity(session["user_id"], f"Deleted user #{user_id}")
    flash("User deleted.", "info")
    return redirect(url_for("admin"))


# --------------------------------------------------------------------------
# Error handling
# --------------------------------------------------------------------------
@app.errorhandler(403)
def err_403(e):
    return (
        render_template(
            "error.html",
            code=403,
            message="You do not have permission to view this page.",
        ),
        403,
    )


@app.errorhandler(404)
def err_404(e):
    return (
        render_template(
            "error.html",
            code=404,
            message="The page you requested was not found.",
        ),
        404,
    )


@app.errorhandler(413)
def err_413(e):
    return (
        render_template(
            "error.html",
            code=413,
            message="That file is too large (limit 64 MB).",
        ),
        413,
    )


@app.errorhandler(500)
def err_500(e):
    log.exception("Internal server error")
    return (
        render_template(
            "error.html",
            code=500,
            message="An internal error occurred. Check application logs.",
        ),
        500,
    )


if __name__ == "__main__":
    if not engine.model_exists():
        log.warning("models/model.pkl missing - run 'python train_model.py' first.")
    app.run(host="0.0.0.0", port=5000, debug=Config.DEBUG)
