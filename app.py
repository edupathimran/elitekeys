import hashlib
import os
import re
import sqlite3
import time
from functools import wraps
from urllib.parse import urlparse
from flask import Flask, jsonify, make_response, render_template, request, session

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "ev-vault-9x7k-2026-secret-session-key")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "keys_pool.db")

ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin000")

LOCK_DURATION_SECONDS = 24 * 60 * 60
AD_WAIT_SECONDS = 30

CANDIDATE_KEY_FILES = [
    "10000_access_keys.txt",
    "10000_access_keys (1)_2.txt",
    "10000_access_keys (1).txt",
]

KEY_PATTERN = re.compile(r"^[A-Z0-9]+(?:-[A-Z0-9]{2,6}){2,4}$")
DEVICE_COOKIE_NAME = "es_device_id"


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    return conn


def is_valid_key(k: str) -> bool:
    return bool(KEY_PATTERN.match((k or "").strip().upper()))


def resolve_keys_file() -> str | None:
    for fname in CANDIDATE_KEY_FILES:
        full_path = os.path.join(BASE_DIR, fname)
        if os.path.isfile(full_path):
            return full_path

    try:
        for fname in os.listdir(BASE_DIR):
            if fname.lower().endswith(".txt") and "key" in fname.lower():
                full_path = os.path.join(BASE_DIR, fname)
                if os.path.isfile(full_path):
                    return full_path
    except OSError:
        pass

    return None


def collect_all_valid_keys(raw_text: str = "") -> list[str]:
    collected = []
    if raw_text and raw_text.strip():
        lines = raw_text.splitlines()
    else:
        keys_file = resolve_keys_file()
        if not keys_file:
            return []
        try:
            with open(keys_file, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.read().splitlines()
        except OSError:
            return []

    for line in lines:
        k = line.strip().upper()
        if k and is_valid_key(k):
            collected.append(k)

    return list(dict.fromkeys(collected))


def init_db_and_load_keys(reset: bool = False, raw_text: str = "") -> int:
    conn = get_db()
    try:
        cur = conn.cursor()

        cur.execute("""
            CREATE TABLE IF NOT EXISTS access_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                key_code TEXT UNIQUE NOT NULL,
                is_used INTEGER DEFAULT 0,
                assigned_to TEXT,
                used_at TIMESTAMP
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS user_logins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_name TEXT NOT NULL,
                login_count INTEGER DEFAULT 1,
                first_login_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS browser_locks (
                device_token TEXT PRIMARY KEY,
                locked_until REAL DEFAULT 0,
                has_generated_once INTEGER DEFAULT 0,
                ad_verified_for_next INTEGER DEFAULT 0,
                ad_started_at REAL DEFAULT 0,
                last_name TEXT,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cols = [row["name"] for row in cur.execute("PRAGMA table_info(browser_locks)").fetchall()]
        if "locked_until" not in cols:
            cur.execute("ALTER TABLE browser_locks ADD COLUMN locked_until REAL DEFAULT 0")
        if "has_generated_once" not in cols:
            cur.execute("ALTER TABLE browser_locks ADD COLUMN has_generated_once INTEGER DEFAULT 0")
        if "ad_verified_for_next" not in cols:
            cur.execute("ALTER TABLE browser_locks ADD COLUMN ad_verified_for_next INTEGER DEFAULT 0")
        if "ad_started_at" not in cols:
            cur.execute("ALTER TABLE browser_locks ADD COLUMN ad_started_at REAL DEFAULT 0")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS app_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL
            )
        """)

        if reset:
            cur.execute("DELETE FROM access_keys")

        unique_keys = collect_all_valid_keys(raw_text)
        loaded_count = 0
        for k in unique_keys:
            cur.execute(
                "INSERT OR IGNORE INTO access_keys (key_code, is_used) VALUES (?, 0)",
                (k,),
            )
            if cur.rowcount > 0:
                loaded_count += 1

        conn.commit()
        return loaded_count
    finally:
        conn.close()


def get_ad_link(conn) -> str:
    row = conn.execute(
        "SELECT setting_value FROM app_settings WHERE setting_key = 'ad_link'"
    ).fetchone()
    return row["setting_value"] if row else ""


def set_ad_link(conn, url: str):
    conn.execute(
        """
        INSERT INTO app_settings (setting_key, setting_value)
        VALUES ('ad_link', ?)
        ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value
        """,
        (url,),
    )


def is_valid_http_url(url: str) -> bool:
    if not url:
        return True
    try:
        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def record_user_login(conn, user_name: str):
    cur = conn.cursor()
    existing = cur.execute(
        "SELECT id, login_count FROM user_logins WHERE LOWER(user_name) = LOWER(?) ORDER BY id ASC LIMIT 1",
        (user_name,),
    ).fetchone()

    if existing:
        cur.execute(
            """
            UPDATE user_logins
            SET user_name = ?, login_count = ?, last_login_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (user_name, existing["login_count"] + 1, existing["id"]),
        )
    else:
        cur.execute(
            """
            INSERT INTO user_logins (user_name, login_count, first_login_at, last_login_at)
            VALUES (?, 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
            """,
            (user_name,),
        )


def fetch_counts(conn) -> dict:
    cur = conn.cursor()
    available = cur.execute("SELECT COUNT(*) FROM access_keys WHERE is_used = 0").fetchone()[0]
    used = cur.execute("SELECT COUNT(*) FROM access_keys WHERE is_used = 1").fetchone()[0]
    return {"available": available, "used": used}


def evaluate_device_state(conn, token: str | None) -> dict:
    now = time.time()
    if not token:
        return {
            "is_24h_locked": False,
            "remaining_seconds": 0,
            "requires_ad": False,
            "ad_verified": False,
        }

    row = conn.execute(
        """
        SELECT locked_until, has_generated_once, ad_verified_for_next
        FROM browser_locks
        WHERE device_token = ?
        """,
        (token,),
    ).fetchone()

    if not row:
        return {
            "is_24h_locked": False,
            "remaining_seconds": 0,
            "requires_ad": False,
            "ad_verified": False,
        }

    remaining = int(float(row["locked_until"] or 0) - now)
    if remaining > 0:
        return {
            "is_24h_locked": True,
            "remaining_seconds": remaining,
            "requires_ad": False,
            "ad_verified": False,
        }

    if row["has_generated_once"] == 1:
        verified = bool(row["ad_verified_for_next"] == 1)
        return {
            "is_24h_locked": False,
            "remaining_seconds": 0,
            "requires_ad": not verified,
            "ad_verified": verified,
        }

    return {
        "is_24h_locked": False,
        "remaining_seconds": 0,
        "requires_ad": False,
        "ad_verified": False,
    }


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            return jsonify({"success": False, "message": "Admin login required."}), 401
        return fn(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    init_db_and_load_keys(reset=False)
    token = request.cookies.get(DEVICE_COOKIE_NAME)
    if token:
        conn = get_db()
        try:
            state = evaluate_device_state(conn, token)
            if not state["is_24h_locked"] and state["ad_verified"]:
                conn.execute(
                    """
                    UPDATE browser_locks
                    SET ad_verified_for_next = 0, ad_started_at = 0, updated_at = CURRENT_TIMESTAMP
                    WHERE device_token = ?
                    """,
                    (token,),
                )
                conn.commit()
        finally:
            conn.close()
    return render_template("index.html")


@app.route("/api/stats", methods=["GET"])
def stats():
    init_db_and_load_keys(reset=False)
    conn = get_db()
    try:
        counts = fetch_counts(conn)
        ad_link = get_ad_link(conn)
        token = request.cookies.get(DEVICE_COOKIE_NAME)
        state = evaluate_device_state(conn, token)
    finally:
        conn.close()

    return jsonify({
        "available": counts["available"],
        "ad_link": ad_link,
        "is_24h_locked": state["is_24h_locked"],
        "remaining_seconds": state["remaining_seconds"],
        "requires_ad": state["requires_ad"],
        "ad_verified": state["ad_verified"],
        "wait_seconds": AD_WAIT_SECONDS,
    })


@app.route("/api/start-ad", methods=["POST"])
def start_ad():
    init_db_and_load_keys(reset=False)
    token = request.cookies.get(DEVICE_COOKIE_NAME) or hashlib.sha256(os.urandom(32)).hexdigest()

    conn = get_db()
    try:
        ad_link = get_ad_link(conn)
        if not ad_link:
            return jsonify({"success": False, "message": "Admin ne abhi tak ad link set nahi kiya hai."}), 400

        state = evaluate_device_state(conn, token)
        if state["is_24h_locked"]:
            return jsonify({
                "success": False,
                "message": "Abhi 24 ghante ka lock active hai, pehle 24 ghante poore hone dein."
            }), 403

        conn.execute(
            """
            INSERT INTO browser_locks (
                device_token, locked_until, has_generated_once, ad_verified_for_next, ad_started_at, updated_at
            )
            VALUES (?, 0, 1, 0, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(device_token) DO UPDATE SET
                ad_started_at = excluded.ad_started_at,
                ad_verified_for_next = 0,
                updated_at = CURRENT_TIMESTAMP
            """,
            (token, time.time()),
        )
        conn.commit()
    finally:
        conn.close()

    resp = make_response(jsonify({
        "success": True,
        "ad_link": ad_link,
        "wait_seconds": AD_WAIT_SECONDS,
    }))
    resp.set_cookie(
        DEVICE_COOKIE_NAME,
        token,
        max_age=60 * 60 * 24 * 365,
        httponly=True,
        samesite="Lax",
    )
    return resp


@app.route("/api/verify-ad", methods=["POST"])
def verify_ad():
    init_db_and_load_keys(reset=False)
    token = request.cookies.get(DEVICE_COOKIE_NAME)
    if not token:
        return jsonify({"success": False, "message": "Browser session nahi mila."}), 400

    conn = get_db()
    try:
        state = evaluate_device_state(conn, token)
        if state["is_24h_locked"]:
            return jsonify({
                "success": False,
                "message": "24 ghante ka lock abhi khatam nahi hua hai."
            }), 403

        row = conn.execute(
            "SELECT ad_started_at FROM browser_locks WHERE device_token = ?",
            (token,),
        ).fetchone()
        started_at = float(row["ad_started_at"] or 0) if row else 0

        if started_at <= 0:
            return jsonify({
                "success": False,
                "message": "Pehle '1. Open Ad Link' par click karke ad open karein."
            }), 400

        elapsed = time.time() - started_at
        if elapsed < AD_WAIT_SECONDS:
            rem = int(AD_WAIT_SECONDS - elapsed) + 1
            return jsonify({
                "success": False,
                "remaining": rem,
                "message": f"30 second ka ad timer poora karein! {rem} second aur rukein."
            }), 403

        conn.execute(
            """
            UPDATE browser_locks
            SET ad_verified_for_next = 1, ad_started_at = 0, updated_at = CURRENT_TIMESTAMP
            WHERE device_token = ?
            """,
            (token,),
        )
        conn.commit()
    finally:
        conn.close()

    return jsonify({"success": True, "verified": True})


@app.route("/api/generate-key", methods=["POST"])
def generate_key():
    init_db_and_load_keys(reset=False)
    data = request.get_json(silent=True) or {}
    user_name = (data.get("user_name") or data.get("label") or "").strip()

    if not user_name:
        return jsonify({
            "success": False,
            "message": "Key generate karne ke liye apna naam dalna zaroori hai."
        }), 400

    user_name = user_name[:60]
    token = request.cookies.get(DEVICE_COOKIE_NAME) or hashlib.sha256(os.urandom(32)).hexdigest()

    conn = get_db()
    try:
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")

        state = evaluate_device_state(conn, token)
        if state["is_24h_locked"]:
            conn.rollback()
            rem = state["remaining_seconds"]
            h = rem // 3600
            m = (rem % 3600) // 60
            return jsonify({
                "success": False,
                "locked_24h": True,
                "remaining_seconds": rem,
                "message": f"24 ghante ka lock active hai! {h}h {m}m baad nayi key generate hogi."
            }), 403

        lock_row = cur.execute(
            "SELECT has_generated_once FROM browser_locks WHERE device_token = ?",
            (token,),
        ).fetchone()
        if state["requires_ad"] or (lock_row and lock_row["has_generated_once"] == 1 and not state["ad_verified"]):
            conn.rollback()
            return jsonify({
                "success": False,
                "requires_ad": True,
                "message": "24 ghante poore ho gaye hain. Nayi key generate karne ke liye pehle 30 sec Ad dekhein aur verify karein."
            }), 403

        row = cur.execute(
            "SELECT id, key_code FROM access_keys WHERE is_used = 0 ORDER BY RANDOM() LIMIT 1"
        ).fetchone()

        if not row:
            conn.rollback()
            return jsonify({
                "success": False,
                "message": "Saari unique keys use ho chuki hain! Pool mein koi unused key nahi bachi."
            }), 404

        cur.execute(
            """
            UPDATE access_keys
            SET is_used = 1, assigned_to = ?, used_at = CURRENT_TIMESTAMP
            WHERE id = ? AND is_used = 0
            """,
            (user_name, row["id"]),
        )

        if cur.rowcount != 1:
            conn.rollback()
            return jsonify({
                "success": False,
                "message": "Key lock nahi ho saki, dobara try karein."
            }), 409

        locked_until = time.time() + LOCK_DURATION_SECONDS
        cur.execute(
            """
            INSERT INTO browser_locks (
                device_token, locked_until, has_generated_once, ad_verified_for_next, ad_started_at, last_name, updated_at
            )
            VALUES (?, ?, 1, 0, 0, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(device_token) DO UPDATE SET
                locked_until = excluded.locked_until,
                has_generated_once = 1,
                ad_verified_for_next = 0,
                ad_started_at = 0,
                last_name = excluded.last_name,
                updated_at = CURRENT_TIMESTAMP
            """,
            (token, locked_until, user_name),
        )

        record_user_login(conn, user_name)
        conn.commit()
        counts = fetch_counts(conn)
    except Exception as exc:
        conn.rollback()
        return jsonify({
            "success": False,
            "message": f"Database error: {exc}"
        }), 500
    finally:
        conn.close()

    resp = make_response(jsonify({
        "success": True,
        "key": row["key_code"],
        "assigned_to": user_name,
        "locked_24h": True,
        "remaining_seconds": LOCK_DURATION_SECONDS,
        "stats": {
            "available": counts["available"],
        },
    }))
    resp.set_cookie(
        DEVICE_COOKIE_NAME,
        token,
        max_age=60 * 60 * 24 * 365,
        httponly=True,
        samesite="Lax",
    )
    return resp


@app.route("/api/admin/login", methods=["POST"])
def admin_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    user_ok = hashlib.sha256(username.encode()).hexdigest() == hashlib.sha256(ADMIN_USERNAME.encode()).hexdigest()
    pass_ok = hashlib.sha256(password.encode()).hexdigest() == hashlib.sha256(ADMIN_PASSWORD.encode()).hexdigest()

    if user_ok and pass_ok:
        session["is_admin"] = True
        session["admin_user"] = ADMIN_USERNAME
        return jsonify({"success": True, "message": "Admin login successful."})

    return jsonify({"success": False, "message": "Invalid username ya password."}), 401


@app.route("/api/admin/logout", methods=["POST"])
def admin_logout():
    session.clear()
    return jsonify({"success": True, "message": "Logged out."})


@app.route("/api/admin/ad-link", methods=["POST"])
@admin_required
def admin_save_ad_link():
    init_db_and_load_keys(reset=False)
    data = request.get_json(silent=True) or {}
    ad_link = (data.get("ad_link") or "").strip()

    if not ad_link or not is_valid_http_url(ad_link):
        return jsonify({
            "success": False,
            "message": "Valid http:// ya https:// link dalein."
        }), 400

    conn = get_db()
    try:
        set_ad_link(conn, ad_link)
        conn.commit()
    finally:
        conn.close()

    return jsonify({"success": True, "ad_link": ad_link, "message": "Ad link update ho gaya!"})


@app.route("/api/admin/reset-locks", methods=["POST"])
@admin_required
def admin_reset_locks():
    conn = get_db()
    try:
        conn.execute("DELETE FROM browser_locks")
        conn.commit()
    finally:
        conn.close()
    return jsonify({"success": True, "message": "Saare locks reset kar diye gaye hain."})


@app.route("/api/admin/dashboard", methods=["GET"])
@admin_required
def admin_dashboard():
    init_db_and_load_keys(reset=False)
    conn = get_db()
    try:
        cur = conn.cursor()
        counts = fetch_counts(conn)
        ad_link = get_ad_link(conn)
        now = time.time()
        active_locks = cur.execute(
            "SELECT COUNT(*) FROM browser_locks WHERE locked_until > ?",
            (now,),
        ).fetchone()[0]

        logged_users = cur.execute(
            """
            SELECT id, user_name, login_count, first_login_at, last_login_at
            FROM user_logins
            ORDER BY last_login_at DESC, id DESC
            """
        ).fetchall()

        assigned_keys = cur.execute(
            """
            SELECT id, key_code, assigned_to, used_at
            FROM access_keys
            WHERE is_used = 1
            ORDER BY used_at DESC, id DESC
            LIMIT 200
            """
        ).fetchall()
    finally:
        conn.close()

    return jsonify({
        "success": True,
        "stats": counts,
        "active_locks": active_locks,
        "ad_link": ad_link,
        "logged_users": [dict(r) for r in logged_users],
        "assigned_keys": [dict(r) for r in assigned_keys],
    })


if __name__ == "__main__":
    init_db_and_load_keys(reset=False)
    app.run(debug=True, port=5000)