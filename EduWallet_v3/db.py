"""Database layer: schema, connection helpers, time helpers, seed data.
Schema v3 adds multi-school support, external depositor phones, and superadmin.
"""
import os, sqlite3, shutil
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from flask import g
from werkzeug.security import generate_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("EDUWALLET_DB", os.path.join(APP_DIR, "eduwallet.db"))
SCHEMA_VERSION = 3
KIGALI = timezone(timedelta(hours=2))  # Rwanda (CAT) has no daylight saving


def now():
    """Local Rwanda time as 'YYYY-MM-DD HH:MM:SS' (sortable, SQLite date() friendly)."""
    return datetime.now(KIGALI).strftime("%Y-%m-%d %H:%M:%S")


def connect(path=None):
    conn = sqlite3.connect(path or DB_PATH, isolation_level=None)  # autocommit; we manage tx explicitly
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = DELETE")
    return conn


def db():
    if "db" not in g:
        g.db = connect()
    return g.db


def close_db(error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


@contextmanager
def tx(conn):
    """Atomic block: BEGIN IMMEDIATE ... COMMIT, ROLLBACK on any exception."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


SCHEMA = """
CREATE TABLE IF NOT EXISTS schools (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  code TEXT NOT NULL UNIQUE,
  district TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_schools_code ON schools(code);
CREATE INDEX IF NOT EXISTS idx_schools_name ON schools(name);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  full_name TEXT NOT NULL,
  username TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('superadmin','admin','parent','student','patron')),
  school_id INTEGER REFERENCES schools(id),
  email TEXT, email_verified INTEGER NOT NULL DEFAULT 0,
  phone TEXT, phone_verified INTEGER NOT NULL DEFAULT 0,
  network TEXT CHECK(network IN ('MTN','AIRTEL') OR network IS NULL),
  two_factor INTEGER NOT NULL DEFAULT 0,
  must_change_password INTEGER NOT NULL DEFAULT 1,
  active INTEGER NOT NULL DEFAULT 1,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  last_login_at TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(username, school_id)
);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_phone ON users(phone);
CREATE INDEX IF NOT EXISTS idx_users_school ON users(school_id);
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

CREATE TABLE IF NOT EXISTS students (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  student_code TEXT NOT NULL,
  parent_id INTEGER REFERENCES users(id),
  external_phones TEXT DEFAULT '',
  UNIQUE(student_code)
);
CREATE INDEX IF NOT EXISTS idx_students_parent ON students(parent_id);

CREATE TABLE IF NOT EXISTS wallets (
  user_id INTEGER PRIMARY KEY REFERENCES students(user_id) ON DELETE CASCADE,
  balance INTEGER NOT NULL DEFAULT 0 CHECK(balance >= 0)
);

CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  wallet_user_id INTEGER NOT NULL REFERENCES students(user_id),
  actor_user_id INTEGER NOT NULL REFERENCES users(id),
  kind TEXT NOT NULL CHECK(kind IN ('deposit','withdrawal')),
  gross_amount INTEGER NOT NULL CHECK(gross_amount > 0),
  fee_amount INTEGER NOT NULL DEFAULT 0 CHECK(fee_amount >= 0),
  net_amount INTEGER NOT NULL CHECK(net_amount > 0),
  fee_percent REAL NOT NULL DEFAULT 0,
  status TEXT NOT NULL CHECK(status IN ('completed','pending','rejected')),
  provider TEXT CHECK(provider IN ('MTN','AIRTEL') OR provider IS NULL),
  payer_phone TEXT, provider_ref TEXT,
  note TEXT,
  is_external INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  completed_at TEXT,
  reviewed_by INTEGER REFERENCES users(id),
  reviewed_at TEXT,
  parent_seen_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_tx_wallet ON transactions(wallet_user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_tx_status ON transactions(status);
CREATE INDEX IF NOT EXISTS idx_tx_completed ON transactions(completed_at);

CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL,
  tx_id INTEGER REFERENCES transactions(id),
  created_at TEXT NOT NULL, seen_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, seen_at);

CREATE TABLE IF NOT EXISTS otp_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL, channel TEXT NOT NULL, destination TEXT NOT NULL,
  code_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0, used_at TEXT, created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_otp_user ON otp_codes(user_id, purpose);

CREATE TABLE IF NOT EXISTS contact_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, email TEXT NOT NULL, message TEXT NOT NULL,
  created_at TEXT NOT NULL, handled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id), action TEXT NOT NULL, detail TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS sms_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  phone TEXT NOT NULL,
  body TEXT NOT NULL,
  purpose TEXT,
  related_user_id INTEGER,
  created_at TEXT NOT NULL,
  delivered INTEGER NOT NULL DEFAULT 0
);
"""


def get_setting(conn, key, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn, key, value):
    conn.execute(
        "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def audit(conn, user_id, action, detail=""):
    conn.execute(
        "INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)",
        (user_id, action, detail[:500], now()),
    )


def init_db():
    # An old prototype database is kept as a backup and replaced when schema version differs.
    if os.path.exists(DB_PATH):
        probe = sqlite3.connect(DB_PATH)
        try:
            version = probe.execute("PRAGMA user_version").fetchone()[0]
        except Exception:
            version = 0
        probe.close()
        if version != SCHEMA_VERSION:
            bak = DB_PATH + f".old-{datetime.now().strftime('%Y%m%d%H%M%S')}.bak"
            shutil.move(DB_PATH, bak)
    conn = connect()
    conn.executescript(SCHEMA)
    conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    if conn.execute("SELECT 1 FROM settings WHERE key='fee_percent'").fetchone() is None:
        set_setting(conn, "fee_percent", "5")
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        # Demo school
        cur = conn.execute(
            "INSERT INTO schools(name,code,district,created_at) VALUES(?,?,?,?)",
            ("EduWallet School", "EWS", "Kigali", now()),
        )
        school_id = cur.lastrowid
        # Super admin (platform owner) — no school_id
        conn.execute(
            """INSERT INTO users(full_name,username,password_hash,role,school_id,must_change_password,created_at)
               VALUES(?,?,?,?,NULL,0,?)""",
            ("EduWallet Founder", "superadmin", generate_password_hash("keza123"), "superadmin", now()),
        )
        # School admin + patron for the demo school
        for name, username, pwd, role in [
            ("School Administrator", "admin", "admin123", "admin"),
            ("School Patron", "patron", "patron123", "patron"),
        ]:
            conn.execute(
                """INSERT INTO users(full_name,username,password_hash,role,school_id,must_change_password,created_at)
                   VALUES(?,?,?,?,?,0,?)""",
                (name, username, generate_password_hash(pwd), role, school_id, now()),
            )
    conn.close()
