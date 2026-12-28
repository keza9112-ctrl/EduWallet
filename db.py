"""Database layer: Postgres (Supabase / Neon) in production, SQLite fallback for local development.
EduWallet v4 — multi-school, external depositors, superadmin.
"""
import os, re, shutil
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from flask import g
from werkzeug.security import generate_password_hash

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get("DATABASE_URL") or os.environ.get("EDUWALLET_DATABASE_URL")
DB_PATH = os.environ.get("EDUWALLET_DB", os.path.join(APP_DIR, "eduwallet.db"))
SCHEMA_VERSION = 3
KIGALI = timezone(timedelta(hours=2))
USE_PG = bool(DATABASE_URL)

# In the Cloudflare container the disk is wiped on restart, so refuse to start without Postgres.
if os.environ.get("EDUWALLET_REQUIRE_PG") == "1" and not USE_PG:
    raise RuntimeError("DATABASE_URL is not set. Add your Supabase/Postgres connection string as the DATABASE_URL secret.")

if USE_PG:
    import psycopg
    from psycopg.rows import dict_row
else:
    import sqlite3


def now():
    """Local Rwanda time as 'YYYY-MM-DD HH:MM:SS'."""
    return datetime.now(KIGALI).strftime("%Y-%m-%d %H:%M:%S")


def _convert_placeholders(sql):
    """Convert SQLite-style ? placeholders to psycopg %s.
    Also escape literal % (e.g. LIKE 'backup%') so psycopg does not treat them as placeholders.
    """
    if not USE_PG:
        return sql
    # Escape existing % first, then convert ?
    sql = sql.replace("%", "%%")
    return sql.replace("?", "%s")


class CompatConnection:
    """Thin wrapper so existing code using conn.execute(...).fetchone() keeps working."""

    def __init__(self, raw):
        self._raw = raw

    def execute(self, sql, params=None):
        sql = _convert_placeholders(sql)
        if USE_PG:
            sql_stripped = sql.strip().upper()
            # Only tables with a serial "id" primary key support RETURNING id
            tables_with_id = (
                "INTO SCHOOLS", "INTO USERS", "INTO TRANSACTIONS",
                "INTO NOTIFICATIONS", "INTO OTP_CODES", "INTO AUDIT_LOG",
                "INTO CONTACT_MESSAGES", "INTO SMS_LOG",
            )
            if (
                sql_stripped.startswith("INSERT")
                and "RETURNING" not in sql_stripped
                and any(t in sql_stripped for t in tables_with_id)
            ):
                sql = sql.rstrip().rstrip(";") + " RETURNING id"
            cur = self._raw.execute(sql, params or ())
            return CompatCursor(cur, self, sql)
        else:
            cur = self._raw.execute(sql, params or ())
            return CompatCursor(cur, self, sql)

    def executescript(self, script):
        if USE_PG:
            # Run statements one by one
            for stmt in filter(None, (s.strip() for s in script.split(";"))):
                if stmt:
                    self._raw.execute(stmt)
        else:
            self._raw.executescript(script)

    def close(self):
        self._raw.close()

    def __getattr__(self, name):
        return getattr(self._raw, name)


class CompatCursor:
    def __init__(self, cur, conn, sql=None):
        self._cur = cur
        self._conn = conn
        self.lastrowid = None
        if not USE_PG and hasattr(cur, "lastrowid"):
            self.lastrowid = cur.lastrowid
        elif USE_PG and sql and "RETURNING" in (sql or "").upper():
            try:
                row = cur.fetchone()
                if row:
                    self.lastrowid = row["id"] if isinstance(row, dict) else row[0]
            except Exception:
                pass

    def fetchone(self):
        row = self._cur.fetchone()
        if row is None:
            return None
        if USE_PG:
            return row  # already dict_row
        return row

    def fetchall(self):
        return self._cur.fetchall()

    def __iter__(self):
        return iter(self._cur)

    def __getattr__(self, name):
        # e.g. .description, .rowcount - delegate to the real cursor
        return getattr(self._cur, name)


def connect(path=None):
    if USE_PG:
        # Clean connection string for compatibility
        url = DATABASE_URL
        # Remove channel_binding if present (can cause issues with some clients)
        if "channel_binding=" in url:
            import re
            url = re.sub(r'[&?]channel_binding=[^&]*', '', url)
            url = url.replace('?&', '?').rstrip('?&')
        conn = psycopg.connect(url, row_factory=dict_row, autocommit=True)
        return CompatConnection(conn)
    else:
        conn = sqlite3.connect(path or DB_PATH, isolation_level=None)
        conn.create_function('LEFT', 2, lambda v, n: (v or '')[:n])  # Postgres LEFT() for local SQLite
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = DELETE")
        return CompatConnection(conn)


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
    """Atomic block."""
    if USE_PG:
        # psycopg autocommit=True, so we use a transaction block
        with conn._raw.transaction():
            yield conn
    else:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            conn.execute("ROLLBACK")
            raise


# ---------------- Postgres schema ----------------
PG_SCHEMA = """
CREATE TABLE IF NOT EXISTS schools (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  code TEXT NOT NULL UNIQUE,
  district TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  allow_superadmin_assist INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_schools_code ON schools(code);
CREATE INDEX IF NOT EXISTS idx_schools_name ON schools(name);

CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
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
CREATE TABLE IF NOT EXISTS student_guardians (
  student_id INTEGER NOT NULL REFERENCES students(user_id) ON DELETE CASCADE,
  parent_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  is_primary INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  PRIMARY KEY (student_id, parent_id)
);
CREATE INDEX IF NOT EXISTS idx_guardians_parent ON student_guardians(parent_id);


CREATE TABLE IF NOT EXISTS wallets (
  user_id INTEGER PRIMARY KEY REFERENCES students(user_id) ON DELETE CASCADE,
  balance INTEGER NOT NULL DEFAULT 0 CHECK(balance >= 0)
);

CREATE TABLE IF NOT EXISTS transactions (
  id SERIAL PRIMARY KEY,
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
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind TEXT,
  title TEXT NOT NULL,
  body TEXT,
  tx_id INTEGER,
  link TEXT,
  seen_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, id DESC);

CREATE TABLE IF NOT EXISTS otp_codes (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  channel TEXT,
  code_hash TEXT NOT NULL,
  destination TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used_at TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_otp_user ON otp_codes(user_id, purpose);


CREATE TABLE IF NOT EXISTS school_items (
  id SERIAL PRIMARY KEY,
  school_id INTEGER NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'other',
  description TEXT,
  price INTEGER NOT NULL CHECK(price >= 0),
  term TEXT DEFAULT 'all',
  required INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_school_items_school ON school_items(school_id);

CREATE TABLE IF NOT EXISTS school_purchases (
  id SERIAL PRIMARY KEY,
  school_id INTEGER NOT NULL REFERENCES schools(id),
  item_id INTEGER REFERENCES school_items(id),
  item_name TEXT NOT NULL,
  category TEXT,
  student_id INTEGER NOT NULL REFERENCES students(user_id),
  buyer_id INTEGER NOT NULL REFERENCES users(id),
  quantity INTEGER NOT NULL DEFAULT 1 CHECK(quantity > 0),
  unit_price INTEGER NOT NULL,
  total_amount INTEGER NOT NULL CHECK(total_amount >= 0),
  status TEXT NOT NULL DEFAULT 'completed',
  note TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_purchases_school ON school_purchases(school_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_purchases_student ON school_purchases(student_id);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id SERIAL PRIMARY KEY,
  user_id INTEGER REFERENCES users(id),
  action TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL
);


CREATE TABLE IF NOT EXISTS sms_log (
  id SERIAL PRIMARY KEY,
  phone TEXT NOT NULL,
  body TEXT,
  purpose TEXT,
  related_user_id INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL,
  delivered INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS contact_messages (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  message TEXT NOT NULL,
  handled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER NOT NULL
);
"""

# Keep original SQLite schema for local fallback
SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS schools (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  code TEXT NOT NULL UNIQUE,
  district TEXT,
  active INTEGER NOT NULL DEFAULT 1,
  allow_superadmin_assist INTEGER NOT NULL DEFAULT 0,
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
CREATE TABLE IF NOT EXISTS student_guardians (
  student_id INTEGER NOT NULL REFERENCES students(user_id) ON DELETE CASCADE,
  parent_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  is_primary INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  PRIMARY KEY (student_id, parent_id)
);
CREATE INDEX IF NOT EXISTS idx_guardians_parent ON student_guardians(parent_id);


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
  kind TEXT,
  title TEXT NOT NULL,
  body TEXT,
  tx_id INTEGER,
  link TEXT,
  seen_at TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notif_user ON notifications(user_id, id DESC);

CREATE TABLE IF NOT EXISTS otp_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,
  channel TEXT,
  code_hash TEXT NOT NULL,
  destination TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used_at TEXT,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_otp_user ON otp_codes(user_id, purpose);


CREATE TABLE IF NOT EXISTS school_items (
  id SERIAL PRIMARY KEY,
  school_id INTEGER NOT NULL REFERENCES schools(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'other',
  description TEXT,
  price INTEGER NOT NULL CHECK(price >= 0),
  term TEXT DEFAULT 'all',
  required INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_school_items_school ON school_items(school_id);

CREATE TABLE IF NOT EXISTS school_purchases (
  id SERIAL PRIMARY KEY,
  school_id INTEGER NOT NULL REFERENCES schools(id),
  item_id INTEGER REFERENCES school_items(id),
  item_name TEXT NOT NULL,
  category TEXT,
  student_id INTEGER NOT NULL REFERENCES students(user_id),
  buyer_id INTEGER NOT NULL REFERENCES users(id),
  quantity INTEGER NOT NULL DEFAULT 1 CHECK(quantity > 0),
  unit_price INTEGER NOT NULL,
  total_amount INTEGER NOT NULL CHECK(total_amount >= 0),
  status TEXT NOT NULL DEFAULT 'completed',
  note TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_purchases_school ON school_purchases(school_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_purchases_student ON school_purchases(student_id);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER REFERENCES users(id),
  action TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL
);


CREATE TABLE IF NOT EXISTS sms_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  phone TEXT NOT NULL,
  body TEXT,
  purpose TEXT,
  related_user_id INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL,
  delivered INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS contact_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  message TEXT NOT NULL,
  handled INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
"""


def get_setting(conn, key, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    if row is None:
        return default
    return row["value"] if isinstance(row, dict) else row[0]


def set_setting(conn, key, value):
    if USE_PG:
        conn.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
            (key, str(value)),
        )
    else:
        conn.execute(
            "INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )


def audit(conn, user_id, action, detail=""):
    conn.execute(
        "INSERT INTO audit_log(user_id,action,detail,created_at) VALUES(?,?,?,?)",
        (user_id, action, (detail or "")[:500], now()),
    )


def _lastrowid(conn, cur, table="users"):
    """Get last inserted id in a portable way."""
    if USE_PG:
        row = conn.execute("SELECT lastval() AS id").fetchone()
        return row["id"] if row else None
    return cur.lastrowid


def _superadmin_seed_password():
    """First superadmin password: EDUWALLET_SUPERADMIN_PASSWORD, else a random one printed once in the log."""
    pw = os.environ.get("EDUWALLET_SUPERADMIN_PASSWORD")
    if pw:
        return pw
    import logging, secrets
    pw = secrets.token_urlsafe(12)
    logging.getLogger("eduwallet").warning(
        "EDUWALLET_SUPERADMIN_PASSWORD not set - generated a one-time superadmin password: %s  (log in as 'superadmin' and change it)", pw
    )
    print(f"[EduWallet] generated superadmin password: {pw}", flush=True)
    return pw


def init_db():
    conn = connect()
    schema = PG_SCHEMA if USE_PG else SQLITE_SCHEMA
    conn.executescript(schema)

    # Light migrations for existing Neon databases
    if USE_PG:
        for stmt in [
            "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS kind TEXT",
            "ALTER TABLE contact_messages ADD COLUMN IF NOT EXISTS handled INTEGER DEFAULT 0",
            "ALTER TABLE otp_codes ADD COLUMN IF NOT EXISTS channel TEXT",
            "ALTER TABLE schools ADD COLUMN IF NOT EXISTS allow_superadmin_assist INTEGER DEFAULT 0",
            "ALTER TABLE school_items ADD COLUMN IF NOT EXISTS term TEXT DEFAULT 'all'",
            "ALTER TABLE school_items ADD COLUMN IF NOT EXISTS required INTEGER DEFAULT 0",
            "ALTER TABLE school_purchases ADD COLUMN IF NOT EXISTS marked_scholarship INTEGER DEFAULT 0",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS photo TEXT",

            "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS tx_id INTEGER",
            "ALTER TABLE notifications ADD COLUMN IF NOT EXISTS link TEXT",
        ]:
            try:
                conn.execute(stmt)
            except Exception:
                pass

    if not USE_PG:
        for stmt in ["ALTER TABLE users ADD COLUMN photo TEXT",
                     "ALTER TABLE school_purchases ADD COLUMN marked_scholarship INTEGER DEFAULT 0"]:
            try:
                conn.execute(stmt)
            except Exception:
                pass  # column already exists

    # Migrate existing students: username = student_code (lowercase)
    try:
        rows = conn.execute(
            """SELECT u.id, s.student_code FROM users u
               JOIN students s ON s.user_id = u.id
               WHERE u.role = 'student'"""
        ).fetchall()
        for r in rows:
            code = (r["student_code"] if isinstance(r, dict) else r[1]) or ""
            code = str(code).strip().lower()
            if code:
                try:
                    conn.execute("UPDATE users SET username=? WHERE id=?", (code, r["id"] if isinstance(r, dict) else r[0]))
                except Exception:
                    pass
    except Exception:
        pass

    # Seed fee setting
    if get_setting(conn, "fee_percent") is None:
        set_setting(conn, "fee_percent", "5")

    # Seed superadmin + demo school only if empty
    count_row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
    count = count_row["c"] if isinstance(count_row, dict) else count_row[0]
    if count == 0:
        # Only platform owner — no demo school. Superadmin creates schools from the dashboard.
        conn.execute(
            """INSERT INTO users(full_name,username,password_hash,role,school_id,must_change_password,created_at)
               VALUES(?,?,?,?,NULL,0,?)""",
            ("EduWallet Founder", "superadmin", generate_password_hash(_superadmin_seed_password()), "superadmin", now()),
        )
    conn.close()
