"""EduWallet - school wallet platform (Flask + SQLite)."""
import base64, csv, hmac, io, os, secrets, sqlite3, tempfile, zipfile
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, jsonify, redirect, render_template, request, send_file,
                   session, url_for, g)
from werkzeug.security import check_password_hash, generate_password_hash

import services as sv
import i18n
import cloud_storage
from db import APP_DIR, DB_PATH, USE_PG, audit, db, close_db, get_setting, init_db, now, set_setting, tx

app = Flask(__name__)


def _secret_key():
    if os.environ.get("EDUWALLET_SECRET"):
        return os.environ["EDUWALLET_SECRET"]
    if os.environ.get("EDUWALLET_REQUIRE_PG") == "1":
        # Cloud container: a generated key would be lost on every restart and log everyone out.
        raise RuntimeError("EDUWALLET_SECRET is not set. Add it as a Cloudflare secret (a long random string).")
    path = os.path.join(APP_DIR, "instance", "secret.key")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    return open(path).read().strip()


app.secret_key = _secret_key()


@app.context_processor
def inject_i18n():
    return {"_": i18n.translate, "current_lang": i18n.get_lang(), "LANGS": i18n.LANGS,
            "photo_url": photo_url, "cloud_photos": cloud_storage.cloudinary_configured()}


def photo_url(path):
    if not path:
        return None
    if str(path).startswith("http://") or str(path).startswith("https://"):
        return path
    from flask import url_for
    return url_for("static", filename=path)


@app.route("/lang/<code>")
def set_lang(code):
    if code not in i18n.LANGS:
        code = "en"
    session["lang"] = code
    resp = redirect(request.referrer or url_for("dashboard"))
    resp.set_cookie("lang", code, max_age=365 * 24 * 3600)
    return resp

app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=os.environ.get("EDUWALLET_HTTPS") == "1",
                  PERMANENT_SESSION_LIFETIME=timedelta(hours=8), MAX_CONTENT_LENGTH=5 * 1024 * 1024)
app.teardown_appcontext(close_db)

PUBLIC_ENDPOINTS = {"landing", "mission", "contact", "login", "login_otp", "forgot_password", "password_reset", "static"}
ONBOARDING_ENDPOINTS = {"change_password", "verify_contact", "logout", "static", "api_unseen", "api_seen"}
REQUIRE_CONTACT_VERIFY = os.environ.get("EDUWALLET_REQUIRE_CONTACT_VERIFY", "1") == "1"
MAX_FAILED, LOCK_MINUTES = 5, 10


# ------------------------------------------------------------------ helpers
def current_user():
    if "_user" not in g:
        g._user = None
        uid = session.get("user_id")
        # Superadmin assisting a school admin
        if session.get("assist_uid") and session.get("real_superadmin_id"):
            uid = session.get("assist_uid")
        if uid:
            _row = db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
            g._user = dict(_row) if _row is not None else None
    return g._user


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(24)
    return session["_csrf"]


def channel_for(user):
    """Parents verify a phone number (SMS OTP); everyone else verifies an e-mail address."""
    return ("sms", user["phone"], bool(user["phone_verified"])) if user["role"] == "parent" else ("email", user["email"], bool(user["email_verified"]))


def needs_contact_verification(user):
    return REQUIRE_CONTACT_VERIFY and user["role"] in ("student", "parent") and not channel_for(user)[2]


@app.context_processor
def inject():
    user = current_user()
    unread = 0
    if user:
        row = db().execute("SELECT COUNT(*) AS c FROM notifications WHERE user_id=? AND seen_at IS NULL", (user["id"],)).fetchone()
        unread = row["c"] if row else 0
    return {"now_year": now()[:4], "current_user": user, "money": sv.money, "csrf_token": csrf_token, "unread_count": unread,
            "app_shell": bool(user) and request.endpoint not in PUBLIC_ENDPOINTS,
            "fee_pct": sv.fee_percent(db()) if user else None, "mask_phone": sv.mask_phone, "mask_email": sv.mask_email,
            "assist_school_name": session.get("assist_school_name"),
            "is_assisting": bool(session.get("assist_uid") and session.get("real_superadmin_id"))}


@app.template_filter("dt")
def fmt_dt(s):
    try:
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").strftime("%d %b %Y, %H:%M")
    except (TypeError, ValueError):
        return s or "-"


@app.template_filter("pct")
def fmt_pct(v):
    v = float(v)
    return f"{v:g}"


@app.before_request
def guard():
    if request.method == "POST":
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token") or ""
        if not session.get("_csrf") or not hmac.compare_digest(sent, session.get("_csrf", "")):
            abort(400)
    user = current_user()
    if user and request.endpoint not in ONBOARDING_ENDPOINTS:
        if user["must_change_password"]:
            return redirect(url_for("change_password"))
        if needs_contact_verification(user):
            return redirect(url_for("verify_contact"))


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(fn):
    @wraps(fn)
    def wrapped(*a, **k):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*a, **k)
    return wrapped


def roles_required(*roles):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapped(*a, **k):
            if current_user()["role"] not in roles:
                abort(403)
            return fn(*a, **k)
        return wrapped
    return deco


def ok(title, body=""):
    flash(f"{title}||{body}", "success")


def children_of(conn, parent_id):
    return conn.execute(
        """SELECT DISTINCT u.id, u.full_name, u.photo, s.student_code, w.balance
           FROM students s
           JOIN users u ON u.id=s.user_id
           JOIN wallets w ON w.user_id=u.id
           WHERE u.active=1 AND (
             s.parent_id=?
             OR EXISTS (SELECT 1 FROM student_guardians g WHERE g.student_id=s.user_id AND g.parent_id=?)
           )
           ORDER BY u.full_name""",
        (parent_id, parent_id),
    ).fetchall()



TX_SELECT = """SELECT t.*, u.full_name student_name, a.full_name actor_name FROM transactions t
               JOIN users u ON u.id=t.wallet_user_id JOIN users a ON a.id=t.actor_user_id"""


# ------------------------------------------------------------------ public pages

@app.route("/robots.txt")
def robots_txt():
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /admin\n"
        "Disallow: /account\n"
        "Disallow: /superadmin\n"
        "Disallow: /cron\n"
        "Sitemap: " + request.url_root.rstrip("/") + "/sitemap.xml\n"
    )
    return app.response_class(body, mimetype="text/plain")


@app.route("/sitemap.xml")
def sitemap_xml():
    base = request.url_root.rstrip("/")
    # Public pages only
    paths = ["/", "/mission", "/contact", "/login"]
    urls = []
    for p in paths:
        urls.append(
            f"  <url><loc>{base}{p}</loc><changefreq>weekly</changefreq><priority>"
            f"{'1.0' if p == '/' else '0.6'}</priority></url>"
        )
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "\n".join(urls)
        + "\n</urlset>\n"
    )
    return app.response_class(xml, mimetype="application/xml")


@app.route("/health")
def health():
    status = {"ok": True, "database": False, "sms": False, "smtp": False, "time": now()}
    try:
        db().execute("SELECT 1").fetchone()
        status["database"] = True
    except Exception as e:
        status["ok"] = False
        status["database_error"] = str(e)[:200]
    status["sms"] = (os.environ.get("EDUWALLET_SMS_PROVIDER") or "console") != "console"
    status["smtp"] = bool(os.environ.get("EDUWALLET_SMTP_HOST"))
    return jsonify(status), (200 if status["ok"] else 503)


@app.route("/")
def landing():
    return render_template("landing.html")


@app.route("/mission")
def mission():
    return render_template("mission.html")


@app.route("/contact", methods=["GET", "POST"])
def contact():
    if request.method == "POST":
        name, email, msg = (request.form.get(k, "").strip() for k in ("name", "email", "message"))
        if request.form.get("website"):  # honeypot: bots fill hidden fields
            return redirect(url_for("contact"))
        if len(name) < 2 or not sv.EMAIL_RE.match(email) or len(msg) < 10:
            flash("Please enter your name, a valid e-mail address and a message of at least 10 characters.", "error")
        else:
            db().execute("INSERT INTO contact_messages(name,email,message,created_at) VALUES(?,?,?,?)", (name[:100], email[:150], msg[:2000], now()))
            ok("Message sent", "Thank you! The EduWallet team will reply by e-mail.")
            return redirect(url_for("contact"))
    return render_template("contact.html")


# ------------------------------------------------------------------ authentication
def complete_login(user):
    conn = db()
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    conn.execute("UPDATE users SET last_login_at=?, failed_attempts=0, locked_until=NULL WHERE id=?", (now(), user["id"]))
    audit(conn, user["id"], "login")
    return redirect(url_for("dashboard"))


@app.route("/api/schools")
def api_schools():
    """School search for the login screen (point 18)."""
    q = (request.args.get("q") or "").strip()
    conn = db()
    if q:
        rows = conn.execute(
            """SELECT id, name, code, district FROM schools WHERE active=1
               AND (name LIKE ? OR code LIKE ? OR COALESCE(district,'') LIKE ?)
               ORDER BY name LIMIT 20""",
            (f"%{q}%", f"%{q}%", f"%{q}%"),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, name, code, district FROM schools WHERE active=1 ORDER BY name LIMIT 30"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))
    conn = db()
    schools = conn.execute(
        "SELECT id, name, code, district FROM schools WHERE active=1 ORDER BY name"
    ).fetchall()
    if request.method == "POST":
        raw_username = (request.form.get("username") or "").strip()
        username = sv.norm_username(raw_username)
        # Student codes like STU-0001 — keep as lowercase code for login
        code_login = raw_username.upper().replace(" ", "")
        if code_login.startswith("STU-") or code_login.startswith("PR-") or code_login.startswith("PRR-"):
            username = code_login.lower()
        password = request.form.get("password", "")
        school_id = request.form.get("school_id", type=int)
        # Superadmin has no school — allow login without school selection
        if school_id:
            user = conn.execute(
                "SELECT * FROM users WHERE username=? AND school_id=?", (username, school_id)
            ).fetchone()
            # Also allow login by student_code for students
            if not user and code_login:
                user = conn.execute(
                    """SELECT u.* FROM users u
                       JOIN students s ON s.user_id = u.id
                       WHERE u.school_id=? AND u.role='student'
                         AND upper(replace(s.student_code, ' ', '')) = ?""",
                    (school_id, code_login),
                ).fetchone()
        else:
            # Try superadmin first (school_id IS NULL)
            user = conn.execute(
                "SELECT * FROM users WHERE username=? AND school_id IS NULL AND role='superadmin'",
                (username,),
            ).fetchone()
            if not user and len(schools) == 1:
                user = conn.execute(
                    "SELECT * FROM users WHERE username=? AND school_id=?",
                    (username, schools[0]["id"]),
                ).fetchone()
        if user and user["locked_until"] and user["locked_until"] > now():
            flash(f"Too many failed attempts. Try again after {user['locked_until'][11:16]}.", "error")
        elif user and user["active"] and check_password_hash(user["password_hash"], password):
            channel, dest, verified = channel_for(user)
            if user["two_factor"] and verified:
                sent, msg, dev = sv.send_otp(conn, user, "login", channel, dest)
                if not sent:
                    flash(msg, "error")
                    return render_template("login.html", schools=schools)
                session.clear()
                session["pre2fa"], session["pre2fa_at"] = user["id"], now()
                flash(msg, "info")
                if dev:
                    flash(dev, "devcode")
                return redirect(url_for("login_otp"))
            return complete_login(user)
        else:
            if user:
                fails = user["failed_attempts"] + 1
                lock = (
                    (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") + timedelta(minutes=LOCK_MINUTES)).strftime("%Y-%m-%d %H:%M:%S")
                    if fails >= MAX_FAILED else None
                )
                conn.execute(
                    "UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                    (0 if lock else fails, lock, user["id"]),
                )
            flash("Invalid school, username or password.", "error")
    return render_template("login.html", schools=schools)


@app.route("/login/otp", methods=["GET", "POST"])
def login_otp():
    uid = session.get("pre2fa")
    if not uid or session.get("pre2fa_at", "") < (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S"):
        session.pop("pre2fa", None)
        return redirect(url_for("login"))
    conn = db()
    user = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
    if not user:
        return redirect(url_for("login"))
    channel, dest, _ = channel_for(user)
    if request.method == "POST":
        if request.form.get("action") == "resend":
            sent, msg, dev = sv.send_otp(conn, user, "login", channel, dest)
            flash(msg, "info" if sent else "error")
            if dev:
                flash(dev, "devcode")
        else:
            good, msg, _d = sv.verify_otp(conn, uid, "login", request.form.get("code"))
            if good:
                return complete_login(user)
            flash(msg, "error")
    return render_template("otp.html", destination=sv.mask_phone(dest) if channel == "sms" else sv.mask_email(dest), channel=channel)



@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Request a password-reset code by email (or phone for parents)."""
    if current_user():
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        username = sv.norm_username(request.form.get("username", ""))
        school_id = request.form.get("school_id", type=int)
        conn = db()
        if school_id:
            user = conn.execute(
                "SELECT * FROM users WHERE username=? AND school_id=? AND active=1",
                (username, school_id),
            ).fetchone()
        else:
            user = conn.execute(
                "SELECT * FROM users WHERE username=? AND school_id IS NULL AND role='superadmin' AND active=1",
                (username,),
            ).fetchone()
        if not user:
            # Don't reveal whether the account exists
            flash("If that account exists, a reset code has been sent.", "info")
            return redirect(url_for("forgot_password"))

        # Prefer email, fall back to phone for parents
        channel, dest = None, None
        if user["email"]:
            channel, dest = "email", user["email"]
        elif user["role"] == "parent" and user["phone"]:
            channel, dest = "sms", user["phone"]

        if not channel:
            flash("This account has no email or phone on file. Contact your school admin.", "error")
            return redirect(url_for("forgot_password"))

        sent, msg, dev = sv.send_otp(conn, user, "reset", channel, dest)
        flash(msg, "info" if sent else "error")
        if dev:
            flash(f"DEV code: {dev}", "devcode")
        if sent:
            session["reset_uid"] = user["id"]
            session["reset_started"] = now()
            return redirect(url_for("password_reset"))
    conn = db()
    schools = conn.execute(
        "SELECT id, name, code, district FROM schools WHERE active=1 ORDER BY name"
    ).fetchall()
    return render_template("forgot_password.html", schools=schools)


@app.route("/reset-password", methods=["GET", "POST"])
def password_reset():
    """Enter the OTP code and choose a new password."""
    uid = session.get("reset_uid")
    started = session.get("reset_started")
    if not uid or not started:
        flash("Start the password reset from the login page.", "error")
        return redirect(url_for("forgot_password"))
    # Expire the reset session after 15 minutes
    if started < (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S"):
        session.pop("reset_uid", None)
        session.pop("reset_started", None)
        flash("The reset session expired. Please request a new code.", "error")
        return redirect(url_for("forgot_password"))

    conn = db()
    user = conn.execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()
    if not user:
        session.pop("reset_uid", None)
        return redirect(url_for("forgot_password"))

    channel, dest, _ = channel_for(user)
    # Prefer the channel we actually have contact info for
    if user["email"]:
        channel, dest = "email", user["email"]
    elif user["role"] == "parent" and user["phone"]:
        channel, dest = "sms", user["phone"]

    if request.method == "POST":
        action = request.form.get("action")
        if action == "resend":
            sent, msg, dev = sv.send_otp(conn, user, "reset", channel, dest)
            flash(msg, "info" if sent else "error")
            if dev:
                flash(f"DEV code: {dev}", "devcode")
        else:
            code = request.form.get("code", "")
            new = request.form.get("new_password", "")
            confirm = request.form.get("confirm_password", "")
            good, msg, _d = sv.verify_otp(conn, uid, "reset", code)
            if not good:
                flash(msg, "error")
            elif new != confirm:
                flash("The new passwords do not match.", "error")
            else:
                err = sv.validate_new_password(new, user["full_name"])
                if err:
                    flash(err, "error")
                else:
                    conn.execute(
                        "UPDATE users SET password_hash=?, must_change_password=0, failed_attempts=0, locked_until=NULL WHERE id=?",
                        (generate_password_hash(new), uid),
                    )
                    audit(conn, uid, "password_reset_self")
                    session.pop("reset_uid", None)
                    session.pop("reset_started", None)
                    ok("Password updated", "You can now log in with your new password.")
                    return redirect(url_for("login"))

    return render_template(
        "reset_password.html",
        destination=sv.mask_phone(dest) if channel == "sms" else sv.mask_email(dest),
        channel=channel,
    )


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("landing"))


# ------------------------------------------------------------------ account security
@app.route("/account/password", methods=["GET", "POST"])
@login_required
def change_password():
    user = current_user()
    if request.method == "POST":
        old, new, confirm = (request.form.get(k, "") for k in ("old_password", "new_password", "confirm_password"))
        err = None
        if not check_password_hash(user["password_hash"], old):
            err = "Your current password is not correct."
        elif new != confirm:
            err = "The new passwords do not match."
        else:
            err = sv.validate_new_password(new, user["full_name"], old)
        if err:
            flash(err, "error")
        else:
            db().execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE id=?", (generate_password_hash(new), user["id"]))
            audit(db(), user["id"], "password_changed")
            ok("Password changed", "Your new password is active.")
            return redirect(url_for("dashboard"))
    return render_template("change_password.html", forced=bool(user["must_change_password"]))


def _security(onboarding):
    user, conn = current_user(), db()
    channel, dest, verified = channel_for(user)
    if request.method == "POST":
        action, back = request.form.get("action"), url_for("verify_contact" if onboarding else "security")
        if action == "update_contact":
            val = request.form.get("contact", "").strip()
            if channel == "sms":
                phone = sv.normalize_phone(val)
                if not phone:
                    flash("Enter a valid MTN or Airtel Rwanda number, for example 0788123456.", "error")
                    return redirect(back)
                if conn.execute("SELECT 1 FROM users WHERE role='parent' AND phone=? AND id<>?", (phone, user["id"])).fetchone():
                    flash("That number is already used by another parent account.", "error")
                    return redirect(back)
                if phone != user["phone"]:
                    conn.execute("UPDATE users SET phone=?, network=?, phone_verified=0, two_factor=0 WHERE id=?", (phone, sv.detect_network(phone), user["id"]))
            else:
                val = val.lower()
                if not sv.EMAIL_RE.match(val):
                    flash("Enter a valid e-mail address.", "error")
                    return redirect(back)
                if val != user["email"]:
                    conn.execute("UPDATE users SET email=?, email_verified=0, two_factor=0 WHERE id=?", (val, user["id"]))
            flash("Contact saved. Now verify it with the code we send you.", "info")
        elif action == "send_code":
            if not dest:
                flash("Add your contact details first.", "error")
            else:
                sent, msg, dev = sv.send_otp(conn, user, "verify_contact", channel, dest)
                flash(msg, "info" if sent else "error")
                if dev:
                    flash(dev, "devcode")
        elif action == "confirm_code":
            good, msg, destination = sv.verify_otp(conn, user["id"], "verify_contact", request.form.get("code"))
            if not good:
                flash(msg, "error")
            elif destination != dest:
                flash("Your contact changed after the code was sent. Request a new code.", "error")
            else:
                if channel == "sms":
                    conn.execute("UPDATE users SET phone_verified=1 WHERE id=?", (user["id"],))
                else:
                    conn.execute("UPDATE users SET email_verified=1 WHERE id=?", (user["id"],))
                audit(conn, user["id"], "contact_verified", channel)
                ok("Verified", "Your " + ("phone number" if channel == "sms" else "e-mail address") + " is now verified.")
                return redirect(url_for("dashboard") if onboarding else back)
        elif action in ("enable_2fa", "disable_2fa"):
            if not check_password_hash(user["password_hash"], request.form.get("password", "")):
                flash("Your password is not correct.", "error")
            elif action == "enable_2fa" and not verified:
                flash("Verify your contact first.", "error")
            else:
                conn.execute("UPDATE users SET two_factor=? WHERE id=?", (1 if action == "enable_2fa" else 0, user["id"]))
                audit(conn, user["id"], action)
                ok("Two-step login " + ("enabled" if action == "enable_2fa" else "disabled"),
                   "From now on you will sign in with your password and a one-time code." if action == "enable_2fa" else "You will sign in with your password only.")
        return redirect(back)
    return render_template("security.html", onboarding=onboarding, channel=channel, dest=dest, verified=verified)


@app.route("/account/security", methods=["GET", "POST"])
@login_required
def security():
    return _security(False)


@app.route("/account/verify", methods=["GET", "POST"])
@login_required
def verify_contact():
    return _security(True)


# ------------------------------------------------------------------ notifications (pop-ups)
def _mark_seen(conn, user, notif_id):
    n = conn.execute("SELECT * FROM notifications WHERE id=? AND user_id=? AND seen_at IS NULL", (notif_id, user["id"])).fetchone()
    if not n:
        return
    conn.execute("UPDATE notifications SET seen_at=? WHERE id=?", (now(), n["id"]))
    # Parent saw the withdrawal request -> the student must see that too.
    if n["kind"] == "withdrawal_request" and n["tx_id"]:
        t = conn.execute("SELECT * FROM transactions WHERE id=? AND parent_seen_at IS NULL", (n["tx_id"],)).fetchone()
        if t:
            conn.execute("UPDATE transactions SET parent_seen_at=? WHERE id=?", (now(), t["id"]))
            sv.notify(conn, t["wallet_user_id"], "parent_seen", "Your parent has seen your request",
                      f"{user['full_name']} has seen your withdrawal request of {sv.money(t['gross_amount'])}.", t["id"])


@app.route("/api/notifications/unseen")
@login_required
def api_unseen():
    rows = db().execute("SELECT id,kind,title,body,created_at FROM notifications WHERE user_id=? AND seen_at IS NULL ORDER BY id LIMIT 10",
                        (current_user()["id"],)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/notifications/<int:nid>/seen", methods=["POST"])
@login_required
def api_seen(nid):
    _mark_seen(db(), current_user(), nid)
    return jsonify(ok=True)


@app.route("/notifications", methods=["GET", "POST"])
@login_required
def notifications():
    conn, user = db(), current_user()
    if request.method == "POST":
        for r in conn.execute("SELECT id FROM notifications WHERE user_id=? AND seen_at IS NULL", (user["id"],)).fetchall():
            _mark_seen(conn, user, r["id"])
        return redirect(url_for("notifications"))
    rows = conn.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 100", (user["id"],)).fetchall()
    return render_template("notifications.html", rows=rows)


# ------------------------------------------------------------------ dashboards
@app.route("/dashboard")
@login_required
def dashboard():
    user, conn = current_user(), db()
    role = user["role"]
    if role == "superadmin":
        return redirect(url_for("superadmin_dashboard"))
    if role == "admin":
        try:
            stats = sv.admin_stats(conn)
        except Exception:
            app.logger.exception("admin_stats failed")
            stats = {
                "students": 0, "parents": 0, "users": 0, "float": 0, "pending": 0,
                "fees_total": 0, "fees_month": 0, "fees_week": 0, "dep_today": 0, "dep_week": 0,
                "wd_week": 0, "never_logged_in": 0, "unread_messages": 0, "last_backup": None,
                "insights": [("warn", "Some statistics could not be loaded.")], "providers": [],
            }
        try:
            recent = conn.execute(TX_SELECT + " ORDER BY t.id DESC LIMIT 8").fetchall()
        except Exception:
            recent = []
        try:
            series = sv.daily_series(conn, 14)
        except Exception:
            series = {"labels": [], "deposits": [], "withdrawals": [], "fees": []}
        return render_template("admin_dashboard.html", s=stats, recent=recent, series=series,
                               fee=sv.fee_percent(conn))
    if role == "parent":
        kids = children_of(conn, user["id"])
        sel = request.args.get("student", type=int)
        student = next((k for k in kids if k["id"] == sel), kids[0] if kids else None)
        txs = conn.execute(TX_SELECT + " WHERE t.wallet_user_id=? ORDER BY t.id DESC LIMIT 8", (student["id"],)).fetchall() if student else []
        return render_template("parent_dashboard.html", kids=kids, student=student, transactions=txs)
    if role == "student":
        balance = conn.execute("SELECT balance FROM wallets WHERE user_id=?", (user["id"],)).fetchone()["balance"]
        r = conn.execute("SELECT COALESCE(SUM(gross_amount),0) AS s FROM transactions WHERE wallet_user_id=? AND kind='withdrawal' AND status='pending'", (user["id"],)).fetchone()
        reserved = r["s"] if r else 0
        info = conn.execute("SELECT s.student_code, p.full_name parent_name FROM students s LEFT JOIN users p ON p.id=s.parent_id WHERE s.user_id=?", (user["id"],)).fetchone()
        txs = conn.execute(TX_SELECT + " WHERE t.wallet_user_id=? ORDER BY t.id DESC LIMIT 8", (user["id"],)).fetchall()
        return render_template("student_dashboard.html", balance=balance, reserved=reserved, info=info, transactions=txs)
    school_id = user["school_id"]
    try:
        pending_sql = TX_SELECT.replace("u.full_name student_name", "u.full_name student_name, s.student_code, w.balance wallet_balance")
        pending_sql = pending_sql.replace("FROM transactions t", "FROM transactions t JOIN students s ON s.user_id=t.wallet_user_id JOIN wallets w ON w.user_id=t.wallet_user_id")
        pending_sql += " WHERE t.status='pending'"
        args = []
        if school_id:
            pending_sql += " AND u.school_id=?"
            args.append(school_id)
        pending_sql += " ORDER BY t.id"
        pending = conn.execute(pending_sql, args).fetchall()
        students_q = """SELECT u.id, u.full_name, s.student_code, s.external_phones FROM students s
                        JOIN users u ON u.id=s.user_id WHERE u.active=1"""
        sargs = []
        if school_id:
            students_q += " AND u.school_id=?"
            sargs.append(school_id)
        students_q += " ORDER BY u.full_name"
        students = conn.execute(students_q, sargs).fetchall()
        try:
            week = sv.patron_week(conn)
        except Exception:
            app.logger.exception("patron_week failed")
            week = {
                "deposit_count": 0, "deposit_total": 0, "deposit_net": 0,
                "withdrawal_count": 0, "withdrawal_total": 0, "rejected": 0,
                "active_students": 0, "active_parents": 0, "approval_rate": None,
                "top_students": [], "top_parents": [], "series": {"labels": [], "deposits": [], "withdrawals": [], "fees": []},
                "busiest_day": None, "avg_tx": 0, "start": "", "end": "",
            }
        return render_template("patron_dashboard.html", pending=pending, w=week, students=students)
    except Exception:
        app.logger.exception("patron dashboard failed")
        flash("Some dashboard data could not be loaded. You can still use the menu.", "error")
        return render_template("patron_dashboard.html", pending=[], w={
            "deposit_count": 0, "deposit_total": 0, "deposit_net": 0,
            "withdrawal_count": 0, "withdrawal_total": 0, "rejected": 0,
            "active_students": 0, "active_parents": 0, "approval_rate": None,
            "top_students": [], "top_parents": [], "series": {"labels": [], "deposits": [], "withdrawals": [], "fees": []},
            "busiest_day": None, "avg_tx": 0, "start": "", "end": "",
        }, students=[])


@app.route("/transactions")
@login_required
def transactions():
    user, conn = current_user(), db()
    if user["role"] == "student":
        rows = conn.execute(TX_SELECT + " WHERE t.wallet_user_id=? ORDER BY t.id DESC", (user["id"],)).fetchall()
    elif user["role"] == "parent":
        rows = conn.execute(TX_SELECT + " WHERE t.wallet_user_id IN (SELECT user_id FROM students WHERE parent_id=?) ORDER BY t.id DESC", (user["id"],)).fetchall()
    else:
        rows = conn.execute(TX_SELECT + " ORDER BY t.id DESC LIMIT 300").fetchall()
    return render_template("transactions.html", transactions=rows)


# ------------------------------------------------------------------ money flows
@app.route("/parent/deposit", methods=["POST"])
@roles_required("parent")
def deposit():
    user, conn = current_user(), db()
    student = conn.execute("""SELECT u.id, u.full_name FROM students s JOIN users u ON u.id=s.user_id
                              WHERE s.user_id=? AND s.parent_id=? AND u.active=1""", (request.form.get("student_id", type=int), user["id"])).fetchone()
    back = url_for("dashboard", student=student["id"]) if student else url_for("dashboard")
    if not student:
        flash("Choose one of your linked students.", "error")
        return redirect(back)
    provider = request.form.get("provider", "")
    phone = sv.normalize_phone(request.form.get("phone"))
    try:
        gross = sv.parse_amount(request.form.get("amount"))
        if provider not in ("MTN", "AIRTEL"):
            raise ValueError("Choose the mobile wallet you will pay with: MTN Rwanda or Airtel Rwanda.")
        if not phone:
            raise ValueError("Enter a valid mobile-money number, for example 0788123456.")
        if sv.detect_network(phone) != provider:
            raise ValueError(f"{phone} is an {sv.detect_network(phone)} number. Pick {sv.detect_network(phone)} as the wallet, or use a {provider} number.".replace("AIRTEL", "Airtel"))
    except ValueError as e:
        flash(str(e), "error")
        return redirect(back)

    pct = sv.fee_percent(conn)
    fee, net = sv.split_fee(gross, pct)
    reference = "EW-" + secrets.token_hex(4).upper()
    try:
        result = sv.get_gateway().charge(provider, phone, gross, reference)
    except Exception:
        app.logger.exception("Gateway error")
        result = sv.PaymentResult(False, error="The payment service is not available right now.")
    if not result.ok:
        flash(result.error or "The payment was not completed. No money was added.", "error")
        return redirect(back)
    try:
        with tx(conn):
            conn.execute("UPDATE wallets SET balance=balance+? WHERE user_id=?", (net, student["id"]))
            cur = conn.execute("""INSERT INTO transactions(wallet_user_id,actor_user_id,kind,gross_amount,fee_amount,net_amount,fee_percent,status,
                                  provider,payer_phone,provider_ref,note,created_at,completed_at)
                                  VALUES(?,?,'deposit',?,?,?,?,'completed',?,?,?,?,?,?)""",
                               (student["id"], user["id"], gross, fee, net, float(pct), provider, phone, result.reference,
                                request.form.get("note", "")[:200].strip() or "Parent deposit", now(), now()))
            sv.notify(conn, student["id"], "deposit_received", "Money received",
                      f"{user['full_name']} deposited {sv.money(gross)}. After the {pct:g}% service fee, {sv.money(net)} was added to your wallet.", cur.lastrowid)
            audit(conn, user["id"], "deposit", f"tx {cur.lastrowid} {gross} via {provider}")
    except Exception:
        app.logger.exception("Deposit failed after payment")
        flash("Something went wrong while crediting the wallet. Contact the school with reference " + reference + ".", "error")
        return redirect(back)
    ok("Deposit successful", f"{sv.money(gross)} paid with {'MTN' if provider == 'MTN' else 'Airtel'} Rwanda. Service fee {sv.money(fee)} ({pct:g}%). "
       f"{student['full_name']} received {sv.money(net)}.")
    return redirect(back)


@app.route("/student/request", methods=["POST"])
@roles_required("student")
def request_withdrawal():
    user, conn = current_user(), db()
    try:
        amount = sv.parse_amount(request.form.get("amount"), minimum=sv.MIN_WITHDRAWAL)
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("dashboard"))
    with tx(conn):
        balance = conn.execute("SELECT balance FROM wallets WHERE user_id=?", (user["id"],)).fetchone()["balance"]
        r = conn.execute("SELECT COALESCE(SUM(gross_amount),0) AS s FROM transactions WHERE wallet_user_id=? AND kind='withdrawal' AND status='pending'", (user["id"],)).fetchone()
        reserved = r["s"] if r else 0
        if amount > balance - reserved:
            flash(f"You can request at most {sv.money(max(balance - reserved, 0))} (other pending requests are reserved).", "error")
            return redirect(url_for("dashboard"))
        cur = conn.execute("""INSERT INTO transactions(wallet_user_id,actor_user_id,kind,gross_amount,fee_amount,net_amount,status,note,created_at)
                              VALUES(?,?,'withdrawal',?,0,?,'pending',?,?)""",
                           (user["id"], user["id"], amount, amount, request.form.get("note", "")[:200].strip() or "Withdrawal request", now()))
        parent_id = conn.execute("SELECT parent_id FROM students WHERE user_id=?", (user["id"],)).fetchone()["parent_id"]
        if parent_id:
            sv.notify_parent_of_request(conn, parent_id, user["full_name"], sv.money(amount), cur.lastrowid)
        # Notify patrons of the same school
        school_id = user["school_id"]
        q = "SELECT id FROM users WHERE role='patron' AND active=1"
        args = []
        if school_id:
            q += " AND school_id=?"
            args.append(school_id)
        for p in conn.execute(q, args):
            sv.notify(conn, p["id"], "new_request", "New withdrawal request",
                      f"{user['full_name']} requested {sv.money(amount)}.", cur.lastrowid)
        audit(conn, user["id"], "withdrawal_request", f"tx {cur.lastrowid} {amount}")
    ok("Request sent", f"Your withdrawal request of {sv.money(amount)} was sent. Your parent (app + SMS) and the patron have been notified.")
    return redirect(url_for("dashboard"))


@app.route("/patron/review/<int:tx_id>", methods=["POST"])
@roles_required("patron")
def review_withdrawal(tx_id):
    decision = request.form.get("decision")
    if decision not in ("approve", "reject"):
        abort(400)
    conn, patron = db(), current_user()
    with tx(conn):
        t = conn.execute("SELECT * FROM transactions WHERE id=? AND kind='withdrawal' AND status='pending'", (tx_id,)).fetchone()
        if not t:
            flash("This request was already reviewed or does not exist.", "error")
            return redirect(url_for("dashboard"))
        who = conn.execute("SELECT u.full_name, s.parent_id FROM users u JOIN students s ON s.user_id=u.id WHERE u.id=?", (t["wallet_user_id"],)).fetchone()
        if decision == "approve":
            wallet = conn.execute("SELECT balance FROM wallets WHERE user_id=?", (t["wallet_user_id"],)).fetchone()
            if wallet["balance"] < t["net_amount"]:
                flash("The wallet balance is too low. The request was not approved.", "error")
                return redirect(url_for("dashboard"))
            conn.execute("UPDATE wallets SET balance=balance-? WHERE user_id=?", (t["net_amount"], t["wallet_user_id"]))
            conn.execute("UPDATE transactions SET status='completed', completed_at=?, reviewed_by=?, reviewed_at=? WHERE id=?", (now(), patron["id"], now(), tx_id))
            sv.notify(conn, t["wallet_user_id"], "withdrawal_approved", "Withdrawal approved",
                      f"Your withdrawal of {sv.money(t['net_amount'])} was approved. Collect it from the patron.", tx_id)
            if who["parent_id"]:
                sv.notify(conn, who["parent_id"], "info", "Withdrawal approved", f"{who['full_name']}'s withdrawal of {sv.money(t['net_amount'])} was approved.", tx_id)
            msg = ("Withdrawal approved", f"{sv.money(t['net_amount'])} was debited. Pay {who['full_name']} in cash.")
        else:
            conn.execute("UPDATE transactions SET status='rejected', reviewed_by=?, reviewed_at=? WHERE id=?", (patron["id"], now(), tx_id))
            sv.notify(conn, t["wallet_user_id"], "withdrawal_rejected", "Withdrawal declined", f"Your withdrawal request of {sv.money(t['gross_amount'])} was declined.", tx_id)
            if who["parent_id"]:
                sv.notify(conn, who["parent_id"], "info", "Withdrawal declined", f"{who['full_name']}'s request of {sv.money(t['gross_amount'])} was declined.", tx_id)
            msg = ("Request declined", "The wallet balance is unchanged.")
        audit(conn, patron["id"], f"withdrawal_{decision}", f"tx {tx_id}")
    ok(*msg)
    return redirect(url_for("dashboard"))


# ------------------------------------------------------------------ admin: users & import
@app.route("/admin/users", methods=["GET", "POST"])
@roles_required("admin")
def users():
    conn, admin = db(), current_user()
    if request.method == "POST":
        form = request.form.get("form")
        try:
            with tx(conn):
                if form == "student":
                    student, code, parent, parent_created = sv.create_student_with_parent(
                        conn, student_name=request.form.get("student_name", ""), parent_name=request.form.get("parent_name", ""),
                        parent_phone=request.form.get("parent_phone", ""), student_email=request.form.get("student_email"),
                        school_id=admin.get("school_id"))
                    audit(conn, admin["id"], "create_student", student["username"])
                    ok("Accounts created",
                       f"Student login: {student['username'].upper()} (password {sv.default_password(student['full_name'])}). "
                       + (f"Parent login: {parent['username'].upper()} (password {sv.default_password(parent['full_name'])})."
                          if parent_created else f"Linked to existing parent {parent['username'].upper()}.")
                       + " They must change password at first login.")
                elif form == "second_parent":
                    parent, parent_created, scode = sv.create_additional_parent(
                        conn,
                        parent_name=request.form.get("parent_name", ""),
                        parent_phone=request.form.get("parent_phone", ""),
                        student_user_id=request.form.get("student_id", type=int),
                        school_id=admin.get("school_id"),
                    )
                    audit(conn, admin["id"], "add_parent", parent["username"])
                    ok("Parent linked",
                       f"{'Created' if parent_created else 'Linked'} parent login {parent['username'].upper()} "
                       f"(password {sv.default_password(parent['full_name'])}) for student {scode}.")
                else:
                    name, role = " ".join(request.form.get("full_name", "").split()), request.form.get("role")
                    email = request.form.get("email", "").strip().lower() or None
                    if len(name) < 3 or role not in ("admin", "patron") or (email and not sv.EMAIL_RE.match(email)):
                        raise ValueError("Enter the full name, a role and (optionally) a valid e-mail address.")
                    conn.execute(
                        """INSERT INTO users(full_name,username,password_hash,role,school_id,email,must_change_password,created_at)
                           VALUES(?,?,?,?,?,?,1,?)""",
                        (name, sv.make_username(conn, name, admin.get("school_id")), generate_password_hash(sv.default_password(name)),
                         role, admin.get("school_id"), email, now()),
                    )
                    audit(conn, admin["id"], "create_staff", name)
                    ok("Account created", f"{name} can sign in with the username '{sv.norm_username(name)}' and password {sv.default_password(name)}.")
            return redirect(url_for("users"))
        except ValueError as e:
            flash(str(e), "error")
    role, q = request.args.get("role", ""), request.args.get("q", "").strip()
    # Postgres: string_agg; avoid SQLite GROUP_CONCAT
    sql = """SELECT u.*, s.student_code, p.full_name AS parent_name,
                    (SELECT string_agg(c.full_name, ', ')
                     FROM students cs JOIN users c ON c.id=cs.user_id
                     WHERE cs.parent_id=u.id) AS children
             FROM users u
             LEFT JOIN students s ON s.user_id=u.id
             LEFT JOIN users p ON p.id=s.parent_id
             WHERE u.role != 'superadmin'"""
    args = []
    if admin.get("school_id"):
        sql += " AND u.school_id=?"
        args.append(admin["school_id"])
    if role in ("admin", "parent", "student", "patron"):
        sql += " AND u.role=?"
        args.append(role)
    if q:
        sql += " AND (u.full_name LIKE ? OR u.username LIKE ? OR COALESCE(u.phone,'') LIKE ? OR COALESCE(s.student_code,'') LIKE ?)"
        args.extend([f"%{q}%"] * 4)
    rows = conn.execute(sql + " ORDER BY u.id DESC LIMIT 300", args).fetchall()
    students = conn.execute(
        """SELECT u.id, u.full_name, s.student_code FROM users u
           JOIN students s ON s.user_id=u.id
           WHERE u.active=1 AND u.role='student'"""
        + (" AND u.school_id=?" if admin.get("school_id") else "")
        + " ORDER BY u.full_name",
        ([admin["school_id"]] if admin.get("school_id") else []),
    ).fetchall()
    return render_template("users.html", rows=rows, role=role, q=q, students=students)


@app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
@roles_required("admin")
def toggle_user(uid):
    if uid == current_user()["id"]:
        flash("You cannot deactivate your own account.", "error")
    else:
        db().execute("UPDATE users SET active=1-active WHERE id=?", (uid,))
        audit(db(), current_user()["id"], "toggle_user", str(uid))
        ok("Status updated", "The account status was changed.")
    return redirect(request.referrer or url_for("users"))



@app.route("/admin/users/<int:uid>/edit", methods=["GET", "POST"])
@roles_required("admin")
def edit_user(uid):
    """School admin corrects student (or parent) name and related info."""
    conn, admin = db(), current_user()
    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u or u["role"] == "superadmin":
        abort(404)
    if admin.get("school_id") and u.get("school_id") != admin["school_id"]:
        abort(403)
    student = None
    if u["role"] == "student":
        student = conn.execute(
            "SELECT * FROM students WHERE user_id=?", (uid,)
        ).fetchone()

    if request.method == "POST":
        full_name = " ".join((request.form.get("full_name") or "").split())
        email = (request.form.get("email") or "").strip().lower() or None
        phone_raw = (request.form.get("phone") or "").strip()
        student_code = (request.form.get("student_code") or "").strip().upper() or None
        try:
            if len(full_name) < 3:
                raise ValueError("Full name must have at least 3 characters.")
            if email and not sv.EMAIL_RE.match(email):
                raise ValueError("That e-mail address is not valid.")
            phone = None
            if phone_raw:
                phone = sv.normalize_phone(phone_raw)
                if not phone:
                    raise ValueError("Enter a valid MTN or Airtel Rwanda number.")
            if u["role"] == "student" and student_code:
                clash = conn.execute(
                    "SELECT user_id FROM students WHERE student_code=? AND user_id!=?",
                    (student_code, uid),
                ).fetchone()
                if clash:
                    raise ValueError(f"Student code {student_code} is already used.")
            username_raw = (request.form.get("username") or "").strip()
            with tx(conn):
                if u["role"] == "parent":
                    conn.execute(
                        """UPDATE users SET full_name=?, email=?, phone=?,
                           network=COALESCE(?, network) WHERE id=?""",
                        (
                            full_name,
                            email,
                            phone or u["phone"],
                            sv.detect_network(phone) if phone else None,
                            uid,
                        ),
                    )
                elif u["role"] in ("admin", "patron"):
                    new_username = sv.norm_username(username_raw) if username_raw else u["username"]
                    if not new_username:
                        raise ValueError("Username is required.")
                    if new_username != u["username"]:
                        taken = conn.execute(
                            "SELECT id FROM users WHERE username=? AND school_id=? AND id!=?",
                            (new_username, u["school_id"], uid),
                        ).fetchone()
                        if taken:
                            raise ValueError("That username is already taken in this school.")
                    conn.execute(
                        """UPDATE users SET full_name=?, username=?, email=?, phone=?,
                           network=COALESCE(?, network) WHERE id=?""",
                        (
                            full_name,
                            new_username,
                            email,
                            phone if phone else u["phone"],
                            sv.detect_network(phone) if phone else None,
                            uid,
                        ),
                    )
                else:
                    conn.execute(
                        "UPDATE users SET full_name=?, email=? WHERE id=?",
                        (full_name, email, uid),
                    )
                if u["role"] == "student" and student is not None:
                    # Keep login username in sync with student code when code changes
                    if student_code and student_code != (student["student_code"] or ""):
                        uname = student_code.lower()
                        taken = conn.execute(
                            "SELECT id FROM users WHERE username=? AND school_id=? AND id!=?",
                            (uname, u["school_id"], uid),
                        ).fetchone()
                        if taken:
                            raise ValueError("That student code is already a login username.")
                        conn.execute(
                            "UPDATE students SET student_code=? WHERE user_id=?",
                            (student_code, uid),
                        )
                        conn.execute(
                            "UPDATE users SET username=? WHERE id=?",
                            (uname, uid),
                        )
                    elif student_code:
                        conn.execute(
                            "UPDATE students SET student_code=? WHERE user_id=?",
                            (student_code, uid),
                        )
                audit(conn, admin["id"], "edit_user", f"{u['username']} -> {full_name}")
            ok("Saved", f"Details for {full_name} were updated.")
            return redirect(url_for("users", role=u["role"]))
        except ValueError as e:
            flash(str(e), "error")
        except Exception:
            app.logger.exception("edit_user")
            flash("Could not save the changes.", "error")

    return render_template(
        "edit_user.html",
        u=u,
        student=student,
    )


@app.route("/admin/users/<int:uid>/reset", methods=["POST"])
@roles_required("admin")
def reset_password(uid):
    u = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u:
        abort(404)
    db().execute("UPDATE users SET password_hash=?, must_change_password=1, failed_attempts=0, locked_until=NULL WHERE id=?",
                 (generate_password_hash(sv.default_password(u["full_name"])), uid))
    audit(db(), current_user()["id"], "reset_password", u["username"])
    ok("Password reset", f"{u['full_name']} can now sign in with {sv.default_password(u['full_name'])} and must choose a new password.")
    return redirect(request.referrer or url_for("users"))



@app.route("/admin/students/<int:uid>/delete", methods=["POST"])
@roles_required("admin")
def delete_student(uid):
    """Permanently delete one student account, wallet, and related transactions/notifications."""
    conn = db()
    row = conn.execute(
        "SELECT u.id, u.full_name, u.role, u.school_id FROM users u WHERE u.id=?", (uid,)
    ).fetchone()
    if not row or row["role"] != "student":
        flash("Student account not found.", "error")
        return redirect(url_for("users"))
    if current_user()["school_id"] and row["school_id"] != current_user()["school_id"]:
        abort(403)
    with tx(conn):
        # Related data (order matters with FKs)
        conn.execute("DELETE FROM notifications WHERE user_id=? OR tx_id IN (SELECT id FROM transactions WHERE wallet_user_id=?)", (uid, uid))
        conn.execute("DELETE FROM otp_codes WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM transactions WHERE wallet_user_id=?", (uid,))
        conn.execute("DELETE FROM wallets WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM students WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM users WHERE id=?", (uid,))
        audit(conn, current_user()["id"], "delete_student", f"{row['full_name']} id={uid}")
    ok("Student deleted", f"{row['full_name']} and their wallet data were removed.")
    return redirect(url_for("users", role="student"))


@app.route("/admin/students/delete-all", methods=["POST"])
@roles_required("admin")
def delete_all_students():
    """Delete every student (and orphan parents with no remaining children) in this school."""
    conn = db()
    school_id = current_user()["school_id"]
    if not school_id:
        flash("School context required.", "error")
        return redirect(url_for("users"))
    confirm = (request.form.get("confirm") or "").strip().upper()
    if confirm != "DELETE ALL":
        flash('Type DELETE ALL in the confirmation box to remove every student.', "error")
        return redirect(url_for("users", role="student"))
    with tx(conn):
        ids = [r["id"] for r in conn.execute(
            "SELECT id FROM users WHERE role='student' AND school_id=? AND active=1", (school_id,)
        )]
        # also inactive students in school
        ids += [r["id"] for r in conn.execute(
            "SELECT id FROM users WHERE role='student' AND school_id=? AND active=0", (school_id,)
        ) if r["id"] not in ids]
        n = 0
        for uid in ids:
            conn.execute("DELETE FROM notifications WHERE user_id=? OR tx_id IN (SELECT id FROM transactions WHERE wallet_user_id=?)", (uid, uid))
            conn.execute("DELETE FROM otp_codes WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM transactions WHERE wallet_user_id=?", (uid,))
            conn.execute("DELETE FROM wallets WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM students WHERE user_id=?", (uid,))
            conn.execute("DELETE FROM users WHERE id=?", (uid,))
            n += 1
        # Remove parents in this school who no longer have any children
        orphans = conn.execute(
            """SELECT u.id FROM users u WHERE u.role='parent' AND u.school_id=?
               AND NOT EXISTS (SELECT 1 FROM students s WHERE s.parent_id=u.id)""",
            (school_id,),
        ).fetchall()
        for o in orphans:
            conn.execute("DELETE FROM notifications WHERE user_id=?", (o["id"],))
            conn.execute("DELETE FROM otp_codes WHERE user_id=?", (o["id"],))
            conn.execute("DELETE FROM users WHERE id=?", (o["id"],))
        audit(conn, current_user()["id"], "delete_all_students", f"count={n} orphans={len(orphans)}")
    ok("All students removed", f"{n} student account(s) deleted. Orphan parent accounts cleaned up.")
    return redirect(url_for("users", role="student"))


@app.route("/admin/import", methods=["GET", "POST"])
@roles_required("admin")
def import_list():
    if request.method == "POST":
        try:
            rows = sv.parse_upload(request.files.get("file"), request.form.get("pasted"))
        except ValueError as e:
            flash(str(e), "error")
            return render_template("import.html")
        except Exception:
            app.logger.exception("Import parse failure")
            flash("That file could not be read. Check that it is a valid .xlsx or .csv file.", "error")
            return render_template("import.html")
        with tx(db()) as conn:
            created, skipped = sv.import_accounts(
                conn, rows, current_user()["id"], school_id=current_user()["school_id"]
            )
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["role", "full_name", "username", "initial_password", "student_code", "phone"])
        w.writerows([[c["role"], c["name"], c["username"], c["password"], c["code"], c["phone"]] for c in created])
        data_uri = "data:text/csv;base64," + base64.b64encode(buf.getvalue().encode("utf-8-sig")).decode()
        if created:
            session["credential_print"] = created
            ok("Import complete", f"{len(created)} account(s) created" + (f", {len(skipped)} row(s) skipped." if skipped else "."))
        return render_template("import_result.html", created=created, skipped=skipped, data_uri=data_uri)
    return render_template("import.html")


@app.route("/admin/import/template.csv")
@roles_required("admin")
def import_template():
    return send_file(io.BytesIO(sv.template_csv().encode("utf-8-sig")), mimetype="text/csv", as_attachment=True, download_name="eduwallet_import_template.csv")


# ------------------------------------------------------------------ admin: backup, fee, messages
BACKUP_DIR = os.path.join(APP_DIR, "backups")


def _snapshot(path):
    src, dst = sqlite3.connect(DB_PATH), sqlite3.connect(path)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()


@app.route("/admin/backup/<kind>", methods=["POST"])
@roles_required("admin")
def backup(kind):
    stamp = datetime.strptime(now(), "%Y-%m-%d %H:%M:%S").strftime("%Y%m%d-%H%M")
    if kind in ("save", "db"):
        # A whole-database file would contain EVERY school's data, so school admins can't download it.
        # Use the per-school CSV export; platform backups come from the database provider (Supabase).
        flash("Whole-database backups are disabled (they would include every school). Use the CSV export instead.", "error")
        return redirect(url_for("dashboard"))
    if kind == "save":
        os.makedirs(BACKUP_DIR, exist_ok=True)
        _snapshot(os.path.join(BACKUP_DIR, f"eduwallet-{stamp}.db"))
        files = sorted(f for f in os.listdir(BACKUP_DIR) if f.endswith(".db"))
        for old in files[:-14]:
            os.remove(os.path.join(BACKUP_DIR, old))
        audit(db(), current_user()["id"], "backup_saved", f"eduwallet-{stamp}.db")
        ok("Backup saved", f"A copy was stored on the server in the 'backups' folder (the 14 newest are kept).")
        return redirect(url_for("dashboard"))
    if kind == "db":
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "b.db")
            _snapshot(path)
            payload = io.BytesIO(open(path, "rb").read())
        audit(db(), current_user()["id"], "backup_download_db")
        return send_file(payload, mimetype="application/octet-stream", as_attachment=True, download_name=f"eduwallet-backup-{stamp}.db")
    if kind == "csv":
        zbuf, conn = io.BytesIO(), db()
        hidden = {"password_hash", "code_hash"}
        # A school admin may only export their OWN school's rows (this is a multi-school platform).
        sid = current_user()["school_id"]
        mine = "SELECT id FROM users WHERE school_id=?"
        scoped = [
            ("users", "SELECT * FROM users WHERE school_id=?"),
            ("students", f"SELECT * FROM students WHERE user_id IN ({mine})"),
            ("wallets", f"SELECT * FROM wallets WHERE user_id IN ({mine})"),
            ("transactions", f"SELECT * FROM transactions WHERE wallet_user_id IN ({mine})"),
            ("notifications", f"SELECT * FROM notifications WHERE user_id IN ({mine})"),
            ("audit_log", f"SELECT * FROM audit_log WHERE user_id IN ({mine})"),
        ]
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
            for table, sql in scoped:
                cur = conn.execute(sql, (sid,))
                cols = [c[0] for c in cur.description if c[0] not in hidden]
                out = io.StringIO()
                w = csv.writer(out)
                w.writerow(cols)
                for r in cur:
                    w.writerow([r[c] for c in cols])
                z.writestr(f"{table}.csv", out.getvalue().encode("utf-8-sig"))
        zbuf.seek(0)
        audit(conn, current_user()["id"], "backup_download_csv")
        return send_file(zbuf, mimetype="application/zip", as_attachment=True, download_name=f"eduwallet-export-{stamp}.zip")
    abort(404)


@app.route("/admin/fee", methods=["POST"])
@roles_required("admin")
def set_fee():
    try:
        pct = float(request.form.get("percent", ""))
        if not 0 <= pct <= 20:
            raise ValueError
    except ValueError:
        flash("Enter a service fee between 0 and 20 percent.", "error")
        return redirect(url_for("dashboard"))
    set_setting(db(), "fee_percent", f"{pct:g}")
    audit(db(), current_user()["id"], "set_fee", f"{pct:g}")
    ok("Service fee updated", f"New deposits will carry a {pct:g}% service fee. Earlier deposits keep the fee they were charged.")
    return redirect(url_for("dashboard"))


@app.route("/admin/messages", methods=["GET", "POST"])
@roles_required("admin")
def messages():
    if request.method == "POST":
        db().execute("UPDATE contact_messages SET handled=1-handled WHERE id=?", (request.form.get("id", type=int),))
        return redirect(url_for("messages"))
    return render_template("messages.html", rows=db().execute("SELECT * FROM contact_messages ORDER BY handled, id DESC LIMIT 200").fetchall())



# ------------------------------------------------------------------ school shop (fees, syllabus, items)
SHOP_CATEGORIES = [
    ("fees", "School fees"),
    ("syllabus", "Syllabus / books"),
    ("uniform", "Uniform"),
    ("supplies", "School supplies"),
    ("other", "Other"),
]


@app.route("/shop")
@login_required
def shop():
    """Parent/student: browse and buy school items from the student wallet."""
    user, conn = current_user(), db()
    if user["role"] not in ("parent", "student", "admin"):
        flash("Only parents, students or school admins can open the school shop.", "error")
        return redirect(url_for("dashboard"))
    school_id = user["school_id"]
    if not school_id:
        flash("No school is linked to your account.", "error")
        return redirect(url_for("dashboard"))

    kids = []
    selected = None
    if user["role"] == "parent":
        kids = children_of(conn, user["id"])
        sel = request.args.get("student", type=int)
        selected = next((k for k in kids if k["id"] == sel), kids[0] if kids else None)
    elif user["role"] == "student":
        row = conn.execute(
            "SELECT u.id, u.full_name, u.photo, s.student_code, w.balance FROM users u JOIN students s ON s.user_id=u.id JOIN wallets w ON w.user_id=u.id WHERE u.id=?",
            (user["id"],),
        ).fetchone()
        selected = row
        kids = [row] if row else []
    else:
        # admin browsing
        selected = None

    items = conn.execute(
        """SELECT * FROM school_items WHERE school_id=? AND active=1 ORDER BY category, name""",
        (school_id,),
    ).fetchall()
    by_cat = {}
    for it in items:
        by_cat.setdefault(it["category"] or "other", []).append(it)

    recent = []
    if selected:
        recent = conn.execute(
            """SELECT * FROM school_purchases WHERE student_id=? ORDER BY id DESC LIMIT 15""",
            (selected["id"],),
        ).fetchall()

    checklist = []
    if selected and user["role"] in ("parent", "student"):
        req_items = conn.execute(
            "SELECT * FROM school_items WHERE school_id=? AND active=1 AND required=1 ORDER BY term, name",
            (school_id,),
        ).fetchall()
        for it in req_items:
            paid = conn.execute(
                """SELECT id, created_at, total_amount FROM school_purchases
                   WHERE student_id=? AND item_id=? AND status='completed' ORDER BY id DESC LIMIT 1""",
                (selected["id"], it["id"]),
            ).fetchone()
            checklist.append({"item": it, "paid": paid})
    return render_template(
        "shop.html",
        kids=kids,
        student=selected,
        by_cat=by_cat,
        categories=SHOP_CATEGORIES,
        recent=recent,
        checklist=checklist,
    )


@app.route("/shop/buy", methods=["POST"])
@login_required
def shop_buy():
    user, conn = current_user(), db()
    if user["role"] not in ("parent", "student"):
        flash("Only a parent or student can pay from a wallet.", "error")
        return redirect(url_for("shop"))
    item_id = request.form.get("item_id", type=int)
    qty = request.form.get("quantity", type=int) or 1
    student_id = request.form.get("student_id", type=int)
    note = (request.form.get("note") or "").strip()[:200]
    if qty < 1 or qty > 50:
        flash("Quantity must be between 1 and 50.", "error")
        return redirect(url_for("shop"))

    item = conn.execute(
        "SELECT * FROM school_items WHERE id=? AND active=1", (item_id,)
    ).fetchone()
    if not item or item["school_id"] != user["school_id"]:
        flash("That item is not available.", "error")
        return redirect(url_for("shop"))

    if user["role"] == "student":
        student_id = user["id"]
    else:
        # parent must own the student
        kids = children_of(conn, user["id"])
        if not any(k["id"] == student_id for k in kids):
            flash("You can only pay for your own children.", "error")
            return redirect(url_for("shop"))

    total = int(item["price"]) * qty
    try:
        with tx(conn):
            bal = conn.execute(
                "SELECT balance FROM wallets WHERE user_id=?", (student_id,)
            ).fetchone()
            if not bal or bal["balance"] < total:
                flash(
                    f"Not enough balance. Need {sv.money(total)}, available {sv.money(bal['balance'] if bal else 0)}.",
                    "error",
                )
                return redirect(url_for("shop", student=student_id))
            conn.execute(
                "UPDATE wallets SET balance=balance-? WHERE user_id=?",
                (total, student_id),
            )
            conn.execute(
                """INSERT INTO school_purchases(
                    school_id,item_id,item_name,category,student_id,buyer_id,
                    quantity,unit_price,total_amount,status,note,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,'completed',?,?)""",
                (
                    item["school_id"], item["id"], item["name"], item["category"],
                    student_id, user["id"], qty, item["price"], total, note or None, now(),
                ),
            )
            audit(conn, user["id"], "shop_purchase", f"{item['name']} x{qty} = {total}")
            # notify student
            st = conn.execute("SELECT full_name FROM users WHERE id=?", (student_id,)).fetchone()
            sv.notify(
                conn, student_id, "purchase",
                "School purchase",
                f"{item['name']} × {qty} ({sv.money(total)}) was paid from your wallet.",
            )
        ok("Payment successful", f"Paid {sv.money(total)} for {item['name']} × {qty}.")
    except Exception:
        app.logger.exception("shop_buy failed")
        flash("Payment could not be completed. Try again.", "error")
    return redirect(url_for("shop", student=student_id))


@app.route("/admin/shop", methods=["GET", "POST"])
@roles_required("admin")
def admin_shop():
    """School admin manages fees, syllabuses and other sellable items."""
    conn, admin = db(), current_user()
    school_id = admin["school_id"]
    if not school_id:
        flash("Your account is not linked to a school.", "error")
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        form = request.form.get("form")
        try:
            if form == "add":
                name = " ".join((request.form.get("name") or "").split())
                category = (request.form.get("category") or "other").strip()
                if category not in dict(SHOP_CATEGORIES):
                    category = "other"
                desc = (request.form.get("description") or "").strip()[:300]
                price = sv.parse_amount(request.form.get("price"), minimum=0)
                term = (request.form.get("term") or "all").strip()
                if term not in ("all", "term1", "term2", "term3"):
                    term = "all"
                required = 1 if request.form.get("required") == "1" else 0
                if len(name) < 2:
                    raise ValueError("Item name is required.")
                conn.execute(
                    """INSERT INTO school_items(school_id,name,category,description,price,term,required,active,created_at)
                       VALUES(?,?,?,?,?,?,?,1,?)""",
                    (school_id, name, category, desc or None, price, term, required, now()),
                )
                audit(conn, admin["id"], "shop_item_add", name)
                ok("Item added", f"{name} — {sv.money(price)}")
            elif form == "toggle":
                iid = request.form.get("item_id", type=int)
                conn.execute(
                    "UPDATE school_items SET active=1-active WHERE id=? AND school_id=?",
                    (iid, school_id),
                )
                ok("Updated", "Item visibility changed.")
            elif form == "delete":
                iid = request.form.get("item_id", type=int)
                conn.execute(
                    "DELETE FROM school_items WHERE id=? AND school_id=?",
                    (iid, school_id),
                )
                ok("Removed", "Item deleted from the catalogue.")
        except ValueError as e:
            flash(str(e), "error")
        except Exception:
            app.logger.exception("admin_shop")
            flash("Could not save the item.", "error")
        return redirect(url_for("admin_shop"))

    items = conn.execute(
        "SELECT * FROM school_items WHERE school_id=? ORDER BY active DESC, category, name",
        (school_id,),
    ).fetchall()
    purchases = conn.execute(
        """SELECT p.*, u.full_name student_name, s.student_code
           FROM school_purchases p
           JOIN users u ON u.id=p.student_id
           LEFT JOIN students s ON s.user_id=p.student_id
           WHERE p.school_id=?
           ORDER BY p.id DESC LIMIT 50""",
        (school_id,),
    ).fetchall()
    return render_template(
        "admin_shop.html",
        items=items,
        purchases=purchases,
        categories=SHOP_CATEGORIES,
    )



@app.route("/admin/settings/assist", methods=["POST"])
@roles_required("admin")
def toggle_superadmin_assist():
    conn, admin = db(), current_user()
    sid = admin.get("school_id")
    if not sid:
        flash("No school linked.", "error")
        return redirect(url_for("dashboard"))
    school = conn.execute("SELECT allow_superadmin_assist FROM schools WHERE id=?", (sid,)).fetchone()
    new_val = 0 if (school and school["allow_superadmin_assist"]) else 1
    conn.execute("UPDATE schools SET allow_superadmin_assist=? WHERE id=?", (new_val, sid))
    audit(conn, admin["id"], "toggle_assist", str(new_val))
    ok("Updated", "Superadmin assist is now " + ("allowed" if new_val else "blocked") + ".")
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/admin/shop/mark-paid", methods=["POST"])
@roles_required("admin")
def shop_mark_paid():
    conn, admin = db(), current_user()
    school_id = admin["school_id"]
    item_id = request.form.get("item_id", type=int)
    student_id = request.form.get("student_id", type=int)
    item = conn.execute("SELECT * FROM school_items WHERE id=? AND school_id=?", (item_id, school_id)).fetchone()
    st = conn.execute(
        "SELECT u.id, u.full_name FROM users u WHERE u.id=? AND u.school_id=? AND u.role='student'",
        (student_id, school_id),
    ).fetchone()
    if not item or not st:
        flash("Student or item not found.", "error")
        return redirect(url_for("admin_reports"))
    conn.execute(
        """INSERT INTO school_purchases(
            school_id,item_id,item_name,category,student_id,buyer_id,
            quantity,unit_price,total_amount,status,note,created_at)
           VALUES(?,?,?,?,?,?,1,0,0,'completed',?,?)""",
        (school_id, item["id"], item["name"], item["category"], student_id, admin["id"],
         "Scholarship / marked paid by admin", now()),
    )
    audit(conn, admin["id"], "mark_fee_paid", f"{item['name']} for {st['full_name']}")
    ok("Marked paid", f"{item['name']} marked paid for {st['full_name']} (no wallet charge).")
    return redirect(url_for("admin_reports"))


@app.route("/receipt/purchase/<int:pid>")
@login_required
def receipt_purchase(pid):
    conn, user = db(), current_user()
    p = conn.execute("SELECT * FROM school_purchases WHERE id=?", (pid,)).fetchone()
    if not p:
        abort(404)
    ok_access = (
        p["buyer_id"] == user["id"] or p["student_id"] == user["id"]
        or (user["role"] == "admin" and user.get("school_id") == p["school_id"])
        or (user["role"] == "parent" and any(c["id"] == p["student_id"] for c in children_of(conn, user["id"])))
    )
    if not ok_access:
        abort(403)
    st = conn.execute(
        "SELECT u.full_name, s.student_code FROM users u JOIN students s ON s.user_id=u.id WHERE u.id=?",
        (p["student_id"],),
    ).fetchone()
    school = conn.execute("SELECT name, code FROM schools WHERE id=?", (p["school_id"],)).fetchone()
    return render_template("receipt.html", kind="purchase", p=p, student=st, school=school)


@app.route("/receipt/deposit/<int:tid>")
@login_required
def receipt_deposit(tid):
    conn, user = db(), current_user()
    t = conn.execute("SELECT * FROM transactions WHERE id=? AND kind='deposit'", (tid,)).fetchone()
    if not t:
        abort(404)
    ok_access = (
        t["actor_user_id"] == user["id"] or t["wallet_user_id"] == user["id"]
        or user["role"] == "admin"
        or (user["role"] == "parent" and any(c["id"] == t["wallet_user_id"] for c in children_of(conn, user["id"])))
    )
    if not ok_access:
        abort(403)
    st = conn.execute(
        "SELECT u.full_name, s.student_code, u.school_id FROM users u LEFT JOIN students s ON s.user_id=u.id WHERE u.id=?",
        (t["wallet_user_id"],),
    ).fetchone()
    school = None
    if st and st["school_id"]:
        school = conn.execute("SELECT name, code FROM schools WHERE id=?", (st["school_id"],)).fetchone()
    return render_template("receipt.html", kind="deposit", t=t, student=st, school=school)


@app.route("/admin/reports")
@roles_required("admin")
def admin_reports():
    conn, admin = db(), current_user()
    school_id = admin["school_id"]
    start = (request.args.get("start") or (now()[:8] + "01")).strip()[:10]
    end = (request.args.get("end") or now()[:10]).strip()[:10]
    export = request.args.get("export")
    dep = conn.execute(
        """SELECT COALESCE(SUM(gross_amount),0) AS s, COUNT(*) AS n FROM transactions t
           JOIN users u ON u.id=t.wallet_user_id
           WHERE t.kind='deposit' AND t.status='completed' AND u.school_id=?
             AND LEFT(t.completed_at,10)>=? AND LEFT(t.completed_at,10)<=?""",
        (school_id, start, end),
    ).fetchone()
    wd = conn.execute(
        """SELECT COALESCE(SUM(net_amount),0) AS s, COUNT(*) AS n FROM transactions t
           JOIN users u ON u.id=t.wallet_user_id
           WHERE t.kind='withdrawal' AND t.status='completed' AND u.school_id=?
             AND LEFT(t.completed_at,10)>=? AND LEFT(t.completed_at,10)<=?""",
        (school_id, start, end),
    ).fetchone()
    sales = conn.execute(
        """SELECT COALESCE(SUM(total_amount),0) AS s, COUNT(*) AS n FROM school_purchases
           WHERE school_id=? AND LEFT(created_at,10)>=? AND LEFT(created_at,10)<=?""",
        (school_id, start, end),
    ).fetchone()
    fees = conn.execute(
        """SELECT COALESCE(SUM(total_amount),0) AS s, COUNT(*) AS n FROM school_purchases
           WHERE school_id=? AND category='fees' AND LEFT(created_at,10)>=? AND LEFT(created_at,10)<=?""",
        (school_id, start, end),
    ).fetchone()
    required = conn.execute(
        """SELECT i.id, i.name, i.price, i.term, i.category FROM school_items i
           WHERE i.school_id=? AND i.required=1 AND i.active=1 ORDER BY i.term, i.name""",
        (school_id,),
    ).fetchall()
    students = conn.execute(
        """SELECT u.id, u.full_name, s.student_code FROM users u JOIN students s ON s.user_id=u.id
           WHERE u.school_id=? AND u.role='student' AND u.active=1 ORDER BY u.full_name""",
        (school_id,),
    ).fetchall()
    unpaid = []
    for st in students:
        for it in required:
            paid = conn.execute(
                "SELECT 1 FROM school_purchases WHERE student_id=? AND item_id=? AND status='completed' LIMIT 1",
                (st["id"], it["id"]),
            ).fetchone()
            if not paid:
                unpaid.append({"student": st, "item": it})
    if export == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["report", "start", "end", "deposits_total", "deposits_count", "withdrawals_total",
                    "withdrawals_count", "shop_sales_total", "shop_sales_count", "fees_total", "fees_count"])
        w.writerow(["summary", start, end, dep["s"], dep["n"], wd["s"], wd["n"], sales["s"], sales["n"], fees["s"], fees["n"]])
        w.writerow([])
        w.writerow(["unpaid_student", "student_code", "item", "term", "price"])
        for row in unpaid:
            w.writerow([row["student"]["full_name"], row["student"]["student_code"],
                        row["item"]["name"], row["item"]["term"], row["item"]["price"]])
        return send_file(io.BytesIO(buf.getvalue().encode("utf-8-sig")), mimetype="text/csv",
                         as_attachment=True, download_name=f"eduwallet-report-{start}-to-{end}.csv")
    return render_template("admin_reports.html", start=start, end=end, dep=dep, wd=wd,
                           sales=sales, fees=fees, unpaid=unpaid, required=required, students=students)


@app.route("/admin/credentials")
@roles_required("admin")
def admin_credentials():
    created = session.get("credential_print") or []
    return render_template("credentials_print.html", created=created)



UPLOAD_DIR = os.path.join(APP_DIR, "static", "uploads")
ALLOWED_PHOTO = {".jpg", ".jpeg", ".png", ".webp"}



@app.route("/account/photo", methods=["POST"])
@login_required
def upload_my_photo():
    """Parent or student uploads their own profile photo."""
    user, conn = current_user(), db()
    if user["role"] not in ("student", "parent"):
        flash("Only students and parents can set a profile photo here.", "error")
        return redirect(url_for("dashboard"))
    f = request.files.get("photo")
    if not f or not f.filename:
        flash(i18n.translate("Choose a photo file."), "error")
        return redirect(url_for("security"))
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_PHOTO:
        flash(i18n.translate("Use JPG, PNG or WEBP."), "error")
        return redirect(url_for("security"))
    rel = None
    if cloud_storage.cloudinary_configured():
        url, err = cloud_storage.upload_image(f, public_id=f"user_{user['id']}")
        if not url:
            flash(i18n.translate("Could not upload photo to cloud storage."), "error")
            return redirect(url_for("security"))
        rel = url
    else:
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        fname = f"user_{user['id']}_{secrets.token_hex(6)}{ext}"
        f.save(os.path.join(UPLOAD_DIR, fname))
        rel = f"uploads/{fname}"
    conn.execute("UPDATE users SET photo=? WHERE id=?", (rel, user["id"]))
    # refresh session cache
    if hasattr(g, "_user"):
        g.pop("_user", None)
    ok(i18n.translate("Photo saved"), i18n.translate("Photo updated for") + f" {user['full_name']}.")
    return redirect(url_for("dashboard"))


@app.route("/admin/users/<int:uid>/photo", methods=["POST"])
@roles_required("admin")
def upload_student_photo(uid):
    """Upload profile photo for a student or parent (admin only)."""
    conn, admin = db(), current_user()
    u = conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u or u["role"] not in ("student", "parent"):
        flash(i18n.translate("Only student or parent photos can be uploaded here."), "error")
        return redirect(url_for("users"))
    if admin.get("school_id") and u.get("school_id") != admin["school_id"]:
        abort(403)
    f = request.files.get("photo")
    if not f or not f.filename:
        flash(i18n.translate("Choose a photo file."), "error")
        return redirect(url_for("edit_user", uid=uid))
    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_PHOTO:
        flash(i18n.translate("Use JPG, PNG or WEBP."), "error")
        return redirect(url_for("edit_user", uid=uid))

    rel = None
    if cloud_storage.cloudinary_configured():
        url, err = cloud_storage.upload_image(f, public_id=f"student_{uid}")
        if not url:
            app.logger.error("Cloudinary upload failed: %s", err)
            flash(i18n.translate("Could not upload photo to cloud storage."), "error")
            return redirect(url_for("edit_user", uid=uid))
        rel = url
    else:
        os.makedirs(UPLOAD_DIR, exist_ok=True)
        fname = f"student_{uid}_{secrets.token_hex(6)}{ext}"
        path_local = os.path.join(UPLOAD_DIR, fname)
        f.save(path_local)
        rel = f"uploads/{fname}"
        flash(i18n.translate("Cloud storage is not configured; saved on server disk (may be lost on redeploy)."), "info")

    conn.execute("UPDATE users SET photo=? WHERE id=?", (rel, uid))
    audit(conn, admin["id"], "upload_photo", u["username"])
    ok(i18n.translate("Photo saved"), f"{i18n.translate('Photo updated for')} {u['full_name']}.")
    return redirect(url_for("edit_user", uid=uid))



@app.route("/cron/backup")
def cron_backup():
    """Nightly/external cron: GET /cron/backup?token=YOUR_SECRET
    Returns a ZIP of CSV exports for key tables. Store token in EDUWALLET_BACKUP_TOKEN.
    Free cron: https://cron-job.org → daily → this URL.
    """
    token = request.args.get("token") or request.headers.get("X-Backup-Token")
    expected = os.environ.get("EDUWALLET_BACKUP_TOKEN")
    if not expected or not token or not hmac.compare_digest(token, expected):
        abort(403)
    conn = db()
    tables = [
        "schools", "users", "students", "wallets", "transactions",
        "school_items", "school_purchases", "notifications", "audit_log", "settings",
    ]
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
        for table in tables:
            try:
                rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            except Exception:
                continue
            buf = io.StringIO()
            if not rows:
                zf.writestr(f"{table}.csv", "")
                continue
            keys = list(rows[0].keys()) if hasattr(rows[0], "keys") else list(rows[0].keys())
            w = csv.writer(buf)
            w.writerow(keys)
            for r in rows:
                w.writerow([r[k] for k in keys])
            zf.writestr(f"{table}.csv", buf.getvalue())
        zf.writestr("meta.txt", f"backup_at={now()}\n")
    zbuf.seek(0)
    stamp = now().replace(":", "").replace(" ", "-")
    return send_file(
        zbuf,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"eduwallet-backup-{stamp}.zip",
    )


# ------------------------------------------------------------------ superadmin (platform owner) — points 18 & 19
@app.route("/superadmin")
@roles_required("superadmin")
def superadmin_dashboard():
    conn = db()
    schools = conn.execute(
        """SELECT s.*,
           (SELECT COUNT(*) FROM users u WHERE u.school_id=s.id AND u.role='student' AND u.active=1) AS students,
           (SELECT COUNT(*) FROM users u WHERE u.school_id=s.id AND u.role='parent' AND u.active=1) AS parents,
           (SELECT COUNT(*) FROM users u WHERE u.school_id=s.id AND u.role='admin' AND u.active=1) AS admins,
           (SELECT COUNT(*) FROM users u WHERE u.school_id=s.id AND u.role='patron' AND u.active=1) AS patrons
           FROM schools s ORDER BY s.name"""
    ).fetchall()
    patrons = conn.execute(
        """SELECT u.id, u.full_name, u.username, u.email, u.phone, u.network,
                  u.active, u.last_login_at, u.created_at,
                  s.name AS school_name, s.code AS school_code
           FROM users u
           LEFT JOIN schools s ON s.id = u.school_id
           WHERE u.role = 'patron'
           ORDER BY s.name, u.full_name"""
    ).fetchall()
    totals = {
        "schools": len(schools),
        "users": conn.execute("SELECT COUNT(*) AS c FROM users WHERE role!='superadmin'").fetchone()["c"],
        "patrons": len(patrons),
        "volume": conn.execute(
            "SELECT COALESCE(SUM(gross_amount),0) AS s FROM transactions WHERE status='completed' AND kind='deposit'"
        ).fetchone()["s"],
    }
    return render_template("superadmin.html", schools=schools, patrons=patrons, totals=totals)


@app.route("/superadmin/schools", methods=["POST"])
@roles_required("superadmin")
def create_school():
    name = (request.form.get("name") or "").strip()
    code = (request.form.get("code") or "").strip().upper().replace(" ", "")
    district = (request.form.get("district") or "").strip()
    admin_name = (request.form.get("admin_name") or "School Administrator").strip()
    admin_user = sv.norm_username(request.form.get("admin_username") or "admin")
    admin_pass = (request.form.get("admin_password") or "Admin123").strip()
    patron_name = (request.form.get("patron_name") or "School Patron").strip()
    patron_user = sv.norm_username(request.form.get("patron_username") or "patron")
    patron_pass = (request.form.get("patron_password") or "Patron123").strip()
    if len(name) < 3 or len(code) < 2:
        flash("School name and a short code are required.", "error")
        return redirect(url_for("superadmin_dashboard"))
    conn = db()
    try:
        with tx(conn):
            cur = conn.execute(
                "INSERT INTO schools(name,code,district,created_at) VALUES(?,?,?,?)",
                (name, code, district or None, now()),
            )
            sid = cur.lastrowid
            for fname, uname, pwd, role in [
                (admin_name, admin_user, admin_pass, "admin"),
                (patron_name, patron_user, patron_pass, "patron"),
            ]:
                conn.execute(
                    """INSERT INTO users(full_name,username,password_hash,role,school_id,must_change_password,created_at)
                       VALUES(?,?,?,?,?,1,?)""",
                    (fname, uname, generate_password_hash(pwd), role, sid, now()),
                )
            audit(conn, current_user()["id"], "create_school", f"{name} ({code})")
        ok(
            "School created",
            f"{name} is ready. Admin login: {admin_user} / {admin_pass} · Patron: {patron_user} / {patron_pass}. "
            "They must change these passwords on first login.",
        )
    except Exception as _e:
        if 'unique' not in str(_e).lower() and 'duplicate' not in str(_e).lower() and 'IntegrityError' not in type(_e).__name__:
            raise
        # unique violation
        flash("A school with that name or code already exists, or those usernames are taken for another school.", "error")
    return redirect(url_for("superadmin_dashboard"))




@app.route("/superadmin/schools/<int:sid>/enter", methods=["POST"])
@roles_required("superadmin")
def enter_school(sid):
    if session.get("assist_uid"):
        flash("Exit the current school first.", "error")
        return redirect(url_for("dashboard"))
    """Superadmin enters a school as its admin to assist."""
    conn = db()
    school = conn.execute("SELECT * FROM schools WHERE id=?", (sid,)).fetchone()
    if not school:
        flash("School not found.", "error")
        return redirect(url_for("superadmin_dashboard"))
    if not school.get("allow_superadmin_assist"):
        flash("This school has not allowed superadmin assist yet.", "error")
        return redirect(url_for("school_detail", sid=sid))
    admin = conn.execute(
        "SELECT * FROM users WHERE school_id=? AND role='admin' AND active=1 ORDER BY id LIMIT 1",
        (sid,),
    ).fetchone()
    if not admin:
        flash("This school has no active admin account yet.", "error")
        return redirect(url_for("school_detail", sid=sid))
    # Remember real superadmin
    session["real_superadmin_id"] = session.get("user_id")
    session["assist_uid"] = admin["id"]
    session["assist_school_id"] = sid
    session["assist_school_name"] = school["name"]
    audit(conn, session["real_superadmin_id"], "enter_school", f"{school['name']} as {admin['username']}")
    # Clear cached user
    if hasattr(g, "_user"):
        g.pop("_user", None)
    ok("Assisting school", f"You are now working as admin of {school['name']}. Use Exit school when finished.")
    return redirect(url_for("dashboard"))


@app.route("/superadmin/exit-school", methods=["POST"])
@login_required
def exit_school():
    """Leave school assist mode and return to superadmin."""
    real_id = session.pop("real_superadmin_id", None)
    session.pop("assist_uid", None)
    session.pop("assist_school_id", None)
    name = session.pop("assist_school_name", None)
    if real_id:
        session["user_id"] = real_id
        if hasattr(g, "_user"):
            g.pop("_user", None)
        audit(db(), real_id, "exit_school", name or "")
        ok("Exited school", "You are back on the superadmin account.")
        return redirect(url_for("superadmin_dashboard"))
    return redirect(url_for("dashboard"))

@app.route("/superadmin/schools/<int:sid>")
@roles_required("superadmin")
def school_detail(sid):
    """View one school with its admin, patron and basic stats."""
    conn = db()
    school = conn.execute("SELECT * FROM schools WHERE id=?", (sid,)).fetchone()
    if not school:
        flash("School not found.", "error")
        return redirect(url_for("superadmin_dashboard"))
    staff = conn.execute(
        """SELECT id, full_name, username, role, email, phone, network, active,
                  last_login_at, created_at, must_change_password
           FROM users
           WHERE school_id=? AND role IN ('admin','patron')
           ORDER BY role, full_name""",
        (sid,),
    ).fetchall()
    stats = {
        "students": conn.execute("SELECT COUNT(*) AS c FROM users WHERE school_id=? AND role='student' AND active=1", (sid,)).fetchone()["c"],
        "parents": conn.execute("SELECT COUNT(*) AS c FROM users WHERE school_id=? AND role='parent' AND active=1", (sid,)).fetchone()["c"],
        "patrons": conn.execute("SELECT COUNT(*) AS c FROM users WHERE school_id=? AND role='patron' AND active=1", (sid,)).fetchone()["c"],
        "admins": conn.execute("SELECT COUNT(*) AS c FROM users WHERE school_id=? AND role='admin' AND active=1", (sid,)).fetchone()["c"],
    }
    return render_template("school_detail.html", school=school, staff=staff, stats=stats)


@app.route("/superadmin/schools/<int:sid>/toggle", methods=["POST"])
@roles_required("superadmin")
def toggle_school(sid):
    conn = db()
    row = conn.execute("SELECT active FROM schools WHERE id=?", (sid,)).fetchone()
    if row:
        conn.execute("UPDATE schools SET active=? WHERE id=?", (0 if row["active"] else 1, sid))
        audit(conn, current_user()["id"], "toggle_school", f"id={sid}")
        ok("School status updated", "")
    return redirect(url_for("superadmin_dashboard"))


# ------------------------------------------------------------------ external depositors (point 16)
@app.route("/patron/external-phone", methods=["POST"])
@roles_required("patron")
def add_external_phone():
    """Patron attaches an external MTN/Airtel number to a student so non-parents can deposit."""
    student_id = request.form.get("student_id", type=int)
    phone_raw = request.form.get("phone", "")
    phone = sv.normalize_phone(phone_raw)
    if not phone:
        flash("Enter a valid Rwandan mobile number (07xxxxxxxx).", "error")
        return redirect(url_for("dashboard"))
    conn = db()
    st = conn.execute(
        """SELECT s.*, u.full_name, u.school_id FROM students s
           JOIN users u ON u.id=s.user_id WHERE s.user_id=? AND u.active=1""",
        (student_id,),
    ).fetchone()
    if not st or (current_user()["school_id"] and st["school_id"] != current_user()["school_id"]):
        flash("Student not found in your school.", "error")
        return redirect(url_for("dashboard"))
    phones = [p for p in (st["external_phones"] or "").split(",") if p]
    if phone not in phones:
        phones.append(phone)
    conn.execute(
        "UPDATE students SET external_phones=? WHERE user_id=?",
        (",".join(phones), student_id),
    )
    audit(conn, current_user()["id"], "add_external_phone", f"student={student_id} phone={phone}")
    ok("External number linked", f"{phone} can now deposit to {st['full_name']}'s wallet via EduWallet.")
    return redirect(url_for("dashboard"))


@app.route("/api/resolve-phone")
def resolve_phone():
    """Look up which student wallet an external phone is allowed to fund."""
    phone = sv.normalize_phone(request.args.get("phone", ""))
    if not phone:
        return jsonify({"ok": False, "error": "Invalid phone"}), 400
    conn = db()
    # Parent's own children
    parent = conn.execute(
        "SELECT id, full_name FROM users WHERE phone=? AND role='parent' AND active=1", (phone,)
    ).fetchone()
    results = []
    if parent:
        for c in children_of(conn, parent["id"]):
            results.append({"student_id": c["id"], "name": c["full_name"], "code": c["student_code"], "via": "parent"})
    # External phones attached by patron
    for row in conn.execute(
        """SELECT s.user_id, u.full_name, s.student_code, s.external_phones
           FROM students s JOIN users u ON u.id=s.user_id WHERE u.active=1 AND s.external_phones LIKE ?""",
        (f"%{phone}%",),
    ):
        if phone in (row["external_phones"] or "").split(","):
            results.append({"student_id": row["user_id"], "name": row["full_name"], "code": row["student_code"], "via": "external"})
    return jsonify({"ok": True, "phone": phone, "students": results})


# ------------------------------------------------------------------ errors
def _err(code, message):
    return render_template("error.html", code=code, message=message), code


app.register_error_handler(400, lambda e: _err(400, "Your session expired or the form was not valid. Go back, refresh the page and try again."))
app.register_error_handler(403, lambda e: _err(403, "You do not have permission to open this page."))
app.register_error_handler(404, lambda e: _err(404, "We could not find the page you were looking for."))
app.register_error_handler(413, lambda e: _err(413, "That file is too large (maximum 5 MB)."))

try:
    init_db()
except Exception as e:
    import logging
    logging.getLogger("eduwallet").exception("init_db failed: %s", e)

if __name__ == "__main__":
    app.run(debug=os.environ.get("EDUWALLET_DEBUG", "0") == "1", host=os.environ.get("EDUWALLET_HOST", "127.0.0.1"), port=5000)
