"""Business logic: money & fees, phone numbers, credentials, OTP, delivery, payments,
bulk import, notifications and dashboard statistics."""
import csv, hashlib, hmac, io, logging, os, re, secrets, smtplib
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
from email.message import EmailMessage

from flask import current_app
from werkzeug.security import generate_password_hash

from db import now, get_setting, audit

log = logging.getLogger("eduwallet")

# ---------------------------------------------------------------- money & fees
MIN_DEPOSIT, MAX_DEPOSIT = 100, 5_000_000
MIN_WITHDRAWAL = 100


def money(n):
    return f"RWF {int(n or 0):,}"


def parse_amount(value, minimum=MIN_DEPOSIT, maximum=MAX_DEPOSIT):
    """Whole Rwandan francs only (RWF has no minor unit in everyday use)."""
    cleaned = re.sub(r"[,\s]", "", str(value or ""))
    if not re.fullmatch(r"\d{1,9}", cleaned):
        raise ValueError("Enter the amount in whole Rwandan francs, for example 5000.")
    amount = int(cleaned)
    if amount < minimum:
        raise ValueError(f"The minimum amount is {money(minimum)}.")
    if amount > maximum:
        raise ValueError(f"The maximum amount is {money(maximum)}.")
    return amount


def fee_percent(conn):
    try:
        return Decimal(get_setting(conn, "fee_percent", "5"))
    except Exception:
        return Decimal("5")


def split_fee(gross, pct):
    """Service fee (rounded half-up to a whole franc) and the net amount the student receives."""
    fee = int((Decimal(gross) * Decimal(pct) / Decimal(100)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    fee = min(fee, gross - 1)  # the student always receives at least 1 RWF
    return fee, gross - fee


# ---------------------------------------------------------------- phone numbers
def normalize_phone(raw):
    """Accepts 0788123456, 788123456, +250788123456, 250788123456 -> '0788123456' (or None)."""
    digits = re.sub(r"\D", "", str(raw or ""))
    if digits.startswith("250") and len(digits) == 12:
        digits = "0" + digits[3:]
    elif len(digits) == 9 and digits[0] == "7":
        digits = "0" + digits
    return digits if re.fullmatch(r"07[2389]\d{7}", digits) else None


def detect_network(phone):
    """MTN Rwanda: 078/079. Airtel Rwanda: 072/073."""
    return {"78": "MTN", "79": "MTN", "72": "AIRTEL", "73": "AIRTEL"}.get(phone[1:3]) if phone else None


def mask_phone(p):
    return f"{p[:4]} *** {p[-3:]}" if p and len(p) >= 8 else (p or "")


def mask_email(e):
    if not e or "@" not in e:
        return e or ""
    name, domain = e.split("@", 1)
    return f"{name[:2]}{'*' * max(len(name) - 2, 1)}@{domain}"


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")

# ---------------------------------------------------------------- usernames & passwords
def norm_username(s):
    return " ".join(str(s or "").lower().split())


def first_name(full_name):
    parts = str(full_name or "").split()
    return parts[0] if parts else "User"


def default_password(full_name):
    """First name + 123 (e.g. 'Jean Claude Habimana' -> 'Jean123'). Must be changed at first login."""
    return first_name(full_name).capitalize() + "123"


def make_username(conn, full_name, school_id=None):
    base = norm_username(full_name)
    candidate, i = base, 2
    while True:
        if school_id is None:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username=? AND school_id IS NULL", (candidate,)
            ).fetchone()
        else:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username=? AND school_id=?", (candidate, school_id)
            ).fetchone()
        if not exists:
            return candidate
        candidate, i = f"{base} {i}", i + 1


def validate_new_password(new, current_full_name, old=None):
    if len(new) < 8:
        return "The new password must have at least 8 characters."
    if not (re.search(r"[A-Za-z]", new) and re.search(r"\d", new)):
        return "Use letters and at least one number in the new password."
    if old and new == old:
        return "The new password must be different from the current one."
    if new.lower() == default_password(current_full_name).lower():
        return "Choose a password that is not your default one."
    return None


# ---------------------------------------------------------------- OTP
OTP_TTL_MIN, OTP_MAX_ATTEMPTS, OTP_RESEND_SECONDS = 5, 5, 30


def _otp_hash(user_id, purpose, code):
    key = current_app.secret_key.encode()
    return hmac.new(key, f"{user_id}:{purpose}:{code}".encode(), hashlib.sha256).hexdigest()


def create_otp(conn, user, purpose, channel, destination):
    """Returns (code, None) or (None, error). The code is sent by the caller via deliver_otp()."""
    last = conn.execute("SELECT created_at FROM otp_codes WHERE user_id=? AND purpose=? ORDER BY id DESC LIMIT 1",
                        (user["id"], purpose)).fetchone()
    if last:
        age = (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") - datetime.strptime(last["created_at"], "%Y-%m-%d %H:%M:%S")).total_seconds()
        if age < OTP_RESEND_SECONDS:
            return None, f"Please wait {int(OTP_RESEND_SECONDS - age) + 1} seconds before requesting another code."
    conn.execute("UPDATE otp_codes SET used_at=? WHERE user_id=? AND purpose=? AND used_at IS NULL", (now(), user["id"], purpose))
    code = f"{secrets.randbelow(10**6):06d}"
    expires = (datetime.strptime(now(), "%Y-%m-%d %H:%M:%S") + timedelta(minutes=OTP_TTL_MIN)).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("""INSERT INTO otp_codes(user_id,purpose,channel,destination,code_hash,expires_at,created_at)
                    VALUES(?,?,?,?,?,?,?)""", (user["id"], purpose, channel, destination, _otp_hash(user["id"], purpose, code), expires, now()))
    return code, None


def verify_otp(conn, user_id, purpose, code):
    """Returns (ok, message, destination)."""
    row = conn.execute("""SELECT * FROM otp_codes WHERE user_id=? AND purpose=? AND used_at IS NULL
                          ORDER BY id DESC LIMIT 1""", (user_id, purpose)).fetchone()
    if not row or row["expires_at"] < now():
        return False, "That code has expired. Request a new one.", None
    if row["attempts"] >= OTP_MAX_ATTEMPTS:
        return False, "Too many wrong attempts. Request a new code.", None
    conn.execute("UPDATE otp_codes SET attempts=attempts+1 WHERE id=?", (row["id"],))
    expected = _otp_hash(user_id, purpose, re.sub(r"\D", "", code or ""))
    if not hmac.compare_digest(expected, row["code_hash"]):
        left = OTP_MAX_ATTEMPTS - row["attempts"] - 1
        return False, f"Incorrect code. {max(left, 0)} attempt(s) left.", None
    conn.execute("UPDATE otp_codes SET used_at=? WHERE id=?", (now(), row["id"]))
    return True, "", row["destination"]


# ---------------------------------------------------------------- delivery (email / SMS)
def dev_show_otp():
    return os.environ.get("EDUWALLET_DEV_SHOW_OTP", "1") == "1"


def deliver(channel, destination, subject, text):
    """Email goes through SMTP when EDUWALLET_SMTP_HOST is set; otherwise (development) it is logged.
    SMS needs a provider; plug it into _send_sms_via_provider(). Until then it is logged."""
    try:
        if channel == "email" and os.environ.get("EDUWALLET_SMTP_HOST"):
            msg = EmailMessage()
            msg["Subject"], msg["To"] = subject, destination
            msg["From"] = os.environ.get("EDUWALLET_SMTP_FROM", "EduWallet <no-reply@eduwallet.local>")
            msg.set_content(text)
            with smtplib.SMTP(os.environ["EDUWALLET_SMTP_HOST"], int(os.environ.get("EDUWALLET_SMTP_PORT", "587"))) as s:
                s.starttls()
                if os.environ.get("EDUWALLET_SMTP_USER"):
                    s.login(os.environ["EDUWALLET_SMTP_USER"], os.environ.get("EDUWALLET_SMTP_PASSWORD", ""))
                s.send_message(msg)
            return True
        if channel == "sms" and os.environ.get("EDUWALLET_SMS_PROVIDER", "console") != "console":
            return _send_sms_via_provider(destination, text)
    except Exception:
        log.exception("Delivery failed (%s)", channel)
        return False
    log.warning("[DEV %s -> %s] %s | %s", channel.upper(), destination, subject, text)
    return True


def _send_sms_via_provider(destination, text):
    """Send SMS via the configured provider. Currently supports Africa's Talking."""
    provider = (os.environ.get("EDUWALLET_SMS_PROVIDER") or "console").strip().lower()
    if provider in ("africas_talking", "africastalking", "at"):
        return _send_sms_africas_talking(destination, text)
    log.warning("Unknown SMS provider %r — SMS not sent", provider)
    return False


def _send_sms_africas_talking(destination, text):
    """Send one SMS through Africa's Talking (sandbox or live)."""
    import json
    from urllib import request as urlrequest
    from urllib.error import HTTPError, URLError

    username = os.environ.get("EDUWALLET_AT_USERNAME", "").strip()
    api_key = os.environ.get("EDUWALLET_AT_API_KEY", "").strip()
    env = (os.environ.get("EDUWALLET_AT_ENV") or "sandbox").strip().lower()
    sender_id = os.environ.get("EDUWALLET_AT_SENDER_ID", "").strip()  # optional shortcode / sender ID

    if not username or not api_key:
        log.error("Africa's Talking: EDUWALLET_AT_USERNAME or EDUWALLET_AT_API_KEY is missing")
        return False

    # Normalise Rwanda numbers to +250...
    phone = re.sub(r"\D", "", destination or "")
    if phone.startswith("0") and len(phone) == 10:
        phone = "250" + phone[1:]
    if not phone.startswith("+"):
        phone = "+" + phone

    if env == "sandbox":
        url = "https://api.sandbox.africastalking.com/version1/messaging"
    else:
        url = "https://api.africastalking.com/version1/messaging"

    data = {
        "username": username,
        "to": phone,
        "message": text,
    }
    if sender_id:
        data["from"] = sender_id

    body = "&".join(f"{k}={urlrequest.quote(str(v))}" for k, v in data.items()).encode("utf-8")
    req = urlrequest.Request(url, data=body, method="POST")
    req.add_header("Accept", "application/json")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("apiKey", api_key)

    try:
        with urlrequest.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        # Success shape: {"SMSMessageData": {"Recipients": [{"statusCode": 101, ...}]}}
        recipients = (payload.get("SMSMessageData") or {}).get("Recipients") or []
        if recipients and int(recipients[0].get("statusCode", 0)) in (100, 101, 102):
            log.info("Africa's Talking SMS OK to %s", phone)
            return True
        log.warning("Africa's Talking unexpected response for %s: %s", phone, payload)
        return False
    except HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        log.error("Africa's Talking HTTP %s: %s", e.code, err_body)
        return False
    except (URLError, Exception) as e:
        log.exception("Africa's Talking request failed: %s", e)
        return False


def send_otp(conn, user, purpose, channel, destination):
    """Create + deliver an OTP. Returns (ok, message, dev_code)."""
    code, err = create_otp(conn, user, purpose, channel, destination)
    if err:
        return False, err, None
    sent = deliver(channel, destination, "Your EduWallet verification code",
                   f"Your EduWallet code is {code}. It expires in {OTP_TTL_MIN} minutes. Never share it with anyone.")
    if not sent:
        return False, "We could not send the code. Please try again shortly.", None
    where = mask_email(destination) if channel == "email" else mask_phone(destination)
    return True, f"A 6-digit code was sent to {where}.", (code if dev_show_otp() else None)


# ---------------------------------------------------------------- mobile-money gateway
@dataclass
class PaymentResult:
    ok: bool
    reference: str = ""
    error: str = ""


class SimulatedGateway:
    """Demo gateway: always succeeds, no real money moves. Replace with a live gateway before real use."""
    live = False

    def charge(self, provider, phone, amount, reference):
        return PaymentResult(True, "SIM-" + secrets.token_hex(5).upper())


class LiveGateway:
    """Hook for real MTN MoMo (Collections 'requesttopay') / Airtel Money (Collections) integration.
    Needs merchant credentials from MTN Rwanda / Airtel Rwanda and an asynchronous callback handler,
    because the parent approves the payment with a PIN on their own phone."""
    live = True

    def charge(self, provider, phone, amount, reference):
        raise NotImplementedError("Live mobile-money integration is not configured yet.")


def get_gateway():
    return LiveGateway() if os.environ.get("EDUWALLET_GATEWAY", "simulated") == "live" else SimulatedGateway()


# ---------------------------------------------------------------- notifications
def notify(conn, user_id, kind, title, body, tx_id=None):
    conn.execute("INSERT INTO notifications(user_id,kind,title,body,tx_id,created_at) VALUES(?,?,?,?,?,?)",
                 (user_id, kind, title, body, tx_id, now()))


def log_sms(conn, phone, body, purpose="", related_user_id=None):
    """Record an outbound SMS (real delivery still goes through _send_sms_via_provider)."""
    conn.execute(
        "INSERT INTO sms_log(phone,body,purpose,related_user_id,created_at,delivered) VALUES(?,?,?,?,?,0)",
        (phone, body[:500], purpose, related_user_id, now()),
    )
    # Attempt real send when configured; otherwise console log
    try:
        if os.environ.get("EDUWALLET_SMS_PROVIDER", "console") != "console":
            _send_sms_via_provider(phone, body)
            conn.execute("UPDATE sms_log SET delivered=1 WHERE id=(SELECT MAX(id) FROM sms_log)")
        else:
            log.info("SMS to %s [%s]: %s", phone, purpose, body)
    except Exception as e:
        log.warning("SMS delivery failed for %s: %s", phone, e)


def notify_parent_of_request(conn, parent_id, student_name, amount_str, tx_id):
    """In-app notification + SMS to the parent's verified phone (point 17)."""
    body = f"{student_name} has requested to withdraw {amount_str} from EduWallet."
    notify(conn, parent_id, "withdrawal_request", "Withdrawal request", body, tx_id)
    parent = conn.execute("SELECT phone, phone_verified FROM users WHERE id=?", (parent_id,)).fetchone()
    if parent and parent["phone"]:
        log_sms(conn, parent["phone"], f"EduWallet: {body} Open the app to review.", "withdrawal_request", parent_id)


# ---------------------------------------------------------------- bulk import
HEADER_ALIASES = {
    "student_name": {"student name", "student", "student full name", "student names", "student s name", "name", "names", "full name", "student_name"},
    "student_email": {"student email", "student e mail", "email", "e mail", "student mail", "student_email"},
    "student_code": {"student code", "code", "student id", "reg no", "registration number", "student_code"},
    "parent_name": {"parent name", "parent", "parent full name", "parent names", "guardian", "guardian name", "parent s name", "parent_name"},
    "parent_phone": {"parent phone", "phone", "parent number", "mobile", "parent mobile", "phone number", "momo number",
                     "mtn airtel number", "airtel mtn number", "parent mtn airtel number", "parent_phone", "parent phone number", "mobile number"},
    "parent_network": {"network", "parent network", "provider", "mobile network", "mtn airtel", "wallet", "parent_network"},
}
TEMPLATE_HEADERS = ["student_name", "student_email", "student_code", "parent_name", "parent_phone", "parent_network"]
SAMPLE_ROWS = [
    ["Uwase Aline Marie", "aline.uwase@example.com", "", "Mukamana Chantal", "0788123456", "MTN"],
    ["Habimana Eric", "", "", "Habimana Jean Claude", "0722345678", "AIRTEL"],
    ["Habimana Divine", "", "", "Habimana Jean Claude", "0722345678", "AIRTEL"],
]


def _canon_header(h):
    key = " ".join(re.sub(r"[^a-z0-9]+", " ", str(h or "").lower()).split())
    for canon, names in HEADER_ALIASES.items():
        if key in {" ".join(re.sub(r"[^a-z0-9]+", " ", n).split()) for n in names}:
            return canon
    return None


def parse_table(rows):
    """rows: list of lists (first row = headers) -> list of dicts keyed by canonical column names."""
    rows = [r for r in rows if any(str(c or "").strip() for c in r)]
    if not rows:
        raise ValueError("The list is empty.")
    cols = [_canon_header(h) for h in rows[0]]
    for needed in ("student_name", "parent_name", "parent_phone"):
        if needed not in cols:
            raise ValueError("The first row must contain column headers including: student name, parent name and parent phone "
                             "(MTN/Airtel number). Download the template to see the expected format.")
    out = []
    for i, r in enumerate(rows[1:], start=2):
        d = {c: str(v if v is not None else "").strip() for c, v in zip(cols, r) if c}
        d["_row"] = i
        out.append(d)
    if not out:
        raise ValueError("The list has headers but no data rows.")
    if len(out) > 2000:
        raise ValueError("Please import at most 2,000 rows at a time.")
    return out


def _text_to_rows(text):
    sample = text[:2048]
    delim = max([",", ";", "\t"], key=sample.count)
    return list(csv.reader(io.StringIO(text), delimiter=delim))


def parse_upload(file_storage, pasted_text):
    if file_storage and file_storage.filename:
        name = file_storage.filename.lower()
        raw = file_storage.read()
        if name.endswith((".xlsx", ".xlsm")):
            from openpyxl import load_workbook
            ws = load_workbook(io.BytesIO(raw), read_only=True, data_only=True).active
            return parse_table([list(r) for r in ws.iter_rows(values_only=True)])
        if name.endswith((".csv", ".txt", ".tsv")):
            try:
                text = raw.decode("utf-8-sig")
            except UnicodeDecodeError:
                text = raw.decode("latin-1")
            return parse_table(_text_to_rows(text))
        raise ValueError("Upload an Excel (.xlsx) or CSV (.csv) file, or paste the list into the box.")
    if (pasted_text or "").strip():
        return parse_table(_text_to_rows(pasted_text.strip()))
    raise ValueError("Upload a file or paste a list first.")


def template_csv():
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(TEMPLATE_HEADERS)
    w.writerows(SAMPLE_ROWS)
    return buf.getvalue()


def _next_student_code(conn):
    rows = conn.execute(
        "SELECT student_code FROM students WHERE student_code LIKE 'STU-%'"
    ).fetchall()
    max_n = 0
    for r in rows:
        code = r["student_code"] if isinstance(r, dict) else r[0]
        try:
            max_n = max(max_n, int(str(code).replace("STU-", "")))
        except (TypeError, ValueError):
            pass
    return f"STU-{max_n + 1:04d}"


def _num_from_student_code(code):
    """STU-0001 -> 0001"""
    code = (code or "").upper().replace(" ", "")
    if code.startswith("STU-"):
        return code[4:]
    digits = "".join(ch for ch in code if ch.isdigit())
    return digits.zfill(4) if digits else "0000"


def parent_code_for_student(conn, student_code, secondary=False):
    """Primary parent PR-0001, second parent PRR-0001 (same number as student)."""
    num = _num_from_student_code(student_code)
    prefix = "PRR" if secondary else "PR"
    return f"{prefix}-{num}"


def create_student_with_parent(conn, *, student_name, parent_name, parent_phone, student_email=None,
                               student_code=None, created_by=None, school_id=None):
    """Creates the student account (+ wallet) and the parent account together (or links an existing parent
    with the same phone number). Parent login code is PR-#### matching the student STU-####."""
    student_name, parent_name = " ".join(student_name.split()), " ".join(parent_name.split())
    if len(student_name) < 3 or len(parent_name) < 3:
        raise ValueError("Student name and parent name are required (full names).")
    phone = normalize_phone(parent_phone)
    if not phone:
        raise ValueError(f"'{parent_phone}' is not a valid MTN or Airtel Rwanda number (07[8|9|2|3]XXXXXXX).")
    email = (student_email or "").strip().lower() or None
    if email and not EMAIL_RE.match(email):
        raise ValueError(f"'{student_email}' is not a valid e-mail address.")
    code = (student_code or "").strip().upper() or None
    if code and conn.execute("SELECT 1 FROM students WHERE student_code=?", (code,)).fetchone():
        raise ValueError(f"Student code {code} already exists.")
    code = code or _next_student_code(conn)

    if school_id:
        parent = conn.execute(
            "SELECT * FROM users WHERE role='parent' AND school_id=? AND phone=?",
            (school_id, phone),
        ).fetchone()
    else:
        parent = conn.execute(
            "SELECT * FROM users WHERE role='parent' AND school_id IS NULL AND phone=?",
            (phone,),
        ).fetchone()
    parent_created = False
    if parent is None:
        pcode = parent_code_for_student(conn, code, secondary=False).lower()
        if conn.execute("SELECT 1 FROM users WHERE username=? AND school_id=?", (pcode, school_id)).fetchone():
            pcode = make_username(conn, pcode, school_id)
        cur = conn.execute(
            """INSERT INTO users(full_name,username,password_hash,role,school_id,phone,network,must_change_password,created_at)
               VALUES(?,?,?,'parent',?,?,?,1,?)""",
            (parent_name, pcode, generate_password_hash(default_password(parent_name)),
             school_id, phone, detect_network(phone), now()),
        )
        pid = cur.lastrowid
        if not pid:
            parent = conn.execute(
                "SELECT * FROM users WHERE role='parent' AND phone=? AND school_id=? ORDER BY id DESC LIMIT 1",
                (phone, school_id),
            ).fetchone()
        else:
            parent = conn.execute("SELECT * FROM users WHERE id=?", (pid,)).fetchone()
        parent_created = True

    dup = conn.execute(
        """SELECT 1 FROM users u JOIN students s ON s.user_id=u.id
           WHERE u.role='student' AND lower(u.full_name)=lower(?) AND s.parent_id=?""",
        (student_name, parent["id"]),
    ).fetchone()
    if dup:
        raise ValueError("This student is already registered under the same parent.")

    student_username = code.lower()
    if conn.execute(
        "SELECT 1 FROM users WHERE username=? AND school_id=?", (student_username, school_id)
    ).fetchone():
        raise ValueError(f"Student code {code} is already used as a login username.")
    cur = conn.execute(
        """INSERT INTO users(full_name,username,password_hash,role,school_id,email,must_change_password,created_at)
           VALUES(?,?,?,'student',?,?,1,?)""",
        (student_name, student_username, generate_password_hash(default_password(student_name)),
         school_id, email, now()),
    )
    sid = cur.lastrowid
    if not sid:
        row = conn.execute(
            "SELECT id FROM users WHERE role='student' AND lower(full_name)=lower(?) AND school_id=? ORDER BY id DESC LIMIT 1",
            (student_name, school_id),
        ).fetchone()
        sid = row["id"] if row else None
    if not sid:
        raise ValueError("Could not create student account. Please try again.")
    conn.execute("INSERT INTO students(user_id,student_code,parent_id) VALUES(?,?,?)", (sid, code, parent["id"]))
    conn.execute("INSERT INTO wallets(user_id,balance) VALUES(?,0)", (sid,))
    try:
        conn.execute(
            "INSERT INTO student_guardians(student_id,parent_id,is_primary,created_at) VALUES(?,?,1,?)",
            (sid, parent["id"], now()),
        )
    except Exception:
        pass
    student = conn.execute("SELECT * FROM users WHERE id=?", (sid,)).fetchone()
    return student, code, parent, parent_created


def create_additional_parent(conn, *, parent_name, parent_phone, student_user_id, school_id=None):
    """Register a second parent (PRR-####) and link them to an existing student."""
    parent_name = " ".join((parent_name or "").split())
    if len(parent_name) < 3:
        raise ValueError("Parent full name is required.")
    phone = normalize_phone(parent_phone)
    if not phone:
        raise ValueError(f"'{parent_phone}' is not a valid MTN or Airtel Rwanda number.")
    st = conn.execute(
        """SELECT s.user_id, s.student_code, s.parent_id, u.school_id
           FROM students s JOIN users u ON u.id=s.user_id WHERE s.user_id=?""",
        (student_user_id,),
    ).fetchone()
    if not st:
        raise ValueError("Student not found.")
    school_id = school_id or st["school_id"]
    existing = conn.execute(
        "SELECT * FROM users WHERE role='parent' AND school_id=? AND phone=?",
        (school_id, phone),
    ).fetchone()
    if existing:
        parent = existing
        parent_created = False
    else:
        pcode = parent_code_for_student(conn, st["student_code"], secondary=True).lower()
        if conn.execute("SELECT 1 FROM users WHERE username=? AND school_id=?", (pcode, school_id)).fetchone():
            pcode = make_username(conn, pcode, school_id)
        cur = conn.execute(
            """INSERT INTO users(full_name,username,password_hash,role,school_id,phone,network,must_change_password,created_at)
               VALUES(?,?,?,'parent',?,?,?,1,?)""",
            (parent_name, pcode, generate_password_hash(default_password(parent_name)),
             school_id, phone, detect_network(phone), now()),
        )
        pid = cur.lastrowid
        if not pid:
            parent = conn.execute(
                "SELECT * FROM users WHERE role='parent' AND phone=? AND school_id=? ORDER BY id DESC LIMIT 1",
                (phone, school_id),
            ).fetchone()
        else:
            parent = conn.execute("SELECT * FROM users WHERE id=?", (pid,)).fetchone()
        parent_created = True
    link = conn.execute(
        "SELECT 1 FROM student_guardians WHERE student_id=? AND parent_id=?",
        (student_user_id, parent["id"]),
    ).fetchone()
    if not link:
        conn.execute(
            "INSERT INTO student_guardians(student_id,parent_id,is_primary,created_at) VALUES(?,?,0,?)",
            (student_user_id, parent["id"], now()),
        )
    if not st["parent_id"]:
        conn.execute("UPDATE students SET parent_id=? WHERE user_id=?", (parent["id"], student_user_id))
    return parent, parent_created, st["student_code"]



def import_accounts(conn, rows, admin_id, school_id=None):
    created, skipped = [], []
    for r in rows:
        try:
            if r.get("parent_network"):
                given = r["parent_network"].upper().replace(" RWANDA", "").strip()
                given = "AIRTEL" if given.startswith("AIR") else ("MTN" if given.startswith("MTN") else None)
                detected = detect_network(normalize_phone(r.get("parent_phone")))
                if given and detected and given != detected:
                    raise ValueError(f"The number belongs to {detected}, but the list says {given}.")
            student, code, parent, parent_created = create_student_with_parent(
                conn, student_name=r.get("student_name", ""), parent_name=r.get("parent_name", ""),
                parent_phone=r.get("parent_phone", ""), student_email=r.get("student_email"),
                student_code=r.get("student_code"), school_id=school_id,
            )
        except ValueError as e:
            skipped.append({"row": r["_row"], "name": r.get("student_name") or "(blank)", "reason": str(e)})
            continue
        created.append({"role": "Student", "name": student["full_name"], "username": student["username"],
                        "password": default_password(student["full_name"]), "code": code, "phone": "", "note": f"Linked to {parent['full_name']}"})
        if parent_created:
            created.append({"role": "Parent", "name": parent["full_name"], "username": parent["username"],
                            "password": default_password(parent["full_name"]), "code": "", "phone": parent["phone"],
                            "note": f"{parent['network']} {parent['phone']}"})
    audit(conn, admin_id, "import", f"{len(created)} accounts created, {len(skipped)} rows skipped")
    return created, skipped


# ---------------------------------------------------------------- statistics
def _days_back(n):
    today = datetime.strptime(now()[:10], "%Y-%m-%d")
    return [(today - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(n - 1, -1, -1)]


def _sum(conn, sql, *args):
    # Works with both tuple rows (SQLite) and dict rows (Postgres)
    row = conn.execute(sql, args).fetchone()
    if row is None:
        return 0
    if isinstance(row, dict):
        return next(iter(row.values())) or 0
    return row[0] or 0


def daily_series(conn, days):
    labels = _days_back(days)
    start = labels[0]
    dep, wd, fee = ({d: 0 for d in labels} for _ in range(3))
    for r in conn.execute("""SELECT LEFT(completed_at,10) d, kind, SUM(gross_amount) gross, SUM(net_amount) net, SUM(fee_amount) fee
                             FROM transactions WHERE status='completed' AND LEFT(completed_at,10)>=? GROUP BY d, kind""", (start,)):
        if r["kind"] == "deposit":
            dep[r["d"]], fee[r["d"]] = r["gross"], r["fee"]
        else:
            wd[r["d"]] = r["net"]
    return {"labels": [d[5:] for d in labels], "deposits": [dep[d] for d in labels],
            "withdrawals": [wd[d] for d in labels], "fees": [fee[d] for d in labels]}


def _pct_change(cur, prev):
    if prev == 0:
        return None if cur == 0 else 100.0
    return round((cur - prev) / prev * 100, 1)


def admin_stats(conn):
    today = now()[:10]
    wk = _days_back(7)[0]
    prev_wk = _days_back(14)[0]
    month = today[:7]
    s = {
        "students": _sum(conn, "SELECT COUNT(*) FROM users WHERE role='student' AND active=1"),
        "parents": _sum(conn, "SELECT COUNT(*) FROM users WHERE role='parent' AND active=1"),
        "users": _sum(conn, "SELECT COUNT(*) FROM users"),
        "float": _sum(conn, "SELECT COALESCE(SUM(balance),0) FROM wallets"),
        "pending": _sum(conn, "SELECT COUNT(*) FROM transactions WHERE status='pending'"),
        "fees_total": _sum(conn, "SELECT COALESCE(SUM(fee_amount),0) FROM transactions WHERE status='completed'"),
        "fees_month": _sum(conn, "SELECT COALESCE(SUM(fee_amount),0) FROM transactions WHERE status='completed' AND LEFT(completed_at,7)=?", month),
        "fees_week": _sum(conn, "SELECT COALESCE(SUM(fee_amount),0) FROM transactions WHERE status='completed' AND LEFT(completed_at,10)>=?", wk),
        "dep_today": _sum(conn, "SELECT COALESCE(SUM(gross_amount),0) FROM transactions WHERE kind='deposit' AND status='completed' AND LEFT(completed_at,10)=?", today),
        "dep_week": _sum(conn, "SELECT COALESCE(SUM(gross_amount),0) FROM transactions WHERE kind='deposit' AND status='completed' AND LEFT(completed_at,10)>=?", wk),
        "wd_week": _sum(conn, "SELECT COALESCE(SUM(net_amount),0) FROM transactions WHERE kind='withdrawal' AND status='completed' AND LEFT(completed_at,10)>=?", wk),
        "never_logged_in": _sum(conn, "SELECT COUNT(*) FROM users WHERE role IN ('student','parent') AND last_login_at IS NULL AND active=1"),
        "unread_messages": _sum(conn, "SELECT COUNT(*) FROM contact_messages WHERE handled=0"),
    }
    prev_dep = _sum(conn, """SELECT COALESCE(SUM(gross_amount),0) FROM transactions WHERE kind='deposit' AND status='completed'
                             AND LEFT(completed_at,10)>=? AND LEFT(completed_at,10)<?""", prev_wk, wk)
    providers = [_as_dict(r) for r in conn.execute("""SELECT provider, COUNT(*) n, SUM(gross_amount) total FROM transactions
                 WHERE kind='deposit' AND status='completed' AND provider IS NOT NULL GROUP BY provider""")]
    last_backup = conn.execute("SELECT created_at FROM audit_log WHERE action LIKE 'backup%' ORDER BY id DESC LIMIT 1").fetchone()
    s["last_backup"] = last_backup["created_at"] if last_backup else None

    insights = []
    change = _pct_change(s["dep_week"], prev_dep)
    if s["dep_week"] == 0 and prev_dep == 0:
        insights.append(("info", "No deposits have been recorded in the last 14 days."))
    elif change is None:
        pass
    elif change >= 0:
        insights.append(("good", f"Deposits this week are {money(s['dep_week'])}, up {change}% on the previous week."))
    else:
        insights.append(("warn", f"Deposits this week are {money(s['dep_week'])}, down {abs(change)}% on the previous week."))
    if s["fees_week"]:
        insights.append(("good", f"The service fee earned over the last 7 days is {money(s['fees_week'])}."))
    if s["pending"]:
        insights.append(("warn", f"{s['pending']} withdrawal request(s) are waiting for the patron."))
    if providers:
        top = max(providers, key=lambda p: p["total"] or 0)
        insights.append(("info", f"{'MTN' if top['provider']=='MTN' else 'Airtel'} is the most used mobile wallet ({money(top['total'])} deposited)."))
    if s["never_logged_in"]:
        insights.append(("info", f"{s['never_logged_in']} imported account(s) have not logged in yet."))
    if s["last_backup"] is None:
        insights.append(("warn", "No backup has been taken yet. Download or save one below."))
    elif s["last_backup"][:10] < _days_back(7)[0]:
        insights.append(("warn", f"The last backup was on {s['last_backup'][:10]}. Take a fresh one."))
    s["insights"] = insights
    s["providers"] = providers
    return s


def _as_dict(r):
    if r is None:
        return {}
    if isinstance(r, dict):
        return dict(r)
    try:
        return dict(r)
    except Exception:
        return {}


def patron_week(conn):
    start = _days_back(7)[0]
    where = "status='completed' AND LEFT(completed_at,10)>=?"
    wt = "t.status='completed' AND LEFT(t.completed_at,10)>=?"
    w = {
        "deposit_count": _sum(conn, f"SELECT COUNT(*) FROM transactions WHERE kind='deposit' AND {where}", start),
        "deposit_total": _sum(conn, f"SELECT COALESCE(SUM(gross_amount),0) FROM transactions WHERE kind='deposit' AND {where}", start),
        "deposit_net": _sum(conn, f"SELECT COALESCE(SUM(net_amount),0) FROM transactions WHERE kind='deposit' AND {where}", start),
        "withdrawal_count": _sum(conn, f"SELECT COUNT(*) FROM transactions WHERE kind='withdrawal' AND {where}", start),
        "withdrawal_total": _sum(conn, f"SELECT COALESCE(SUM(net_amount),0) FROM transactions WHERE kind='withdrawal' AND {where}", start),
        "rejected": _sum(conn, "SELECT COUNT(*) FROM transactions WHERE status='rejected' AND LEFT(reviewed_at,10)>=?", start),
        "active_students": _sum(conn, f"SELECT COUNT(DISTINCT wallet_user_id) FROM transactions WHERE {where}", start),
        "active_parents": _sum(conn, f"SELECT COUNT(DISTINCT actor_user_id) FROM transactions WHERE kind='deposit' AND {where}", start),
    }
    reviewed = w["withdrawal_count"] + w["rejected"]
    w["approval_rate"] = round(w["withdrawal_count"] / reviewed * 100) if reviewed else None
    w["top_students"] = [_as_dict(r) for r in conn.execute(f"""
        SELECT u.full_name, s.student_code, COUNT(*) n, SUM(t.net_amount) volume,
               SUM(CASE WHEN t.kind='withdrawal' THEN t.net_amount ELSE 0 END) withdrawn
        FROM transactions t JOIN users u ON u.id=t.wallet_user_id JOIN students s ON s.user_id=u.id
        WHERE {wt}
        GROUP BY t.wallet_user_id, u.full_name, s.student_code
        ORDER BY n DESC, volume DESC LIMIT 5""", (start,))]
    w["top_parents"] = [_as_dict(r) for r in conn.execute(f"""
        SELECT u.full_name, u.network, COUNT(*) n, SUM(t.gross_amount) total
        FROM transactions t JOIN users u ON u.id=t.actor_user_id
        WHERE t.kind='deposit' AND {wt}
        GROUP BY t.actor_user_id, u.full_name, u.network
        ORDER BY n DESC, total DESC LIMIT 5""", (start,))]
    series = daily_series(conn, 7)
    w["series"] = series
    if any(series["deposits"]) or any(series["withdrawals"]):
        busiest = max(range(7), key=lambda i: series["deposits"][i] + series["withdrawals"][i])
        w["busiest_day"] = series["labels"][busiest]
    else:
        w["busiest_day"] = None
    count = w["deposit_count"] + w["withdrawal_count"]
    w["avg_tx"] = round((w["deposit_total"] + w["withdrawal_total"]) / count) if count else 0
    w["start"], w["end"] = start, now()[:10]
    return w
