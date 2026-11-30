# EduWallet v3 — Multi-school School Wallet

Flask + SQLite. Parents deposit via MTN Rwanda / Airtel Rwanda, students request withdrawals, the school patron approves, school admins manage users, and the **platform superadmin** manages schools.

## Run

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py app.py
```

Open http://127.0.0.1:5000  
Pages load Tailwind, Chart.js and Google Fonts from CDN (internet required in the browser).

### First logins

| Who | School | Username | Password |
|-----|--------|----------|----------|
| **Platform owner (you)** | *(none)* | `superadmin` | `super123` |
| Demo school admin | Kigali Demo Secondary School | `admin` | `admin123` |
| Demo school patron | same | `patron` | `patron123` |

School admin/patron must change password on first login. Then use **Admin → Import list** with `sample_import.csv`.

On the login page, **search and select the school** before entering username/password (prevents cross-school login errors). Superadmin leaves the school field empty.

---

## All 19 improvement points

| # | Feature |
|---|---------|
| 1, 11 | Tailwind UI, animated responsive navbar |
| 2, 6 | Bulk import creates student + parent together; parent phone linked |
| 3 | Username = full name; password = Firstname123; forced change |
| 4 | Structured schema (schools, users, students, wallets, tx, notifications, otp, sms_log, audit) |
| 5 | Parent picks MTN or Airtel on deposit |
| 7 | Admin KPIs, charts, insights, backup (.db / CSV zip / server) |
| 8 | OTP: email (students) / SMS (parents); optional 2FA in Security |
| 9 | 5% service fee on deposits (editable); student receives net |
| 10 | Patron weekly summary, top students/parents |
| 12 | Landing + mission + contact + matching footer |
| 13 | Centered green-tick success pop-ups |
| 14 | Parent sees request while online; student notified when parent views it |
| **15** | **Page loader**: connection quality 1–5, 3 animated dots, blurred screen, 3–5 s |
| **16** | **External depositors**: patron links a phone to a student; that number can fund the wallet |
| **17** | **Request alerts**: in-app notification + SMS to parent MTN/Airtel number |
| **18** | **Multi-school login**: search box for school before credentials |
| **19** | **Superadmin** creates schools + school admin & patron with temp passwords |

---

## Production notes

* Payments are **simulated** until you wire `services.py` → `LiveGateway` (MTN MoMo / Airtel Money).
* SMS/email OTP: configure SMTP and an SMS provider; until then codes are logged / shown in dev.
* Set `EDUWALLET_SECRET`, `EDUWALLET_HTTPS=1`, and serve behind a production WSGI server.
