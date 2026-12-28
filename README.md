# EduWallet v4 — multi-school student wallet (Cloudflare + Supabase)

Flask app for Rwandan schools. Parents deposit via MTN / Airtel, students request withdrawals,
the school patron approves, school admins manage users and the school shop, and the platform
**superadmin** manages schools. English, French and Kinyarwanda UI, dark mode, photos, receipts, reports.

**Architecture**

```
Browser ──> Cloudflare Worker (src/index.js) ──> Cloudflare Container (Dockerfile: gunicorn + Flask)
                                                    ├── Supabase Postgres  (all data, via DATABASE_URL)
                                                    └── Cloudinary         (profile photos, optional)
```
The container's disk is temporary, so nothing important is stored on it.

---

## 1. Deploy (about 20 minutes)

### a) Supabase (database)
1. Create a project at supabase.com. In **SQL Editor**, run `supabase/rls_auto_enable.sql` once (locks the tables
   against Supabase's public API; the app itself is not affected).
2. Open **Connect** and copy the **Session pooler** connection string
   (`postgresql://postgres.<ref>:<password>@aws-0-<region>.pooler.supabase.com:5432/postgres`).
   Add `?sslmode=require` at the end. URL-encode special characters in the password.
   Don't use the *Direct* (IPv6-only on free plans) or *Transaction* (port 6543) strings.

### b) GitHub
Push this folder to a **private** repository (files at the repo root).

### c) Cloudflare
1. Dashboard → **Workers & Pages → Create → Import a repository** → choose the repo.
   Name: `eduwallet` (must match `name` in `wrangler.jsonc`). Root directory: `/`. Build command: empty.
   Deploy command: `npx wrangler deploy`.
2. Worker → **Settings → Variables and Secrets** → add these as **Secret**:

| Secret | Value |
|---|---|
| `DATABASE_URL` | Supabase Session pooler string (above) |
| `EDUWALLET_SECRET` | long random string (`openssl rand -hex 32`) |
| `EDUWALLET_SUPERADMIN_PASSWORD` | your first superadmin password |

3. Re-run the build (Deployments → Retry). The first deploy builds the Docker image and may take several minutes.
4. Open `https://eduwallet.<your-subdomain>.workers.dev/health` → expect `"database": true`.
5. Log in as `superadmin`, then create your schools from the dashboard.

Containers need a Cloudflare plan that includes them (check your Workers plan). Custom domain:
Worker → Settings → Domains & Routes.

### Optional secrets
`CLOUDINARY_CLOUD_NAME`, `CLOUDINARY_API_KEY`, `CLOUDINARY_API_SECRET` (photos — without them photos
are lost on restart), `EDUWALLET_SMS_PROVIDER`, `EDUWALLET_AT_USERNAME`, `EDUWALLET_AT_API_KEY`,
`EDUWALLET_AT_ENV`, `EDUWALLET_AT_SENDER_ID` (Africa's Talking SMS), `EDUWALLET_SMTP_HOST/PORT/USER/PASSWORD/FROM`
(email OTP), `EDUWALLET_BACKUP_TOKEN`, `EDUWALLET_REQUIRE_CONTACT_VERIFY`, `EDUWALLET_DEV_SHOW_OTP`.
The full list is in `src/index.js`. After changing a secret, redeploy so the container restarts.

---

## 2. Roles
- **Superadmin:** creates schools with their admin and patron, enters/exits a school, activates or deactivates schools.
- **School admin:** users, CSV import, shop, reports, fee, per-school CSV export.
- **Patron:** approves or rejects withdrawals, weekly summaries.
- **Parent:** deposits, sees requests. **Student:** wallet, withdrawal requests, shop.

New admin/patron/parent/student accounts must change their password on first login.
Bulk import: Admin → Import list (`sample_import.csv` shows the format).

## 3. Behaviour to know
- Payments are **simulated** (`EDUWALLET_GATEWAY` is not `live`). Real MTN MoMo / Airtel Money must be wired into `services.py`.
- `EDUWALLET_DEV_SHOW_OTP` shows OTP codes on screen by default. Set it to `0` once SMS/email delivery works.
- If `EDUWALLET_SUPERADMIN_PASSWORD` is missing on first start, a random password is generated and printed once in the logs.
- Whole-database backups are disabled (they would include every school). School admins get a CSV export of their own school only; use Supabase backups for the platform.
- The container sleeps after 30 idle minutes (`sleepAfter` in `src/index.js`); the next request wakes it.
- `wrangler` prints a deprecation notice about "legacy container scheduling". It doesn't block deployment.

## 4. Run locally
```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export EDUWALLET_SUPERADMIN_PASSWORD="choose-one"   # Windows: set ...
python app.py                   # http://127.0.0.1:5000, uses a local SQLite file
```
To use Postgres locally, also set `DATABASE_URL`. Never commit `.env`, `*.db`, `instance/` or student lists
(they are in `.gitignore`).

## 5. Layout
`app.py` routes · `db.py` database layer + schema · `services.py` payments/SMS/email · `cloud_storage.py` Cloudinary ·
`i18n.py` translations · `templates/`, `static/` UI · `Dockerfile` + `wrangler.jsonc` + `src/index.js` Cloudflare ·
`supabase/` SQL.
