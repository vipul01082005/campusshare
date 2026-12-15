# 🎒 CampusShare

A hyper-local, zero-fee peer-to-peer resource sharing app for closed communities such as university campuses and residential societies. Students can lend and borrow calculators, Arduinos, textbooks, sports gear, camera accessories and repair tools, with safeguards against double-booking and disputes.

Built with **Flask + SQLite + Pico.css**. No Node, no Docker, no build step, and everything runs with a single command.

---

## Features

| Area | What you get |
|---|---|
| **Identity** | Sign up / log in / log out. Registration is limited to whitelisted institutional email domains. Hostel/Block tagging. |
| **Trust & Karma** | Trust score (0-100, starts at 50) and a Karma ledger that update automatically after each exchange. |
| **Inventory** | List items with photo, category, condition tag and max borrow duration. Text search, category filter, and "same block" proximity filter. |
| **Availability** | Each item page shows the dates already locked by confirmed bookings. |
| **Booking engine** | `PENDING → RESERVED → ACTIVE_LOAN → COMPLETED` (plus `REJECTED` / `CANCELLED`). |
| **Handover protocol** | 4-digit OTP **and** a condition photo are required at both pickup and return. |
| **Reputation** | Bilateral 1-5 star ratings after completion, which feed back into trust scores. |
| **Overdue flags** | Active loans past their end date are highlighted on the dashboard and booking page. |
| **Privacy** | Room number and email stay masked until a booking reaches `RESERVED`. |

---

## Quick start

**Requirements:** Python 3.9+

```bash
cd campusshare
python3 -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt

# Optional: whitelist your institution's domains (default: campus.edu)
export ALLOWED_DOMAINS="iitk.ac.in,campus.edu"    # Windows: set ALLOWED_DOMAINS=iitk.ac.in,campus.edu

python app.py
```

Open **http://127.0.0.1:5000** and register with an email on an allowed domain.

The database (`campusshare.db`), the `uploads/` folder and a secret key file (`.secret_key`) are created automatically on first run.

### Trying it out with two users

The booking flow needs an owner and a borrower, so use two browser profiles (or one normal window and one private window):

1. Register **Alice** (`alice@campus.edu`) and **Bob** (`bob@campus.edu`).
2. As Alice, go to **List item** and publish a calculator.
3. As Bob, open the item, pick dates and **Send request**.
4. As Alice, open the request from the dashboard and **Approve**. Bob now sees his **pickup code**, and room/contact details unlock for both.
5. At the handover, Alice enters Bob's 4-digit code and uploads a condition photo, then clicks **Confirm pickup**. The status becomes `ACTIVE_LOAN`.
6. On return, Bob shows his **return code**. Alice enters it with a return photo and clicks **Confirm return**. The status becomes `COMPLETED`.
7. Both users can now leave a rating.

---

## Configuration

All settings are optional environment variables.

| Variable | Default | Purpose |
|---|---|---|
| `ALLOWED_DOMAINS` | `campus.edu` | Comma-separated list of permitted email domains. Subdomains match too (`cs.campus.edu` matches `campus.edu`). |
| `SECRET_KEY` | auto-generated into `.secret_key` | Flask session signing key. Set it explicitly in production. |
| `SESSION_COOKIE_SECURE` | off | Set to `1` when serving over HTTPS so cookies are never sent over plain HTTP. |

---

## Project structure

```text
campusshare/
├── app.py                 # Routes, DB schema + triggers, auth, CSRF, uploads
├── requirements.txt       # Flask>=3.0
├── templates/
│   ├── base.html          # Layout, nav, flash messages, error view
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html     # Trust, karma, requests, borrowings, listings
│   ├── items.html         # Search + filters
│   ├── item_new.html      # Create listing
│   ├── item_detail.html   # Availability + booking request form
│   └── booking.html       # Approve/reject, OTP handover, photos, rating
├── uploads/               # Created automatically (item and evidence photos)
├── campusshare.db         # Created automatically (SQLite)
└── .secret_key            # Created automatically if SECRET_KEY is unset
```

---

## How the core invariants are enforced

1. **Zero double-booking.** SQLite triggers (`bk_overlap_ins`, `bk_overlap_upd`) abort any insert or update that would create two overlapping `RESERVED` / `ACTIVE_LOAN` date ranges for the same item. The app also pre-checks and reports a friendly error.
2. **Identity isolation.** Registration validates the email format and checks its domain against `ALLOWED_DOMAINS` on the server.
3. **Evidence-backed handovers.** The `bk_evidence` trigger blocks a move to `ACTIVE_LOAN` or `COMPLETED` unless the matching photo and OTP exist. The route additionally verifies the submitted OTP (constant-time comparison, max 5 wrong attempts) and validates the uploaded image.
4. **Valid state machine.** The `bk_fsm` trigger rejects any status transition outside the allowed graph.
5. **Privacy by default.** Templates show room numbers and email addresses only when the booking status is `RESERVED`, `ACTIVE_LOAN` or `COMPLETED`, and only to the two parties.

### Booking lifecycle

```text
PENDING ──approve──▶ RESERVED ──pickup (OTP + photo)──▶ ACTIVE_LOAN ──return (OTP + photo)──▶ COMPLETED
   │                    │
   ├─reject─▶ REJECTED  └─cancel─▶ CANCELLED
   └─cancel─▶ CANCELLED
```

### Scoring rules

| Event | Effect |
|---|---|
| Account created | Trust 50, Karma 0 |
| Exchange completed | Owner +10 Karma, borrower +5 Karma |
| Returned on time | Borrower +2 Trust |
| Returned late | Borrower -5 Trust and -5 Karma |
| Rating received (1-5 stars) | Ratee's trust changes by `(score - 3) × 2` |

Trust is always clamped to 0-100.

---

## Security measures

- **Password hashing** with `werkzeug.security` (salted, never stored in plain text).
- **Parameterized SQL** for every query, with no string-built user input.
- **CSRF protection** with a per-session token required on every POST.
- **Session hardening**: HttpOnly, SameSite=Lax cookies, optional Secure flag, 8-hour lifetime, session reset on login.
- **Login throttling** of 8 failed attempts per 10 minutes per IP, plus a dummy hash check to reduce user-enumeration timing differences.
- **Input validation** on the server for every field (lengths, enums, date ranges, numeric bounds).
- **Upload safety**: files are verified by magic bytes (JPG/PNG/WEBP only), renamed to random UUIDs, limited to 3 MB, and served only through an authenticated route. Evidence photos are visible only to the two parties of a booking.
- **Response headers**: CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, strict referrer policy.
- **Jinja2 autoescaping** guards against XSS.

---

## Known limitations (post-MVP)

- **No email verification or reminders.** Sending OTP emails and overdue nudges requires an SMTP server, so overdue loans are flagged in the UI instead.
- **No item editing.** Delete and re-list instead.
- **Login throttling is in-memory**, so it resets on restart and isn't shared between processes. Use Redis or similar when scaling out.
- **Images are stored on local disk.** Swap `save_photo` for an S3-compatible upload for multi-server deployments.
- **Pico.css loads from a CDN**, so the UI needs internet access to be styled. Download the file and serve it locally for offline use.
- Not covered: multi-item carts, recurring bookings, ID verification, IoT lockers.

---

## Running in production

The built-in Flask server is for development. For real deployments:

```bash
pip install gunicorn
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export SESSION_COOKIE_SECURE=1
gunicorn -w 2 -b 0.0.0.0:8000 app:app
```

Put it behind an HTTPS reverse proxy (nginx, Caddy), back up `campusshare.db` and `uploads/` regularly, and consider PostgreSQL if you need higher write concurrency.

---

## Troubleshooting

| Problem | Fix |
|---|---|
| "Use your institutional email" on signup | Add your domain to `ALLOWED_DOMAINS` and restart the app. |
| "Invalid or missing CSRF token" | Cookies are blocked, or the session expired. Reload the page and retry. |
| Page looks unstyled | The Pico.css CDN is unreachable. Check your connection. |
| Photo rejected | The file must be a real JPG, PNG or WEBP under 3 MB. |
| Want a clean slate | Stop the app and delete `campusshare.db` and the `uploads/` contents. |
| Logged out after restarting | `SECRET_KEY` changed. Set a fixed one, or keep `.secret_key` in place. |

---

## License

Choose a license for your project (MIT is a common choice for community tools).