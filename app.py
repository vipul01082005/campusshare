import hmac
import os
import random
import re
import secrets
import sqlite3
import time
import uuid
from datetime import date, datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE, "campusshare.db")
UPLOAD_DIR = os.path.join(BASE, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

ALLOWED_DOMAINS = [d.strip().lower() for d in
                   os.environ.get("ALLOWED_DOMAINS", "campus.edu").split(",") if d.strip()]
CATEGORIES = ["Academic Hardware", "Textbooks", "Sports & Fitness",
              "Event & Photography", "Repair Tools"]
CONDITIONS = ["New", "Good", "Fair", "Worn"]
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
TAG_RE = re.compile(r"^[\w\s\-/.]{1,30}$")
REVEAL = ("RESERVED", "ACTIVE_LOAN", "COMPLETED")   # privacy: contact details unlock here
MAX_OTP_ATTEMPTS = 5


def load_secret():
    env = os.environ.get("SECRET_KEY")
    if env:
        return env
    path = os.path.join(BASE, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret(),
    MAX_CONTENT_LENGTH=3 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
  block TEXT NOT NULL, room TEXT NOT NULL,
  trust INTEGER NOT NULL DEFAULT 50 CHECK(trust BETWEEN 0 AND 100),
  karma INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS items(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
  category TEXT NOT NULL, condition TEXT NOT NULL, max_days INTEGER NOT NULL,
  photo TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS bookings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  item_id INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
  borrower_id INTEGER NOT NULL REFERENCES users(id),
  start_date TEXT NOT NULL, end_date TEXT NOT NULL CHECK(end_date >= start_date),
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK(status IN
    ('PENDING','RESERVED','ACTIVE_LOAN','COMPLETED','REJECTED','CANCELLED')),
  pickup_otp TEXT, return_otp TEXT, otp_attempts INTEGER NOT NULL DEFAULT 0,
  pickup_photo TEXT, return_photo TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS ratings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  booking_id INTEGER NOT NULL REFERENCES bookings(id) ON DELETE CASCADE,
  rater_id INTEGER NOT NULL REFERENCES users(id),
  ratee_id INTEGER NOT NULL REFERENCES users(id),
  score INTEGER NOT NULL CHECK(score BETWEEN 1 AND 5), comment TEXT,
  UNIQUE(booking_id, rater_id));
CREATE TABLE IF NOT EXISTS karma_ledger(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  booking_id INTEGER, points INTEGER NOT NULL, reason TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);

-- Invariant 1: no overlapping RESERVED / ACTIVE_LOAN intervals (inclusive dates)
CREATE TRIGGER IF NOT EXISTS bk_overlap_ins BEFORE INSERT ON bookings
WHEN NEW.status IN ('RESERVED','ACTIVE_LOAN')
BEGIN SELECT RAISE(ABORT,'overlap') WHERE EXISTS(
  SELECT 1 FROM bookings WHERE item_id=NEW.item_id
  AND status IN ('RESERVED','ACTIVE_LOAN')
  AND start_date<=NEW.end_date AND end_date>=NEW.start_date); END;
CREATE TRIGGER IF NOT EXISTS bk_overlap_upd BEFORE UPDATE ON bookings
WHEN NEW.status IN ('RESERVED','ACTIVE_LOAN')
BEGIN SELECT RAISE(ABORT,'overlap') WHERE EXISTS(
  SELECT 1 FROM bookings WHERE item_id=NEW.item_id AND id<>NEW.id
  AND status IN ('RESERVED','ACTIVE_LOAN')
  AND start_date<=NEW.end_date AND end_date>=NEW.start_date); END;
-- Valid state machine only
CREATE TRIGGER IF NOT EXISTS bk_fsm BEFORE UPDATE OF status ON bookings
BEGIN SELECT RAISE(ABORT,'bad transition') WHERE NOT (
  OLD.status=NEW.status
  OR (OLD.status='PENDING' AND NEW.status IN ('RESERVED','REJECTED','CANCELLED'))
  OR (OLD.status='RESERVED' AND NEW.status IN ('ACTIVE_LOAN','CANCELLED'))
  OR (OLD.status='ACTIVE_LOAN' AND NEW.status='COMPLETED')); END;
-- Invariant 3: evidence photo + OTP issued before handover transitions
CREATE TRIGGER IF NOT EXISTS bk_evidence BEFORE UPDATE OF status ON bookings
WHEN (NEW.status='ACTIVE_LOAN' AND OLD.status<>'ACTIVE_LOAN'
      AND (NEW.pickup_photo IS NULL OR NEW.pickup_otp IS NULL))
  OR (NEW.status='COMPLETED' AND OLD.status<>'COMPLETED'
      AND (NEW.return_photo IS NULL OR NEW.return_otp IS NULL))
BEGIN SELECT RAISE(ABORT,'evidence required'); END;
"""


def init_db():
    with sqlite3.connect(DB_PATH) as c:
        c.executescript(SCHEMA)


init_db()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


# ---------- auth / csrf / headers ----------
def current_user():
    if "user" not in g:
        uid = session.get("uid")
        g.user = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
    return g.user


def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not hmac.compare_digest(sent, session.get("csrf", "x")):
            abort(400, "Invalid or missing CSRF token.")


@app.context_processor
def inject():
    return dict(csrf_token=csrf_token, me=current_user(), today=date.today().isoformat(),
                CATEGORIES=CATEGORIES, CONDITIONS=CONDITIONS, REVEAL=REVEAL)


@app.after_request
def headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "img-src 'self' data:; script-src 'self'")
    return resp


@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(413)
def errors(e):
    msg = "File too large (max 3 MB)." if e.code == 413 else getattr(e, "description", "Error")
    return render_template("base.html", error=msg, code=e.code), e.code


LOGIN_ATTEMPTS = {}


def too_many_logins(key):
    now = time.time()
    hits = [t for t in LOGIN_ATTEMPTS.get(key, []) if now - t < 600]
    LOGIN_ATTEMPTS[key] = hits
    return len(hits) >= 8


# ---------- helpers ----------
def domain_ok(email):
    dom = email.rsplit("@", 1)[-1]
    return any(dom == d or dom.endswith("." + d) for d in ALLOWED_DOMAINS)


def save_photo(f, required=False):
    if not f or not f.filename:
        if required:
            raise ValueError("A condition photo is required.")
        return None
    head = f.stream.read(12)
    f.stream.seek(0)
    if head.startswith(b"\xff\xd8\xff"):
        ext = "jpg"
    elif head.startswith(b"\x89PNG\r\n\x1a\n"):
        ext = "png"
    elif head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        ext = "webp"
    else:
        raise ValueError("Photo must be a genuine JPG, PNG or WEBP image.")
    name = f"{uuid.uuid4().hex}.{ext}"
    f.save(os.path.join(UPLOAD_DIR, name))
    return name


def parse_date(s):
    try:
        return date.fromisoformat(s)
    except (ValueError, TypeError):
        return None


def clamp(n, lo=0, hi=100):
    return max(lo, min(hi, n))


def load_booking(bid):
    b = db().execute("""
        SELECT b.*, i.title, i.owner_id, i.max_days,
               o.name AS owner_name, o.block AS owner_block, o.room AS owner_room, o.email AS owner_email,
               r.name AS bor_name, r.block AS bor_block, r.room AS bor_room, r.email AS bor_email
        FROM bookings b JOIN items i ON i.id=b.item_id
        JOIN users o ON o.id=i.owner_id JOIN users r ON r.id=b.borrower_id
        WHERE b.id=?""", (bid,)).fetchone()
    u = current_user()
    if not b or u["id"] not in (b["owner_id"], b["borrower_id"]):
        abort(404, "Booking not found.")
    return b


def add_karma(uid, bid, pts, reason):
    db().execute("UPDATE users SET karma=karma+? WHERE id=?", (pts, uid))
    db().execute("INSERT INTO karma_ledger(user_id,booking_id,points,reason) VALUES(?,?,?,?)",
                 (uid, bid, pts, reason))


def adjust_trust(uid, delta):
    row = db().execute("SELECT trust FROM users WHERE id=?", (uid,)).fetchone()
    if row:
        db().execute("UPDATE users SET trust=? WHERE id=?", (clamp(row["trust"] + delta), uid))


# ---------- auth routes ----------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if current_user() else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        name, email = f.get("name", "").strip(), f.get("email", "").strip().lower()
        block, room, pw = f.get("block", "").strip(), f.get("room", "").strip(), f.get("password", "")
        errs = []
        if not 2 <= len(name) <= 60:
            errs.append("Name must be 2-60 characters.")
        if not EMAIL_RE.match(email) or not domain_ok(email):
            errs.append("Use your institutional email (allowed: %s)." % ", ".join(ALLOWED_DOMAINS))
        if not TAG_RE.match(block):
            errs.append("Hostel/Block is required (letters, numbers, spaces, max 30).")
        if not TAG_RE.match(room):
            errs.append("Room number is required (max 30 characters).")
        if len(pw) < 8 or len(pw) > 128:
            errs.append("Password must be 8-128 characters.")
        if not errs:
            try:
                db().execute("INSERT INTO users(name,email,password_hash,block,room) VALUES(?,?,?,?,?)",
                             (name, email, generate_password_hash(pw), block, room))
                db().commit()
                flash("Account created. Please log in.", "ok")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                errs.append("That email is already registered.")
        for e in errs:
            flash(e, "err")
    return render_template("register.html", domains=ALLOWED_DOMAINS)


DUMMY_HASH = generate_password_hash("dummy-password")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        key = request.remote_addr
        if too_many_logins(key):
            flash("Too many attempts. Try again in a few minutes.", "err")
            return render_template("login.html")
        user = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        ok = check_password_hash(user["password_hash"] if user else DUMMY_HASH,
                                 request.form.get("password", ""))
        if user and ok:
            session.clear()
            session.permanent = True
            session["uid"] = user["id"]
            return redirect(url_for("dashboard"))
        LOGIN_ATTEMPTS.setdefault(key, []).append(time.time())
        flash("Invalid email or password.", "err")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- dashboard ----------
@app.route("/dashboard")
@login_required
def dashboard():
    u = current_user()
    my_items = db().execute("SELECT * FROM items WHERE owner_id=? ORDER BY id DESC", (u["id"],)).fetchall()
    incoming = db().execute("""SELECT b.*, i.title, r.name AS bor_name, r.block AS bor_block, r.trust AS bor_trust
        FROM bookings b JOIN items i ON i.id=b.item_id JOIN users r ON r.id=b.borrower_id
        WHERE i.owner_id=? ORDER BY b.id DESC""", (u["id"],)).fetchall()
    outgoing = db().execute("""SELECT b.*, i.title, o.name AS owner_name
        FROM bookings b JOIN items i ON i.id=b.item_id JOIN users o ON o.id=i.owner_id
        WHERE b.borrower_id=? ORDER BY b.id DESC""", (u["id"],)).fetchall()
    ledger = db().execute("SELECT * FROM karma_ledger WHERE user_id=? ORDER BY id DESC LIMIT 5",
                          (u["id"],)).fetchall()
    return render_template("dashboard.html", my_items=my_items, incoming=incoming,
                           outgoing=outgoing, ledger=ledger)


# ---------- items ----------
@app.route("/items")
@login_required
def items():
    q = request.args.get("q", "").strip()[:60]
    cat = request.args.get("category", "")
    same_block = request.args.get("same_block") == "1"
    sql = ("SELECT i.*, u.name AS owner_name, u.block AS owner_block, u.trust AS owner_trust "
           "FROM items i JOIN users u ON u.id=i.owner_id WHERE 1=1")
    args = []
    if q:
        sql += " AND (i.title LIKE ? OR i.description LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]
    if cat in CATEGORIES:
        sql += " AND i.category=?"
        args.append(cat)
    if same_block:
        sql += " AND LOWER(u.block)=LOWER(?)"
        args.append(current_user()["block"])
    rows = db().execute(sql + " ORDER BY i.id DESC LIMIT 100", args).fetchall()
    return render_template("items.html", rows=rows, q=q, cat=cat, same_block=same_block)


@app.route("/items/new", methods=["GET", "POST"])
@login_required
def item_new():
    if request.method == "POST":
        f = request.form
        title, desc = f.get("title", "").strip(), f.get("description", "").strip()
        cat, cond = f.get("category", ""), f.get("condition", "")
        try:
            max_days = int(f.get("max_days", ""))
        except ValueError:
            max_days = 0
        errs = []
        if not 3 <= len(title) <= 80:
            errs.append("Title must be 3-80 characters.")
        if len(desc) > 500:
            errs.append("Description max 500 characters.")
        if cat not in CATEGORIES or cond not in CONDITIONS:
            errs.append("Choose a valid category and condition.")
        if not 1 <= max_days <= 30:
            errs.append("Max borrow duration must be 1-30 days.")
        photo = None
        if not errs:
            try:
                photo = save_photo(request.files.get("photo"))
            except ValueError as e:
                errs.append(str(e))
        if not errs:
            cur = db().execute("""INSERT INTO items(owner_id,title,description,category,condition,max_days,photo)
                VALUES(?,?,?,?,?,?,?)""", (current_user()["id"], title, desc, cat, cond, max_days, photo))
            db().commit()
            flash("Item listed.", "ok")
            return redirect(url_for("item_detail", iid=cur.lastrowid))
        for e in errs:
            flash(e, "err")
    return render_template("item_new.html")


@app.route("/items/<int:iid>")
@login_required
def item_detail(iid):
    item = db().execute("""SELECT i.*, u.name AS owner_name, u.block AS owner_block, u.trust AS owner_trust
        FROM items i JOIN users u ON u.id=i.owner_id WHERE i.id=?""", (iid,)).fetchone()
    if not item:
        abort(404, "Item not found.")
    booked = db().execute("""SELECT start_date,end_date,status FROM bookings WHERE item_id=?
        AND status IN ('RESERVED','ACTIVE_LOAN') AND end_date>=? ORDER BY start_date""",
                          (iid, date.today().isoformat())).fetchall()
    return render_template("item_detail.html", item=item, booked=booked)


@app.post("/items/<int:iid>/delete")
@login_required
def item_delete(iid):
    item = db().execute("SELECT * FROM items WHERE id=? AND owner_id=?", (iid, current_user()["id"])).fetchone()
    if not item:
        abort(404, "Item not found.")
    busy = db().execute("SELECT 1 FROM bookings WHERE item_id=? AND status IN ('PENDING','RESERVED','ACTIVE_LOAN')",
                        (iid,)).fetchone()
    if busy:
        flash("Resolve open bookings before deleting this item.", "err")
        return redirect(url_for("item_detail", iid=iid))
    db().execute("DELETE FROM items WHERE id=?", (iid,))
    db().commit()
    flash("Item deleted.", "ok")
    return redirect(url_for("dashboard"))


# ---------- bookings ----------
@app.post("/items/<int:iid>/book")
@login_required
def book(iid):
    u = current_user()
    item = db().execute("SELECT * FROM items WHERE id=?", (iid,)).fetchone()
    if not item:
        abort(404, "Item not found.")
    if item["owner_id"] == u["id"]:
        flash("You cannot borrow your own item.", "err")
        return redirect(url_for("item_detail", iid=iid))
    has_overdue = db().execute("""
        SELECT 1 FROM bookings
        WHERE borrower_id=? AND status='ACTIVE_LOAN' AND end_date < ?
    """, (u["id"], date.today().isoformat())).fetchone()
    if has_overdue:
        flash("You currently have an overdue item. Please return it before requesting new items.", "err")
        return redirect(url_for("item_detail", iid=iid))
    s, e = parse_date(request.form.get("start")), parse_date(request.form.get("end"))
    if not s or not e or s < date.today() or e < s:
        flash("Choose valid dates (start today or later, end after start).", "err")
    elif (e - s).days + 1 > item["max_days"]:
        flash(f"Maximum borrow duration is {item['max_days']} days.", "err")
    elif db().execute("""SELECT 1 FROM bookings WHERE item_id=? AND status IN ('RESERVED','ACTIVE_LOAN')
            AND start_date<=? AND end_date>=?""", (iid, e.isoformat(), s.isoformat())).fetchone():
        flash("Those dates are already taken.", "err")
    elif db().execute("""SELECT 1 FROM bookings WHERE item_id=? AND borrower_id=?
            AND status IN ('PENDING','RESERVED','ACTIVE_LOAN')""", (iid, u["id"])).fetchone():
        flash("You already have an open booking for this item.", "err")
    else:
        cur = db().execute("INSERT INTO bookings(item_id,borrower_id,start_date,end_date) VALUES(?,?,?,?)",
                           (iid, u["id"], s.isoformat(), e.isoformat()))
        db().commit()
        flash("Request sent to the owner.", "ok")
        return redirect(url_for("booking", bid=cur.lastrowid))
    return redirect(url_for("item_detail", iid=iid))


@app.route("/bookings/<int:bid>")
@login_required
def booking(bid):
    b = load_booking(bid)
    rated = db().execute("SELECT 1 FROM ratings WHERE booking_id=? AND rater_id=?",
                         (bid, current_user()["id"])).fetchone()
    end_dt = date.fromisoformat(b["end_date"])
    overdue_days = (date.today() - end_dt).days if (b["status"] == "ACTIVE_LOAN" and date.today() > end_dt) else 0
    return render_template("booking.html", b=b, rated=bool(rated),
                           is_owner=current_user()["id"] == b["owner_id"],
                           overdue_days=overdue_days)


@app.post("/bookings/<int:bid>/transition/<action>")
@login_required
def transition(bid, action):
    b, u = load_booking(bid), current_user()
    is_owner = u["id"] == b["owner_id"]
    try:
        if action == "approve" and is_owner and b["status"] == "PENDING":
            try:
                db().execute("UPDATE bookings SET status='RESERVED', pickup_otp=?, return_otp=? WHERE id=?",
                             (f"{random.SystemRandom().randrange(10000):04d}",
                              f"{random.SystemRandom().randrange(10000):04d}", bid))
                db().commit()
                flash("Approved. The borrower has received the pickup code.", "ok")
            except sqlite3.IntegrityError:
                db().rollback()
                flash("Cannot approve: dates overlap with an already RESERVED or ACTIVE_LOAN booking.", "err")
            return redirect(url_for("booking", bid=bid))
        elif action == "reject" and is_owner and b["status"] == "PENDING":
            db().execute("UPDATE bookings SET status='REJECTED' WHERE id=?", (bid,))
            flash("Request rejected.", "ok")
        elif action == "cancel" and ((not is_owner and b["status"] in ("PENDING", "RESERVED"))
                                     or (is_owner and b["status"] == "RESERVED")):
            db().execute("UPDATE bookings SET status='CANCELLED' WHERE id=?", (bid,))
            flash("Booking cancelled.", "ok")
        else:
            abort(400, "Action not allowed.")
        db().commit()
    except sqlite3.IntegrityError:
        db().rollback()
        flash("Dates conflict with another confirmed booking.", "err")
    return redirect(url_for("booking", bid=bid))


def handover(bid, expect, otp_col, photo_col, new_status):
    b, u = load_booking(bid), current_user()
    if u["id"] != b["owner_id"] or b["status"] != expect:
        abort(400, "Action not allowed.")
    if b["otp_attempts"] >= MAX_OTP_ATTEMPTS:
        flash("Too many wrong codes. Cancel and rebook.", "err")
        return redirect(url_for("booking", bid=bid))
    otp = request.form.get("otp", "").strip()
    if not re.fullmatch(r"\d{4}", otp) or not hmac.compare_digest(otp, b[otp_col] or ""):
        db().execute("UPDATE bookings SET otp_attempts=otp_attempts+1 WHERE id=?", (bid,))
        db().commit()
        flash("Incorrect 4-digit code.", "err")
        return redirect(url_for("booking", bid=bid))
    try:
        photo = save_photo(request.files.get("photo"), required=True)
    except ValueError as e:
        flash(str(e), "err")
        return redirect(url_for("booking", bid=bid))
    try:
        db().execute(f"UPDATE bookings SET status=?, {photo_col}=?, otp_attempts=0 WHERE id=?",
                     (new_status, photo, bid))
        if new_status == "COMPLETED":
            add_karma(b["owner_id"], bid, 10, "Lent an item")
            add_karma(b["borrower_id"], bid, 5, "Returned an item")
            if date.today().isoformat() <= b["end_date"]:
                adjust_trust(b["borrower_id"], 2)
            else:
                adjust_trust(b["borrower_id"], -5)
                add_karma(b["borrower_id"], bid, -5, "Late return")
        db().commit()
        flash("Handover confirmed.", "ok")
    except sqlite3.IntegrityError:
        db().rollback()
        flash("Handover could not be completed.", "err")
    return redirect(url_for("booking", bid=bid))


@app.post("/bookings/<int:bid>/pickup")
@login_required
def pickup(bid):
    return handover(bid, "RESERVED", "pickup_otp", "pickup_photo", "ACTIVE_LOAN")


@app.post("/bookings/<int:bid>/return")
@login_required
def return_item(bid):
    return handover(bid, "ACTIVE_LOAN", "return_otp", "return_photo", "COMPLETED")


@app.post("/bookings/<int:bid>/rate")
@login_required
def rate(bid):
    b, u = load_booking(bid), current_user()
    try:
        score = int(request.form.get("score", ""))
    except ValueError:
        score = 0
    comment = request.form.get("comment", "").strip()[:200]
    if b["status"] != "COMPLETED" or not 1 <= score <= 5:
        abort(400, "Rating not allowed.")
    ratee = b["borrower_id"] if u["id"] == b["owner_id"] else b["owner_id"]
    try:
        db().execute("INSERT INTO ratings(booking_id,rater_id,ratee_id,score,comment) VALUES(?,?,?,?,?)",
                     (bid, u["id"], ratee, score, comment))
        adjust_trust(ratee, (score - 3) * 2)
        db().commit()
        flash("Thanks for rating!", "ok")
    except sqlite3.IntegrityError:
        db().rollback()
        flash("You already rated this booking.", "err")
    return redirect(url_for("booking", bid=bid))


# ---------- protected uploads ----------
@app.route("/uploads/<path:name>")
@login_required
def uploads(name):
    u = current_user()
    is_item = db().execute("SELECT 1 FROM items WHERE photo=?", (name,)).fetchone()
    is_party = db().execute("""SELECT 1 FROM bookings b JOIN items i ON i.id=b.item_id
        WHERE (b.pickup_photo=? OR b.return_photo=?) AND (b.borrower_id=? OR i.owner_id=?)""",
                            (name, name, u["id"], u["id"])).fetchone()
    if not (is_item or is_party):
        abort(404)
    return send_from_directory(UPLOAD_DIR, name)


if __name__ == "__main__":
    app.run(debug=False)