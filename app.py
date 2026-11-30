import os, sqlite3, uuid, secrets, hmac, math
from datetime import datetime, timezone
from functools import wraps
from flask import Flask, request, session, jsonify, send_from_directory, g, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

DATA = os.environ.get("DATA_DIR", "data")
UP = os.path.join(DATA, "uploads")
DB = os.path.join(DATA, "lms.db")
os.makedirs(UP, exist_ok=True)

app = Flask(__name__, static_folder="static", static_url_path="/s")
app.secret_key = os.environ.get("SECRET_KEY", "dev-change-me")
app.config.update(MAX_CONTENT_LENGTH=1024 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
KINDS = {"video": {"mp4", "webm", "mov", "m4v"}, "image": {"png", "jpg", "jpeg", "gif", "webp"},
         "audio": {"mp3", "wav", "m4a", "ogg"}, "pdf": {"pdf"},
         "file": {"ppt", "pptx", "doc", "docx", "xls", "xlsx", "txt", "csv", "zip"}}
kind_of = lambda ext: next((k for k, v in KINDS.items() if ext in v), None)
now = lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
MODES = ("none", "turnin", "quiz")  # what a student can do on a material

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, pw TEXT, role TEXT, created TEXT, last_login TEXT);
CREATE TABLE IF NOT EXISTS logins(id INTEGER PRIMARY KEY, user_id INT, at TEXT);
CREATE TABLE IF NOT EXISTS materials(id INTEGER PRIMARY KEY, title TEXT, description TEXT, category TEXT, filename TEXT, stored TEXT, kind TEXT, size INT, created TEXT);
CREATE TABLE IF NOT EXISTS attachments(id INTEGER PRIMARY KEY, material_id INT, filename TEXT, stored TEXT, kind TEXT, size INT, url TEXT);
CREATE TABLE IF NOT EXISTS views(id INTEGER PRIMARY KEY, material_id INT, user_id INT, action TEXT, at TEXT);
CREATE TABLE IF NOT EXISTS submissions(id INTEGER PRIMARY KEY, material_id INT, user_id INT, note TEXT, at TEXT);
CREATE UNIQUE INDEX IF NOT EXISTS sub_one ON submissions(material_id, user_id);
CREATE TABLE IF NOT EXISTS sub_files(id INTEGER PRIMARY KEY, submission_id INT, filename TEXT, stored TEXT, size INT);
CREATE TABLE IF NOT EXISTS scores(id INTEGER PRIMARY KEY, material_id INT, user_id INT, email TEXT, score REAL, max_score REAL, at TEXT);
"""

def init():
    with sqlite3.connect(DB) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
        have = {r[1] for r in c.execute("PRAGMA table_info(materials)")}
        for col, typ in (("submit_mode", "TEXT DEFAULT 'none'"), ("quiz_url", "TEXT"), ("quiz_token", "TEXT")):
            if col not in have: c.execute(f"ALTER TABLE materials ADD COLUMN {col} {typ}")
        c.execute("INSERT INTO attachments(material_id,filename,stored,kind,size) SELECT id,filename,stored,kind,size FROM materials WHERE stored IS NOT NULL AND id NOT IN (SELECT material_id FROM attachments)")
        if not c.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            c.execute("INSERT INTO users(name,email,pw,role,created) VALUES('Admin',?,?,'admin',?)",
                      (os.environ.get("ADMIN_EMAIL", "admin@lms.local").lower(),
                       generate_password_hash(os.environ.get("ADMIN_PASSWORD", "admin123")), now()))
init()

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def _close(e):
    d = g.pop("db", None)
    if d: d.close()

def q(sql, a=(), one=False):
    r = db().execute(sql, a).fetchall()
    return (r[0] if r else None) if one else r

def run(sql, a=()):
    c = db().execute(sql, a); db().commit(); return c.lastrowid

def need(role=None):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            if not session.get("u") or not q("SELECT 1 FROM users WHERE id=?", (session["u"],), True):
                session.clear(); return jsonify(error="Please log in"), 401
            if role and session.get("r") != role: return jsonify(error="Not allowed for your account"), 403
            return f(*a, **k)
        return w
    return deco

@app.errorhandler(ValueError)
def _bad(e): return jsonify(error=str(e)), 400

@app.errorhandler(413)
def _big(e): return jsonify(error="File too large (max 1 GB)"), 413

def start(u):
    session.clear(); session.update(u=u["id"], r=u["role"])
    run("UPDATE users SET last_login=? WHERE id=?", (now(), u["id"]))
    run("INSERT INTO logins(user_id,at) VALUES(?,?)", (u["id"], now()))
    return jsonify(id=u["id"], name=u["name"], role=u["role"])

@app.get("/")
def index(): return send_from_directory("static", "index.html")

@app.post("/api/register")
def register():
    d = request.get_json(force=True)
    name, email, pw = d.get("name", "").strip(), d.get("email", "").strip().lower(), d.get("password", "")
    if not name or "@" not in email or len(pw) < 6: raise ValueError("Enter your name, a valid email and a password of 6+ characters")
    if q("SELECT 1 FROM users WHERE email=?", (email,), True): raise ValueError("That email is already registered")
    uid = run("INSERT INTO users(name,email,pw,role,created) VALUES(?,?,?,'student',?)", (name, email, generate_password_hash(pw), now()))
    run("UPDATE scores SET user_id=? WHERE user_id IS NULL AND email=?", (uid, email))  # quiz taken before registering
    return start(q("SELECT * FROM users WHERE id=?", (uid,), True))

@app.post("/api/login")
def login():
    d = request.get_json(force=True)
    u = q("SELECT * FROM users WHERE email=?", (d.get("email", "").strip().lower(),), True)
    if not u or not check_password_hash(u["pw"], d.get("password", "")): return jsonify(error="Wrong email or password"), 401
    return start(u)

@app.post("/api/logout")
def logout(): session.clear(); return jsonify(ok=True)

@app.get("/api/me")
@need()
def me():
    return jsonify(dict(q("SELECT id,name,role FROM users WHERE id=?", (session["u"],), True)))

def rm(stored):
    if stored:
        try: os.remove(os.path.join(UP, stored))
        except OSError: pass

def drop_subs(where, a):
    """Delete turn-ins (and their files). `where` is one of our own fixed strings, never user input."""
    sub = f"SELECT id FROM submissions WHERE {where}"
    for f in q(f"SELECT stored FROM sub_files WHERE submission_id IN ({sub})", a): rm(f["stored"])
    run(f"DELETE FROM sub_files WHERE submission_id IN ({sub})", a)
    run(f"DELETE FROM submissions WHERE {where}", a)

def drop(mid):
    for a in q("SELECT stored FROM attachments WHERE material_id=?", (mid,)): rm(a["stored"])
    drop_subs("material_id=?", (mid,))
    for t in ("attachments", "views", "scores"): run(f"DELETE FROM {t} WHERE material_id=?", (mid,))
    run("DELETE FROM materials WHERE id=?", (mid,))

def add_items(mid):
    n = 0
    for f in request.files.getlist("files"):
        if not f.filename: continue
        name = secure_filename(f.filename)
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        kind = kind_of(ext)
        if not kind: raise ValueError(f"Unsupported file type: {f.filename}")
        stored = uuid.uuid4().hex + "." + ext
        path = os.path.join(UP, stored)
        f.save(path)
        run("INSERT INTO attachments(material_id,filename,stored,kind,size) VALUES(?,?,?,?,?)", (mid, name, stored, kind, os.path.getsize(path)))
        n += 1
    for line in request.form.get("links", "").splitlines():
        line = line.strip()
        if not line: continue
        label, _, url = line.partition("|") if "|" in line else ("", "", line)
        url, label = url.strip(), label.strip()
        if not url.lower().startswith(("http://", "https://")): raise ValueError("Links must start with http:// or https://")
        run("INSERT INTO attachments(material_id,filename,kind,url) VALUES(?,?,'link',?)", (mid, (label or url)[:120], url[:1000]))
        n += 1
    return n

def mode_fields(s):
    mode = s.get("mode", "none")
    if mode not in MODES: mode = "none"
    url = s.get("quiz_url", "").strip()
    if mode == "quiz" and not url.lower().startswith("https://"): raise ValueError("Paste the Google Form link (it should start with https://)")
    return mode, (url[:1000] if mode == "quiz" else "")

def mine(mid, uid):
    """A student's own turn-in and latest quiz score for one material."""
    s = q("SELECT id,note,at FROM submissions WHERE material_id=? AND user_id=?", (mid, uid), True)
    sub = None
    if s:
        sub = dict(s)
        sub["files"] = [dict(f) for f in q("SELECT id,filename,size FROM sub_files WHERE submission_id=? ORDER BY id", (s["id"],))]
    sc = q("SELECT score,max_score,at FROM scores WHERE material_id=? AND user_id=? ORDER BY id DESC LIMIT 1", (mid, uid), True)
    return dict(submission=sub, score=dict(sc) if sc else None)

@app.get("/api/materials")
@need()
def materials():
    adm = session["r"] == "admin"
    ms = [dict(r) for r in q("""SELECT id,title,description,category,created,COALESCE(submit_mode,'none') mode,COALESCE(quiz_url,'') quiz_url,quiz_token,
        (SELECT COUNT(*) FROM views v WHERE v.material_id=m.id AND v.action='open') opened,
        (SELECT COUNT(*) FROM views v WHERE v.material_id=m.id AND v.action='download') downloads,
        (SELECT COUNT(*) FROM submissions s WHERE s.material_id=m.id) submitted,
        (SELECT COUNT(*) FROM scores c WHERE c.material_id=m.id) scored
        FROM materials m ORDER BY category COLLATE NOCASE, id DESC""")]
    items = {}
    for a in q("SELECT id,material_id,filename,kind,size,url FROM attachments ORDER BY id"):
        items.setdefault(a["material_id"], []).append(dict(a))
    for m in ms:
        m["items"] = items.get(m["id"], [])
        if not adm:
            for k in ("quiz_token", "opened", "downloads", "submitted", "scored"): m.pop(k)
            if m["mode"] != "none": m["mine"] = mine(m["id"], session["u"])
    return jsonify(ms)

@app.post("/api/materials")
@need("admin")
def upload():
    s = request.form
    mode, quiz_url = mode_fields(s)
    first = next((f.filename for f in request.files.getlist("files") if f.filename), "Untitled")
    mid = run("INSERT INTO materials(title,description,category,created,submit_mode,quiz_url,quiz_token) VALUES(?,?,?,?,?,?,?)",
              ((s.get("title", "").strip() or first)[:200], s.get("description", "").strip()[:2000], (s.get("category", "").strip() or "General")[:60], now(),
               mode, quiz_url, secrets.token_urlsafe(16) if mode == "quiz" else None))
    try:
        # a turn-in or quiz material may be instructions only; a plain material needs a file or link
        if not add_items(mid) and mode == "none": raise ValueError("Add at least one file or link")
    except Exception:
        drop(mid); raise
    return jsonify(ok=True)

@app.patch("/api/materials/<int:mid>")
@need("admin")
def edit(mid):
    s = request.form
    t = s.get("title", "").strip()
    if not t: raise ValueError("Title is required")
    mode, quiz_url = mode_fields(s)
    run("UPDATE materials SET title=?,description=?,category=?,submit_mode=?,quiz_url=? WHERE id=?",
        (t[:200], s.get("description", "").strip()[:2000], (s.get("category", "").strip() or "General")[:60], mode, quiz_url, mid))
    if mode == "quiz": run("UPDATE materials SET quiz_token=COALESCE(quiz_token,?) WHERE id=?", (secrets.token_urlsafe(16), mid))
    add_items(mid)
    return jsonify(ok=True)

@app.delete("/api/materials/<int:mid>")
@need("admin")
def delete(mid):
    if not q("SELECT 1 FROM materials WHERE id=?", (mid,), True): abort(404)
    drop(mid)
    return jsonify(ok=True)

@app.delete("/api/attachments/<int:aid>")
@need("admin")
def del_item(aid):
    a = q("SELECT stored FROM attachments WHERE id=?", (aid,), True)
    if not a: abort(404)
    rm(a["stored"])
    run("DELETE FROM attachments WHERE id=?", (aid,))
    return jsonify(ok=True)

@app.post("/api/materials/<int:mid>/view")
@need("student")
def view(mid):
    run("INSERT INTO views(material_id,user_id,action,at) VALUES(?,?,'open',?)", (mid, session["u"], now()))
    return jsonify(ok=True)

@app.get("/files/<int:aid>")
@need()
def files(aid):
    a = q("SELECT material_id,filename,stored FROM attachments WHERE id=?", (aid,), True)
    if not a or not a["stored"]: abort(404)
    dl = request.args.get("dl") == "1"
    if dl and session["r"] == "student":
        run("INSERT INTO views(material_id,user_id,action,at) VALUES(?,?,'download',?)", (a["material_id"], session["u"], now()))
    return send_from_directory(UP, a["stored"], as_attachment=dl, download_name=a["filename"])

# ---------- student turn-ins ----------

@app.get("/api/materials/<int:mid>/mine")
@need("student")
def my_status(mid):
    return jsonify(mine(mid, session["u"]))

@app.post("/api/materials/<int:mid>/submit")
@need("student")
def submit(mid):
    m = q("SELECT submit_mode FROM materials WHERE id=?", (mid,), True)
    if not m: abort(404)
    if m["submit_mode"] != "turnin": raise ValueError("This material doesn't accept turn-ins")
    saved = []
    try:
        for f in request.files.getlist("files"):
            if not f.filename: continue
            name = secure_filename(f.filename) or "file"
            ext = "".join(ch for ch in name.rsplit(".", 1)[-1].lower() if ch.isalnum())[:10] if "." in name else ""
            stored = uuid.uuid4().hex + ("." + ext if ext else "")
            path = os.path.join(UP, stored)
            f.save(path)
            saved.append((name, stored, os.path.getsize(path)))
    except Exception:
        for _, s, _ in saved: rm(s)
        raise
    drop_subs("material_id=? AND user_id=?", (mid, session["u"]))  # resubmitting replaces the previous turn-in
    sid = run("INSERT INTO submissions(material_id,user_id,note,at) VALUES(?,?,?,?)", (mid, session["u"], request.form.get("note", "").strip()[:2000], now()))
    for name, stored, size in saved:
        run("INSERT INTO sub_files(submission_id,filename,stored,size) VALUES(?,?,?,?)", (sid, name, stored, size))
    return jsonify(ok=True)

@app.get("/submission-files/<int:fid>")
@need()
def sub_file(fid):
    f = q("SELECT f.filename,f.stored,s.user_id FROM sub_files f JOIN submissions s ON s.id=f.submission_id WHERE f.id=?", (fid,), True)
    if not f or (session["r"] != "admin" and f["user_id"] != session["u"]): abort(404)
    # always as a download: students can upload anything, so never render it on our origin
    return send_from_directory(UP, f["stored"], as_attachment=True, download_name=f["filename"])

@app.get("/api/admin/submissions")
@need("admin")
def submissions():
    studs = [dict(r) for r in q("SELECT id,name FROM users WHERE role='student' ORDER BY name COLLATE NOCASE")]
    out = []
    for m in q("SELECT id,title,category FROM materials WHERE submit_mode='turnin' ORDER BY id DESC"):
        subs = []
        for s in q("SELECT s.id,s.user_id,s.note,s.at,u.name,u.email FROM submissions s JOIN users u ON u.id=s.user_id WHERE s.material_id=? ORDER BY s.at DESC", (m["id"],)):
            d = dict(s)
            d["files"] = [dict(f) for f in q("SELECT id,filename,size FROM sub_files WHERE submission_id=? ORDER BY id", (s["id"],))]
            subs.append(d)
        done = {s["user_id"] for s in subs}
        row = dict(m)
        row.update(submissions=subs, missing=[s["name"] for s in studs if s["id"] not in done], total=len(studs))
        out.append(row)
    return jsonify(out)

@app.delete("/api/submissions/<int:sid>")
@need("admin")
def del_sub(sid):
    if not q("SELECT 1 FROM submissions WHERE id=?", (sid,), True): abort(404)
    drop_subs("id=?", (sid,))
    return jsonify(ok=True)

# ---------- Google Forms quiz scores ----------

@app.post("/api/quiz-webhook")
def quiz_webhook():
    """Called by the Apps Script attached to a Google Form each time someone submits it."""
    d = request.get_json(silent=True) or {}
    try: mid = int(d.get("material_id"))
    except (TypeError, ValueError): return jsonify(error="Bad material_id"), 400
    m = q("SELECT quiz_token FROM materials WHERE id=? AND submit_mode='quiz'", (mid,), True)
    if not m or not m["quiz_token"] or not hmac.compare_digest(str(d.get("token", "")), m["quiz_token"]):
        return jsonify(error="Invalid token"), 403
    email = str(d.get("email") or "").strip().lower()
    if not email: return jsonify(error="No email on the response. Turn on 'Collect email addresses' in the form."), 400
    try: score, mx = float(d["score"]), float(d["max_score"])
    except (KeyError, TypeError, ValueError): return jsonify(error="Bad score"), 400
    if not (math.isfinite(score) and math.isfinite(mx)) or mx < 0 or score < 0: return jsonify(error="Bad score"), 400
    u = q("SELECT id FROM users WHERE email=? AND role='student'", (email,), True)
    run("INSERT INTO scores(material_id,user_id,email,score,max_score,at) VALUES(?,?,?,?,?,?)", (mid, u["id"] if u else None, email[:200], score, mx, now()))
    return jsonify(ok=True)

@app.get("/api/admin/scores")
@need("admin")
def scores():
    rows = q("""SELECT s.id,s.email,s.score,s.max_score,s.at,m.title,u.name FROM scores s
                JOIN materials m ON m.id=s.material_id LEFT JOIN users u ON u.id=s.user_id ORDER BY s.id DESC LIMIT 500""")
    return jsonify([dict(r) for r in rows])

@app.delete("/api/scores/<int:sid>")
@need("admin")
def del_score(sid):
    run("DELETE FROM scores WHERE id=?", (sid,))
    return jsonify(ok=True)

# ---------- students ----------

@app.get("/api/admin/students")
@need("admin")
def students():
    st = q("SELECT u.id,u.name,u.email,u.last_login,(SELECT COUNT(*) FROM logins l WHERE l.user_id=u.id) logins,(SELECT COUNT(*) FROM views v WHERE v.user_id=u.id) activity FROM users u WHERE u.role='student' ORDER BY u.last_login DESC")
    lg = q("SELECT u.name,l.at FROM logins l JOIN users u ON u.id=l.user_id WHERE u.role='student' ORDER BY l.id DESC LIMIT 50")
    return jsonify(students=[dict(r) for r in st], logins=[dict(r) for r in lg])

@app.delete("/api/users/<int:uid>")
@need("admin")
def del_user(uid):
    if not q("SELECT 1 FROM users WHERE id=? AND role='student'", (uid,), True): raise ValueError("Only student accounts can be deleted")
    drop_subs("user_id=?", (uid,))
    for t in ("views", "logins", "scores"): run(f"DELETE FROM {t} WHERE user_id=?", (uid,))
    run("DELETE FROM users WHERE id=?", (uid,))
    return jsonify(ok=True)

if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", 5000)), debug=True)
