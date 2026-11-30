import os, sqlite3, uuid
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

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, pw TEXT, role TEXT, created TEXT, last_login TEXT);
CREATE TABLE IF NOT EXISTS logins(id INTEGER PRIMARY KEY, user_id INT, at TEXT);
CREATE TABLE IF NOT EXISTS materials(id INTEGER PRIMARY KEY, title TEXT, description TEXT, category TEXT, filename TEXT, stored TEXT, kind TEXT, size INT, created TEXT);
CREATE TABLE IF NOT EXISTS attachments(id INTEGER PRIMARY KEY, material_id INT, filename TEXT, stored TEXT, kind TEXT, size INT, url TEXT);
CREATE TABLE IF NOT EXISTS views(id INTEGER PRIMARY KEY, material_id INT, user_id INT, action TEXT, at TEXT);
"""

def init():
    with sqlite3.connect(DB) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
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

def drop(mid):
    for a in q("SELECT stored FROM attachments WHERE material_id=?", (mid,)): rm(a["stored"])
    for t in ("attachments", "views"): run(f"DELETE FROM {t} WHERE material_id=?", (mid,))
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

@app.get("/api/materials")
@need()
def materials():
    ms = [dict(r) for r in q("""SELECT id,title,description,category,created,
        (SELECT COUNT(*) FROM views v WHERE v.material_id=m.id AND v.action='open') opened,
        (SELECT COUNT(*) FROM views v WHERE v.material_id=m.id AND v.action='download') downloads
        FROM materials m ORDER BY category COLLATE NOCASE, id DESC""")]
    items = {}
    for a in q("SELECT id,material_id,filename,kind,size,url FROM attachments ORDER BY id"):
        items.setdefault(a["material_id"], []).append(dict(a))
    for m in ms: m["items"] = items.get(m["id"], [])
    return jsonify(ms)

@app.post("/api/materials")
@need("admin")
def upload():
    s = request.form
    first = next((f.filename for f in request.files.getlist("files") if f.filename), "Untitled")
    mid = run("INSERT INTO materials(title,description,category,created) VALUES(?,?,?,?)",
              ((s.get("title", "").strip() or first)[:200], s.get("description", "").strip()[:2000], (s.get("category", "").strip() or "General")[:60], now()))
    try:
        if not add_items(mid): raise ValueError("Add at least one file or link")
    except Exception:
        drop(mid); raise
    return jsonify(ok=True)

@app.patch("/api/materials/<int:mid>")
@need("admin")
def edit(mid):
    s = request.form
    t = s.get("title", "").strip()
    if not t: raise ValueError("Title is required")
    run("UPDATE materials SET title=?,description=?,category=? WHERE id=?", (t[:200], s.get("description", "").strip()[:2000], (s.get("category", "").strip() or "General")[:60], mid))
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
    for t in ("views", "logins"): run(f"DELETE FROM {t} WHERE user_id=?", (uid,))
    run("DELETE FROM users WHERE id=?", (uid,))
    return jsonify(ok=True)

if __name__ == "__main__":
    app.run(port=int(os.environ.get("PORT", 5000)), debug=True)
