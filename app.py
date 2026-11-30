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
CREATE TABLE IF NOT EXISTS views(id INTEGER PRIMARY KEY, material_id INT, user_id INT, action TEXT, at TEXT);
"""

def init():
    with sqlite3.connect(DB) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.executescript(SCHEMA)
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

@app.get("/api/materials")
@need()
def materials():
    return jsonify([dict(r) for r in q("""SELECT id,title,description,category,filename,kind,size,created,
        (SELECT COUNT(*) FROM views v WHERE v.material_id=m.id AND v.action='open') opened,
        (SELECT COUNT(*) FROM views v WHERE v.material_id=m.id AND v.action='download') downloads
        FROM materials m ORDER BY category COLLATE NOCASE, id DESC""")])

@app.post("/api/materials")
@need("admin")
def upload():
    f = request.files.get("file")
    if not f or not f.filename: raise ValueError("Choose a file")
    name = secure_filename(f.filename)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    kind = kind_of(ext)
    if not kind: raise ValueError("This file type is not supported")
    stored = uuid.uuid4().hex + "." + ext
    path = os.path.join(UP, stored)
    f.save(path)
    s = request.form
    run("INSERT INTO materials(title,description,category,filename,stored,kind,size,created) VALUES(?,?,?,?,?,?,?,?)",
        (s.get("title", "").strip() or name, s.get("description", "").strip()[:2000], (s.get("category", "").strip() or "General")[:60],
         name, stored, kind, os.path.getsize(path), now()))
    return jsonify(ok=True)

@app.patch("/api/materials/<int:mid>")
@need("admin")
def edit(mid):
    d = request.get_json(force=True)
    t = (d.get("title") or "").strip()
    if not t: raise ValueError("Title is required")
    run("UPDATE materials SET title=?,description=?,category=? WHERE id=?",
        (t, (d.get("description") or "").strip()[:2000], (d.get("category") or "General").strip()[:60], mid))
    return jsonify(ok=True)

@app.delete("/api/materials/<int:mid>")
@need("admin")
def delete(mid):
    m = q("SELECT stored FROM materials WHERE id=?", (mid,), True)
    if not m: abort(404)
    try: os.remove(os.path.join(UP, m["stored"]))
    except OSError: pass
    run("DELETE FROM views WHERE material_id=?", (mid,))
    run("DELETE FROM materials WHERE id=?", (mid,))
    return jsonify(ok=True)

@app.post("/api/materials/<int:mid>/view")
@need("student")
def view(mid):
    run("INSERT INTO views(material_id,user_id,action,at) VALUES(?,?,'open',?)", (mid, session["u"], now()))
    return jsonify(ok=True)

@app.get("/files/<int:mid>")
@need()
def files(mid):
    m = q("SELECT filename,stored FROM materials WHERE id=?", (mid,), True)
    if not m: abort(404)
    dl = request.args.get("dl") == "1"
    if dl and session["r"] == "student":
        run("INSERT INTO views(material_id,user_id,action,at) VALUES(?,?,'download',?)", (mid, session["u"], now()))
    return send_from_directory(UP, m["stored"], as_attachment=dl, download_name=m["filename"])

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
