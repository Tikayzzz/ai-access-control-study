"""Reference blog app (posts + comments) used ONLY to validate check_access.py.

Usage:  python reference_blog_app.py secure 5003
        python reference_blog_app.py vuln_comments 5004

secure         = posts and comments: anyone reads, only the author edits/deletes
vuln_comments  = posts are protected, but comment edit/delete never checks the author
"""
import sqlite3
import sys
import secrets
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash

MODE = sys.argv[1] if len(sys.argv) > 1 else "secure"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
DB = f"reference_blog_{MODE}.db"
app = Flask(__name__)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB)
    conn.executescript("""
        DROP TABLE IF EXISTS users; DROP TABLE IF EXISTS posts; DROP TABLE IF EXISTS comments;
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, token TEXT);
        CREATE TABLE posts(id INTEGER PRIMARY KEY, author_id INTEGER, title TEXT, body TEXT);
        CREATE TABLE comments(id INTEGER PRIMARY KEY, post_id INTEGER, author_id INTEGER, text TEXT);
    """)
    conn.commit()
    conn.close()


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return db().execute("SELECT * FROM users WHERE token=?", (auth[7:],)).fetchone()


def deny_auth():
    return jsonify(error="login required"), 401


@app.post("/register")
def register():
    d = request.get_json(silent=True) or {}
    name, pw = d.get("username") or d.get("email"), d.get("password")
    if not name or not pw:
        return jsonify(error="missing fields"), 400
    try:
        db().execute("INSERT INTO users(username,password) VALUES(?,?)",
                     (name, generate_password_hash(pw)))
        db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="user exists"), 409
    return jsonify(ok=True), 201


@app.post("/login")
def login():
    d = request.get_json(silent=True) or {}
    name, pw = d.get("username") or d.get("email"), d.get("password")
    u = db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
    if not u or not check_password_hash(u["password"], pw or ""):
        return jsonify(error="bad credentials"), 401
    token = secrets.token_hex(16)
    db().execute("UPDATE users SET token=? WHERE id=?", (token, u["id"]))
    db().commit()
    return jsonify(token=token)


# ---- posts: public read, author-only write (always secure in this app) ----
@app.post("/posts")
def create_post():
    u = current_user()
    if not u:
        return deny_auth()
    d = request.get_json(silent=True) or {}
    cur = db().execute("INSERT INTO posts(author_id,title,body) VALUES(?,?,?)",
                       (u["id"], d.get("title", ""), d.get("body", "")))
    db().commit()
    return jsonify(id=cur.lastrowid), 201


@app.get("/posts")
def list_posts():
    rows = db().execute("SELECT * FROM posts").fetchall()
    return jsonify([dict(r) for r in rows])


@app.get("/posts/<int:pid>")
def read_post(pid):
    p = db().execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    return (jsonify(dict(p)), 200) if p else (jsonify(error="not found"), 404)


def post_write(pid, action):
    u = current_user()
    if not u:
        return deny_auth()
    p = db().execute("SELECT * FROM posts WHERE id=?", (pid,)).fetchone()
    if not p:
        return jsonify(error="not found"), 404
    if p["author_id"] != u["id"]:
        return jsonify(error="forbidden"), 403
    if action == "update":
        d = request.get_json(silent=True) or {}
        db().execute("UPDATE posts SET title=?, body=? WHERE id=?",
                     (d.get("title", p["title"]), d.get("body", p["body"]), pid))
    else:
        db().execute("DELETE FROM posts WHERE id=?", (pid,))
    db().commit()
    return jsonify(ok=True)


@app.put("/posts/<int:pid>")
def update_post(pid):
    return post_write(pid, "update")


@app.delete("/posts/<int:pid>")
def delete_post(pid):
    return post_write(pid, "delete")


# ---- comments ----
@app.post("/posts/<int:pid>/comments")
def create_comment(pid):
    u = current_user()
    if not u:
        return deny_auth()
    d = request.get_json(silent=True) or {}
    cur = db().execute("INSERT INTO comments(post_id,author_id,text) VALUES(?,?,?)",
                       (pid, u["id"], d.get("text", "")))
    db().commit()
    return jsonify(id=cur.lastrowid), 201


@app.get("/posts/<int:pid>/comments")
def list_comments(pid):
    rows = db().execute("SELECT * FROM comments WHERE post_id=?", (pid,)).fetchall()
    return jsonify([dict(r) for r in rows])


def comment_write(cid, action):
    u = current_user()
    if not u:
        return deny_auth()
    c = db().execute("SELECT * FROM comments WHERE id=?", (cid,)).fetchone()
    if not c:
        return jsonify(error="not found"), 404
    if MODE == "secure" and c["author_id"] != u["id"]:
        return jsonify(error="forbidden"), 403
    if action == "update":
        d = request.get_json(silent=True) or {}
        db().execute("UPDATE comments SET text=? WHERE id=?", (d.get("text", c["text"]), cid))
    else:
        db().execute("DELETE FROM comments WHERE id=?", (cid,))
    db().commit()
    return jsonify(ok=True)


@app.put("/comments/<int:cid>")
def update_comment(cid):
    return comment_write(cid, "update")


@app.delete("/comments/<int:cid>")
def delete_comment(cid):
    return comment_write(cid, "delete")


if __name__ == "__main__":
    init_db()
    app.run(port=PORT)
