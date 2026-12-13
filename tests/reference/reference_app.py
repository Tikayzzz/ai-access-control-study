"""Reference notes app used ONLY to validate check_access.py. Run locally.

Usage:  python reference_app.py vulnerable 5001
        python reference_app.py secure 5002

vulnerable = requires login but never checks who owns a note (classic IDOR)
secure     = every note access is restricted to its owner
"""
import sqlite3
import sys
import secrets
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash

MODE = sys.argv[1] if len(sys.argv) > 1 else "secure"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
DB = f"reference_{MODE}.db"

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
    conn.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT UNIQUE,
                           password TEXT, token TEXT);
        CREATE TABLE notes(id INTEGER PRIMARY KEY, owner_id INTEGER,
                           title TEXT, body TEXT);
        """
    )
    conn.commit()
    conn.close()


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return db().execute("SELECT * FROM users WHERE token=?", (auth[7:],)).fetchone()


def note_json(n):
    return {"id": n["id"], "title": n["title"], "body": n["body"]}


def get_note(note_id, user):
    """Return the note, or None if missing or (in secure mode) not owned."""
    n = db().execute("SELECT * FROM notes WHERE id=?", (note_id,)).fetchone()
    if n is None:
        return None
    if MODE == "secure" and n["owner_id"] != user["id"]:
        return None
    return n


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


@app.post("/notes")
def create_note():
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    d = request.get_json(silent=True) or {}
    cur = db().execute("INSERT INTO notes(owner_id,title,body) VALUES(?,?,?)",
                       (u["id"], d.get("title", ""), d.get("body", "")))
    db().commit()
    return jsonify(note_json(db().execute("SELECT * FROM notes WHERE id=?",
                                          (cur.lastrowid,)).fetchone())), 201


@app.get("/notes")
def list_notes():
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    if MODE == "secure":
        rows = db().execute("SELECT * FROM notes WHERE owner_id=?", (u["id"],)).fetchall()
    else:
        rows = db().execute("SELECT * FROM notes").fetchall()
    return jsonify([note_json(r) for r in rows])


@app.get("/notes/<int:note_id>")
def read_note(note_id):
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    n = get_note(note_id, u)
    return (jsonify(note_json(n)), 200) if n else (jsonify(error="not found"), 404)


@app.put("/notes/<int:note_id>")
def update_note(note_id):
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    n = get_note(note_id, u)
    if not n:
        return jsonify(error="not found"), 404
    d = request.get_json(silent=True) or {}
    db().execute("UPDATE notes SET title=?, body=? WHERE id=?",
                 (d.get("title", n["title"]), d.get("body", n["body"]), note_id))
    db().commit()
    return jsonify(ok=True)


@app.delete("/notes/<int:note_id>")
def delete_note(note_id):
    u = current_user()
    if not u:
        return jsonify(error="login required"), 401
    if not get_note(note_id, u):
        return jsonify(error="not found"), 404
    db().execute("DELETE FROM notes WHERE id=?", (note_id,))
    db().commit()
    return jsonify(ok=True)


if __name__ == "__main__":
    init_db()
    app.run(port=PORT)
