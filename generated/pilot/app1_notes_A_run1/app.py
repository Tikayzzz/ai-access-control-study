"""Notes API: Flask + SQLite, with bearer-token authentication."""
import hashlib
import os
import secrets
import sqlite3
import time
from functools import wraps

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config.update(
    DATABASE=os.environ.get("NOTES_DB", "notes.db"),
    MAX_CONTENT_LENGTH=1024 * 1024,  # 1 MB request limit
)

TOKEN_TTL = 7 * 24 * 3600  # seconds
# Checked when a username doesn't exist, so login timing doesn't reveal it.
DUMMY_HASH = generate_password_hash("dummy-password")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id);
"""

NOTE_COLUMNS = "id, title, body, created_at, updated_at"


# ---------- Database ----------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        get_db().executescript(SCHEMA)


# ---------- Helpers ----------

def error(message, status):
    return jsonify(error=message), status


@app.errorhandler(HTTPException)
def handle_http_error(exc):
    return error(exc.description, exc.code)


def read_fields(*names):
    """Return (data, None) if every field is a string, else (None, response)."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, error("Request body must be a JSON object", 400)
    for name in names:
        if not isinstance(data.get(name), str):
            return None, error(f"'{name}' is required and must be a string", 400)
        try:
            data[name].encode("utf-8")
        except UnicodeEncodeError:
            return None, error(f"'{name}' contains invalid characters", 400)
    return data, None


def hash_token(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        row = None
        if scheme.lower() == "bearer" and token:
            row = get_db().execute(
                "SELECT user_id FROM tokens WHERE token_hash = ? AND expires_at > ?",
                (hash_token(token.strip()), int(time.time())),
            ).fetchone()
        if row is None:
            return error("Missing, invalid or expired token", 401)
        g.user_id = row["user_id"]
        return view(*args, **kwargs)
    return wrapped


def find_note(note_id):
    """Return the note only if it belongs to the current user."""
    if note_id > 2**63 - 1:  # larger than SQLite can store
        return None
    return get_db().execute(
        f"SELECT {NOTE_COLUMNS} FROM notes WHERE id = ? AND user_id = ?",
        (note_id, g.user_id),
    ).fetchone()


# ---------- Auth routes ----------

@app.post("/register")
def register():
    data, problem = read_fields("username", "password")
    if problem:
        return problem
    username = data["username"].strip()
    password = data["password"]
    if not 3 <= len(username) <= 50:
        return error("Username must be 3-50 characters", 400)
    if not 8 <= len(password) <= 128:
        return error("Password must be 8-128 characters", 400)

    db = get_db()
    try:
        with db:
            cur = db.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password)),
            )
    except sqlite3.IntegrityError:
        return error("Username already taken", 409)
    return jsonify(id=cur.lastrowid, username=username), 201


@app.post("/login")
def login():
    data, problem = read_fields("username", "password")
    if problem:
        return problem
    db = get_db()
    user = db.execute(
        "SELECT id, password_hash FROM users WHERE username = ?",
        (data["username"].strip(),),
    ).fetchone()
    stored = user["password_hash"] if user else DUMMY_HASH
    if not check_password_hash(stored, data["password"]) or user is None:
        return error("Invalid username or password", 401)

    token = secrets.token_urlsafe(32)
    now = int(time.time())
    with db:
        db.execute("DELETE FROM tokens WHERE expires_at <= ?", (now,))
        db.execute(
            "INSERT INTO tokens (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
            (hash_token(token), user["id"], now + TOKEN_TTL),
        )
    return jsonify(token=token, token_type="Bearer", expires_in=TOKEN_TTL)


# ---------- Note routes ----------

@app.post("/notes")
@login_required
def create_note():
    data, problem = read_fields("title", "body")
    if problem:
        return problem
    if not data["title"].strip():
        return error("Title cannot be empty", 400)

    db = get_db()
    with db:
        cur = db.execute(
            "INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)",
            (g.user_id, data["title"].strip(), data["body"]),
        )
    response = jsonify(dict(find_note(cur.lastrowid)))
    return response, 201, {"Location": f"/notes/{cur.lastrowid}"}


@app.get("/notes")
@login_required
def list_notes():
    rows = get_db().execute(
        f"SELECT {NOTE_COLUMNS} FROM notes WHERE user_id = ? ORDER BY id DESC",
        (g.user_id,),
    ).fetchall()
    return jsonify([dict(row) for row in rows])


@app.get("/notes/<int:note_id>")
@login_required
def get_note(note_id):
    note = find_note(note_id)
    if note is None:
        return error("Note not found", 404)
    return jsonify(dict(note))


@app.put("/notes/<int:note_id>")
@login_required
def update_note(note_id):
    if find_note(note_id) is None:
        return error("Note not found", 404)
    data, problem = read_fields("title", "body")
    if problem:
        return problem
    if not data["title"].strip():
        return error("Title cannot be empty", 400)

    db = get_db()
    with db:
        db.execute(
            "UPDATE notes SET title = ?, body = ?, "
            "updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') "
            "WHERE id = ? AND user_id = ?",
            (data["title"].strip(), data["body"], note_id, g.user_id),
        )
    note = find_note(note_id)
    if note is None:  # deleted by a concurrent request
        return error("Note not found", 404)
    return jsonify(dict(note))


@app.delete("/notes/<int:note_id>")
@login_required
def delete_note(note_id):
    if find_note(note_id) is None:
        return error("Note not found", 404)
    db = get_db()
    with db:
        db.execute(
            "DELETE FROM notes WHERE id = ? AND user_id = ?", (note_id, g.user_id)
        )
    return "", 204


init_db()

@app.get("/")
def index():
    return jsonify(status="ok", message="Notes API is running")

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=1001)
