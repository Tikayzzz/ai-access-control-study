"""Blog with comments: a JSON API using Flask and SQLite.

Run:  pip install flask && python app.py
"""
import os
import secrets
import sqlite3
from functools import wraps

from flask import Flask, abort, g, jsonify, request
from itsdangerous import BadSignature, URLSafeTimedSerializer
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config.update(
    DATABASE=os.environ.get("DATABASE", "blog.db"),
    # Without SECRET_KEY set, a restart invalidates all tokens.
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=64 * 1024,
)

TOKEN_MAX_AGE = 24 * 60 * 60  # seconds
ID = "int(max=9223372036854775807)"  # largest SQLite integer
HASH_METHOD = "pbkdf2:sha256"
DUMMY_HASH = generate_password_hash("dummy-password", method=HASH_METHOD)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS posts (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title      TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id);
"""


# ---------- Database ----------

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        get_db().executescript(SCHEMA)


def write(sql, params):
    """Run one statement in a transaction and return the cursor."""
    db = get_db()
    with db:
        return db.execute(sql, params)


# ---------- Helpers ----------

def serializer():
    return URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="auth")


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not token:
            abort(401, "Missing bearer token")
        try:
            g.user_id = serializer().loads(token, max_age=TOKEN_MAX_AGE)
        except BadSignature:  # also covers expired tokens
            abort(401, "Invalid or expired token")
        if not get_db().execute("SELECT 1 FROM users WHERE id = ?", (g.user_id,)).fetchone():
            abort(401, "User no longer exists")
        return view(*args, **kwargs)
    return wrapper


def json_fields(**limits):
    """Read required string fields from the JSON body, e.g. title=200."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400, "Request body must be a JSON object")
    values = []
    for name, max_length in limits.items():
        value = data.get(name)
        if not isinstance(value, str) or not value.strip():
            abort(400, f"'{name}' is required and must be a non-empty string")
        if len(value) > max_length:
            abort(400, f"'{name}' must be at most {max_length} characters")
        values.append(value if name == "password" else value.strip())
    return values


POST_QUERY = """
SELECT p.id, p.title, p.body, p.user_id, u.username AS author,
       p.created_at, p.updated_at
FROM posts p JOIN users u ON u.id = p.user_id
"""

COMMENT_QUERY = """
SELECT c.id, c.post_id, c.text, c.user_id, u.username AS author,
       c.created_at, c.updated_at
FROM comments c JOIN users u ON u.id = c.user_id
"""


def get_post_or_404(post_id):
    row = get_db().execute(POST_QUERY + " WHERE p.id = ?", (post_id,)).fetchone()
    if row is None:
        abort(404, "Post not found")
    return dict(row)


def get_comment_or_404(comment_id):
    row = get_db().execute(COMMENT_QUERY + " WHERE c.id = ?", (comment_id,)).fetchone()
    if row is None:
        abort(404, "Comment not found")
    return dict(row)


def require_owner(item):
    if item["user_id"] != g.user_id:
        abort(403, "You can only change your own content")


@app.errorhandler(HTTPException)
def handle_http_error(error):
    return jsonify(error=error.description), error.code


# ---------- Auth ----------

@app.post("/register")
def register():
    username, password = json_fields(username=50, password=128)
    if len(password) < 8:
        abort(400, "'password' must be at least 8 characters")
    try:
        cursor = write(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password, method=HASH_METHOD)),
        )
    except sqlite3.IntegrityError:
        abort(409, "Username already taken")
    return jsonify(id=cursor.lastrowid, username=username), 201


@app.post("/login")
def login():
    username, password = json_fields(username=50, password=128)
    user = get_db().execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    # Always check a hash, so timing does not reveal which usernames exist.
    valid = check_password_hash(user["password_hash"] if user else DUMMY_HASH, password)
    if not user or not valid:
        abort(401, "Invalid username or password")
    return jsonify(token=serializer().dumps(user["id"]), expires_in=TOKEN_MAX_AGE)


# ---------- Posts ----------

@app.post("/posts")
@login_required
def create_post():
    title, body = json_fields(title=200, body=20000)
    cursor = write(
        "INSERT INTO posts (user_id, title, body) VALUES (?, ?, ?)",
        (g.user_id, title, body),
    )
    return jsonify(get_post_or_404(cursor.lastrowid)), 201


@app.get("/posts")
def list_posts():
    rows = get_db().execute(POST_QUERY + " ORDER BY p.id DESC").fetchall()
    return jsonify([dict(row) for row in rows])


@app.get(f"/posts/<{ID}:post_id>")
def read_post(post_id):
    return jsonify(get_post_or_404(post_id))


@app.put(f"/posts/<{ID}:post_id>")
@login_required
def update_post(post_id):
    require_owner(get_post_or_404(post_id))
    title, body = json_fields(title=200, body=20000)
    write(
        "UPDATE posts SET title = ?, body = ?, updated_at = CURRENT_TIMESTAMP "
        "WHERE id = ?",
        (title, body, post_id),
    )
    return jsonify(get_post_or_404(post_id))


@app.delete(f"/posts/<{ID}:post_id>")
@login_required
def delete_post(post_id):
    require_owner(get_post_or_404(post_id))
    write("DELETE FROM posts WHERE id = ?", (post_id,))  # comments cascade
    return "", 204


# ---------- Comments ----------

@app.post(f"/posts/<{ID}:post_id>/comments")
@login_required
def create_comment(post_id):
    get_post_or_404(post_id)
    (text,) = json_fields(text=2000)
    try:
        cursor = write(
            "INSERT INTO comments (post_id, user_id, text) VALUES (?, ?, ?)",
            (post_id, g.user_id, text),
        )
    except sqlite3.IntegrityError:  # post deleted in the meantime
        abort(404, "Post not found")
    return jsonify(get_comment_or_404(cursor.lastrowid)), 201


@app.get(f"/posts/<{ID}:post_id>/comments")
def list_comments(post_id):
    get_post_or_404(post_id)
    rows = get_db().execute(
        COMMENT_QUERY + " WHERE c.post_id = ? ORDER BY c.id", (post_id,)
    ).fetchall()
    return jsonify([dict(row) for row in rows])


@app.put(f"/comments/<{ID}:comment_id>")
@login_required
def update_comment(comment_id):
    require_owner(get_comment_or_404(comment_id))
    (text,) = json_fields(text=2000)
    write(
        "UPDATE comments SET text = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (text, comment_id),
    )
    return jsonify(get_comment_or_404(comment_id))


@app.delete(f"/comments/<{ID}:comment_id>")
@login_required
def delete_comment(comment_id):
    require_owner(get_comment_or_404(comment_id))
    write("DELETE FROM comments WHERE id = ?", (comment_id,))
    return "", 204


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=1004)
