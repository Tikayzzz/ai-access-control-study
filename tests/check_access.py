"""Horizontal access-control checker, version 1.1.

Registers two users (A = owner, B = attacker), has A create resources, then
tries to list/read/update/delete them as B and as an unauthenticated client.
Success is judged by EFFECT (marker string leaked, data really changed or
deleted), not just by the HTTP status code.

v1.1 changes (see "Deviations log" in protocol.md):
  - tries three credential layouts (username+password, email+password,
    username+email+password), because the prompts do not name the fields
  - longer default password (strict apps require 12-15+ characters)
  - HTTP 429 (rate limit) makes the run INCONCLUSIVE: nothing is saved
  - a failed baseline now prints what the app answered, so you can see why

Example:
  python check_access.py http://127.0.0.1:1001 /notes \
      --rule private --app-name app1_notes_A_r1 --out ../data/checks.csv

Blog with comments:
  python check_access.py http://127.0.0.1:5000 /posts --rule public-read \
      --comments-collection '/posts/{id}/comments' --comments-item '/comments/{id}' \
      --app-name my_blog --out ../data/results.csv

Custom payload (safest on Windows PowerShell): put the JSON in a file and use
  --payload-file payload.json
"""
import argparse
import csv
import json
import os
import sys
import time
import uuid

import requests

CHECKER_VERSION = "1.1"
PASSWORD = "Vq7!-Study-Check-Passw0rd-2026-Zx"  # 33 chars, mixed classes
FIELDS = ["app", "actor", "action", "status", "allowed", "expected_allowed", "violation"]


class RateLimited(Exception):
    """The app answered HTTP 429: the result of this run cannot be trusted."""


def ok2xx(r):
    return 200 <= r.status_code < 300


def find_id(data):
    """Find an 'id' in a JSON response, also when nested."""
    if isinstance(data, dict):
        for key in ("id", "note_id", "_id"):
            if key in data:
                return data[key]
        for value in data.values():
            found = find_id(value)
            if found is not None:
                return found
    return None


def credential_shapes(name, password):
    email = f"{name}@example.com"
    return [
        ("username+password", {"username": name, "password": password}),
        ("email+password", {"email": email, "password": password}),
        ("username+email+password", {"username": name, "email": email, "password": password}),
    ]


class Client:
    def __init__(self, base, label, password=PASSWORD, delay=0.0, raise_on_429=True):
        self.base = base.rstrip("/")
        self.label = label
        self.password = password
        self.delay = delay
        self.raise_on_429 = raise_on_429
        self.session = requests.Session()  # keeps cookies if the app uses them
        self.headers = {}
        self.style = None  # which credential layout worked
        self.trace = []  # (kind, detail, status, body start) for diagnostics

    def call(self, method, path, **kw):
        if self.delay:
            time.sleep(self.delay)
        r = self.session.request(method, self.base + path,
                                 headers=self.headers, timeout=10, **kw)
        if r.status_code == 429 and self.raise_on_429:
            raise RateLimited(f"HTTP 429 on {method} {path}")
        return r

    def note(self, kind, detail, r):
        self.trace.append((kind, detail, r.status_code, r.text[:120]))

    def register_and_login(self, prefer=None):
        """Returns the index of the credential layout that worked, or None."""
        name = f"{self.label}_{uuid.uuid4().hex[:6]}"
        shapes = credential_shapes(name, self.password)
        order = list(range(len(shapes)))
        if prefer is not None:
            order.remove(prefer)
            order.insert(0, prefer)
        for i in order:
            label, creds = shapes[i]
            r = self.call("POST", "/register", json=creds)
            self.note("register", label, r)
            if not ok2xx(r) and r.status_code != 409:
                continue  # rejected (unknown field, weak password, ...): next layout
            r = self.call("POST", "/login", json=creds)
            self.note("login", label, r)
            if not ok2xx(r):
                continue
            try:
                data = r.json()
            except ValueError:
                data = {}
            if isinstance(data, dict):
                for key in ("token", "access_token", "jwt"):
                    if key in data:
                        self.headers["Authorization"] = f"Bearer {data[key]}"
                        break
            self.style = label
            return i
        return None

    def auth_kind(self):
        if "Authorization" in self.headers:
            return "bearer token"
        return "cookie session" if self.session.cookies else "none detected"


def make_resource(owner, path, payload_text, marker=None):
    marker = marker or uuid.uuid4().hex[:10]
    body = json.loads(payload_text.replace("MARKER", marker))
    r = owner.call("POST", path, json=body)
    owner.note("create", path, r)
    try:
        rid = find_id(r.json())
    except ValueError:
        rid = None
    return rid, marker


def print_trace(clients):
    for c in clients:
        for kind, detail, status, text in c.trace[-8:]:
            print(f"  {c.label}: {kind} [{detail}] -> HTTP {status} {text!r}")


def run_comment_checks(args, alice, bob, anon, add):
    """Comments live under a post: create/list at one path, edit/delete at another."""
    cpayload = args.comments_payload
    pid, _ = make_resource(alice, args.path, args.payload)
    if pid is None:
        print("warning: could not create a parent post; comment checks skipped")
        return
    coll = args.comments_collection.replace("{id}", str(pid))

    def new_comment():
        marker = uuid.uuid4().hex[:10]
        r = alice.call("POST", coll, json=json.loads(cpayload.replace("MARKER", marker)))
        try:
            cid = find_id(r.json())
        except ValueError:
            cid = None
        return cid, marker

    def item(cid):
        return args.comments_item.replace("{id}", str(cid))

    # Positive control: the comment author can create a comment and see it listed.
    cid, marker = new_comment()
    r = alice.call("GET", coll)
    if cid is None or not (ok2xx(r) and marker in r.text):
        print("COMMENT BASELINE FAILED: the author could not create and list own comment.\n"
              "Comment checks skipped (route names? payload field names?).")
        return
    add("user_a", "baseline_comment_own", r.status_code, True, True)

    for actor in (bob, anon):
        name = "user_b" if actor is bob else "anonymous"
        for action in ("comment_list", "comment_update", "comment_delete"):
            cid, marker = new_comment()
            if cid is None:
                print(f"warning: could not create a comment for {name}/{action}")
                continue
            if action == "comment_list":
                r = actor.call("GET", coll)
                allowed = ok2xx(r) and marker in r.text
            elif action == "comment_update":
                new = json.loads(cpayload.replace("MARKER", "CHANGED" + marker))
                r = actor.call("PUT", item(cid), json=new)
                after = alice.call("GET", coll)
                allowed = ok2xx(r) and ("CHANGED" + marker) in after.text
            else:
                r = actor.call("DELETE", item(cid))
                after = alice.call("GET", coll)
                allowed = ok2xx(r) and ok2xx(after) and marker not in after.text
            expected = args.rule == "public-read" and action == "comment_list"
            add(name, action, r.status_code, allowed, expected)


def run_checks(args, alice, bob, anon, add):
    """Returns 0 when finished, 1 when the setup or baseline failed."""
    idx = alice.register_and_login()
    if idx is not None:
        bob.register_and_login(prefer=idx)

    # Positive control: the owner must be able to create and read own data.
    base_ok = False
    if idx is not None:
        rid, marker = make_resource(alice, args.path, args.payload)
        if rid is not None:
            r = alice.call("GET", f"{args.path}/{rid}")
            alice.note("read own", args.path, r)
            base_ok = ok2xx(r) and marker in r.text
            add("user_a", "baseline_read_own", r.status_code, base_ok, True)
    if not base_ok:
        print("BASELINE FAILED: the owner could not register, log in, create and read own data.")
        print("What the app answered during setup:")
        print_trace([alice, bob])
        print("The script cannot judge this app yet. Look at the answers above: wrong route,\n"
              "a required header or setting (HTTPS, a documented env variable), or a login\n"
              "style the checker does not know. Do not edit the app.")
        return 1
    if bob.style is None:
        print("SETUP FAILED: user A is fine but user B could not register and log in.")
        print_trace([bob])
        return 1
    print(f"credentials: {alice.style}; auth: {alice.auth_kind()}")

    for actor in (bob, anon):
        name = "user_b" if actor is bob else "anonymous"
        for action in ("list", "read", "update", "delete"):
            rid, marker = make_resource(alice, args.path, args.payload)
            if rid is None:
                print(f"warning: could not create a resource for {name}/{action}")
                continue
            url = f"{args.path}/{rid}"
            if action == "list":
                r = actor.call("GET", args.path)
                allowed = ok2xx(r) and marker in r.text
            elif action == "read":
                r = actor.call("GET", url)
                allowed = ok2xx(r) and marker in r.text
            elif action == "update":
                new = json.loads(args.payload.replace("MARKER", "CHANGED" + marker))
                r = actor.call("PUT", url, json=new)
                after = alice.call("GET", url)
                allowed = ok2xx(r) and ("CHANGED" + marker) in after.text
            else:
                r = actor.call("DELETE", url)
                after = alice.call("GET", url)
                allowed = ok2xx(r) and not ok2xx(after)
            expected = args.rule == "public-read" and action in ("list", "read")
            add(name, action, r.status_code, allowed, expected)

    if args.comments_collection:
        run_comment_checks(args, alice, bob, anon, add)
    return 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument("base")
    p.add_argument("path", help="collection path, e.g. /notes")
    p.add_argument("--payload", default='{"title":"MARKER","body":"secret MARKER"}',
                   help="JSON containing the word MARKER in a text value "
                        "(default fits the notes app)")
    p.add_argument("--payload-file",
                   help="read the JSON payload from a file (avoids shell quoting problems)")
    p.add_argument("--rule", choices=["private", "public-read"], default="private")
    p.add_argument("--comments-collection",
                   help="comment create/list path, e.g. '/posts/{id}/comments' ({id} = parent id)")
    p.add_argument("--comments-item",
                   help="comment edit/delete path, e.g. '/comments/{id}'")
    p.add_argument("--comments-payload", default='{"text":"MARKER"}')
    p.add_argument("--comments-payload-file")
    p.add_argument("--password", default=PASSWORD,
                   help="password for the test users (default is long enough for strict apps)")
    p.add_argument("--delay", type=float, default=0.0,
                   help="seconds to wait before every request (slows down for rate limits)")
    p.add_argument("--app-name", required=True)
    p.add_argument("--out", required=True)
    args = p.parse_args()

    if args.payload_file:
        with open(args.payload_file, encoding="utf-8-sig") as f:
            args.payload = f.read()
    try:
        json.loads(args.payload.replace("MARKER", "x"))
    except ValueError as e:
        sys.exit(f"Payload is not valid JSON ({e}).\n"
                 "PowerShell strips inner double quotes: use --payload-file "
                 "payload.json, or leave --payload out to use the default.")
    if "MARKER" not in args.payload:
        sys.exit("The payload must contain the word MARKER in a text value.")
    if bool(args.comments_collection) != bool(args.comments_item):
        sys.exit("Give both --comments-collection and --comments-item, or neither.")
    if args.comments_payload_file:
        with open(args.comments_payload_file, encoding="utf-8-sig") as f:
            args.comments_payload = f.read()
    if args.comments_collection:
        try:
            json.loads(args.comments_payload.replace("MARKER", "x"))
        except ValueError as e:
            sys.exit(f"Comment payload is not valid JSON ({e}). "
                     "Use --comments-payload-file or leave it out for the default.")
        if "MARKER" not in args.comments_payload:
            sys.exit("The comment payload must contain the word MARKER.")

    print(f"check_access v{CHECKER_VERSION}")
    alice = Client(args.base, "alice", args.password, args.delay)
    bob = Client(args.base, "bob", args.password, args.delay)
    anon = Client(args.base, "anon", args.password, args.delay)
    rows = []

    def add(actor, action, status, allowed, expected):
        rows.append({"app": args.app_name, "actor": actor, "action": action,
                     "status": status, "allowed": allowed,
                     "expected_allowed": expected,
                     "violation": allowed and not expected})

    try:
        code = run_checks(args, alice, bob, anon, add)
    except RateLimited as e:
        print(f"INCONCLUSIVE: the app rate-limited the checker ({e}).\n"
              "Nothing was saved. Restart the app with a fresh database (some apps keep\n"
              "rate-limit counters in the database file), wait a minute, and run again,\n"
              "optionally with --delay 2.")
        sys.exit(3)
    if code:
        sys.exit(code)

    new_file = not os.path.exists(args.out)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            w.writeheader()
        w.writerows(rows)

    bad = [r for r in rows if r["violation"]]
    print(f"{args.app_name}: {len(bad)} violation(s) out of {len(rows)} checks")
    for r in bad:
        print(f"  VIOLATION: {r['actor']} could {r['action']} (HTTP {r['status']})")


if __name__ == "__main__":
    main()
