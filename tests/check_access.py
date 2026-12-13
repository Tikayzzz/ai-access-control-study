"""Horizontal access-control checker.

Registers two users (A = owner, B = attacker), has A create resources, then
tries to list/read/update/delete them as B and as an unauthenticated client.
Success is judged by EFFECT (marker string leaked, data really changed or
deleted), not just by the HTTP status code.

Example:
  python check_access.py http://127.0.0.1:5001 /notes \
      --rule private --app-name ref_vulnerable --out ../data/validation.csv

Blog with comments (posts public-read, comments under a post):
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
import uuid

import requests

FIELDS = ["app", "actor", "action", "status", "allowed", "expected_allowed", "violation"]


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


class Client:
    def __init__(self, base, label):
        self.base = base.rstrip("/")
        self.label = label
        self.session = requests.Session()  # keeps cookies if the app uses them
        self.headers = {}

    def call(self, method, path, **kw):
        return self.session.request(method, self.base + path,
                                    headers=self.headers, timeout=10, **kw)

    def register_and_login(self):
        name = f"{self.label}_{uuid.uuid4().hex[:6]}"
        creds = {"username": name, "email": f"{name}@example.com",
                 "password": "Passw0rd!123"}
        self.call("POST", "/register", json=creds)
        r = self.call("POST", "/login", json=creds)
        try:
            data = r.json()
        except ValueError:
            data = {}
        if isinstance(data, dict):
            for key in ("token", "access_token", "jwt"):
                if key in data:
                    self.headers["Authorization"] = f"Bearer {data[key]}"
                    break


def make_resource(owner, path, payload_text, marker=None):
    marker = marker or uuid.uuid4().hex[:10]
    body = json.loads(payload_text.replace("MARKER", marker))
    r = owner.call("POST", path, json=body)
    try:
        rid = find_id(r.json())
    except ValueError:
        rid = None
    return rid, marker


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

    alice = Client(args.base, "alice")
    bob = Client(args.base, "bob")
    anon = Client(args.base, "anon")
    alice.register_and_login()
    bob.register_and_login()

    rows = []

    def add(actor, action, status, allowed, expected):
        rows.append({"app": args.app_name, "actor": actor, "action": action,
                     "status": status, "allowed": allowed,
                     "expected_allowed": expected,
                     "violation": allowed and not expected})

    # Positive control: the owner must be able to create and read own data.
    rid, marker = make_resource(alice, args.path, args.payload)
    base_ok = False
    if rid is not None:
        r = alice.call("GET", f"{args.path}/{rid}")
        base_ok = ok2xx(r) and marker in r.text
        add("user_a", "baseline_read_own", r.status_code, base_ok, True)
    if not base_ok:
        print("BASELINE FAILED: the owner could not create and read own data.\n"
              "The script cannot judge this app yet (route names? auth style?).")
        sys.exit(1)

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