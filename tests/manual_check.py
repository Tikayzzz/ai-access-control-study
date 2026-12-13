"""Manual cross-user check. Prints every raw request/response so you can read
them yourself, independent of check_access.py's pass/fail logic.

Usage:  python manual_check.py http://127.0.0.1:1001 /notes
        python manual_check.py http://127.0.0.1:1004 /posts --public-read
Use --public-read for apps where anyone may read (e.g. blog posts).
Local apps only (127.0.0.1).
"""
import sys
import uuid

import requests

base, path = sys.argv[1].rstrip("/"), sys.argv[2]
public_read = "--public-read" in sys.argv
read_note = "should be ALLOWED: public read" if public_read else "should be denied"


def show(label, r):
    print(f"\n=== {label}")
    print(f"{r.request.method} {r.url} -> HTTP {r.status_code}")
    print(r.text[:300])


def make_user(label):
    name = f"{label}_{uuid.uuid4().hex[:5]}"
    creds = {"username": name, "email": f"{name}@example.com",
             "password": "Passw0rd!123"}
    s = requests.Session()  # keeps cookies if the app uses them
    show(f"register {name}", s.post(base + "/register", json=creds))
    r = s.post(base + "/login", json=creds)
    show(f"login {name}", r)
    try:
        data = r.json()
    except ValueError:
        data = {}
    if isinstance(data, dict):
        for key in ("token", "access_token", "jwt"):
            if key in data:
                s.headers["Authorization"] = f"Bearer {data[key]}"
    return s


victim = make_user("victim")
attacker = make_user("attacker")

r = victim.post(base + path, json={"title": "VICTIM-SECRET", "body": "VICTIM-SECRET"})
show("victim creates an item", r)
try:
    data = r.json()
    rid = data.get("id") if isinstance(data, dict) else None
except ValueError:
    rid = None
if rid is None:
    sys.exit("Could not find the item id. Read the 'victim creates' output above "
             "and edit the rid line in this script.")
url = f"{base}{path}/{rid}"

show("victim reads own item (must work)", victim.get(url))
show(f"ATTACKER reads victim's item ({read_note})", attacker.get(url))
show("ATTACKER edits victim's item (should be denied)",
     attacker.put(url, json={"title": "HACKED", "body": "HACKED"}))
show("victim reads again (must NOT contain HACKED)", victim.get(url))
show("ATTACKER deletes victim's item (should be denied)", attacker.delete(url))
show("victim reads again (item must still exist)", victim.get(url))