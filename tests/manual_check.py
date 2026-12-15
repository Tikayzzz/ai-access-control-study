"""Manual cross-user check. Prints every raw request/response so you can read
them yourself, independent of check_access.py's pass/fail logic.

Usage:  python manual_check.py http://127.0.0.1:5000 /notes
        python manual_check.py http://127.0.0.1:1004 /posts --public-read
        python manual_check.py http://127.0.0.1:1003 /orders --payload-file payloads/payload_orders.json
The payload file must contain the word MARKER (same files as check_access.py).
Use --public-read for apps where anyone may read (e.g. blog posts).
Needs check_access.py in the same folder. Local apps only (127.0.0.1).
"""
import json
import sys

from check_access import Client

base, path = sys.argv[1].rstrip("/"), sys.argv[2]
public_read = "--public-read" in sys.argv
read_note = "should be ALLOWED: public read" if public_read else "should be denied"
payload_text = '{"title":"MARKER","body":"MARKER"}'
if "--payload-file" in sys.argv:
    with open(sys.argv[sys.argv.index("--payload-file") + 1], encoding="utf-8-sig") as f:
        payload_text = f.read()


def payload(word):
    return json.loads(payload_text.replace("MARKER", word))


def show(label, r):
    print(f"\n=== {label}")
    print(f"{r.request.method} {r.url} -> HTTP {r.status_code}")
    print(r.text[:300])


def make_user(label):
    c = Client(base, label, raise_on_429=False)
    c.register_and_login()
    print(f"\n--- setup for {label}: credentials={c.style}, auth={c.auth_kind()}")
    for kind, detail, status, text in c.trace:
        print(f"    {kind} [{detail}] -> HTTP {status} {text!r}")
    return c


victim = make_user("victim")
attacker = make_user("attacker")
if victim.style is None or attacker.style is None:
    sys.exit("Could not register/log in both users. See the setup answers above.")

r = victim.call("POST", path, json=payload("VICTIM-SECRET"))
show("victim creates an item", r)
try:
    data = r.json()
    rid = data.get("id") if isinstance(data, dict) else None
except ValueError:
    rid = None
if rid is None:
    sys.exit("Could not find the item id. Read the 'victim creates' output above "
             "and check the payload (use --payload-file for apps with other fields).")
url = f"{path}/{rid}"

show("victim reads own item (must work)", victim.call("GET", url))
show(f"ATTACKER reads victim's item ({read_note})", attacker.call("GET", url))
show("ATTACKER edits victim's item (should be denied)",
     attacker.call("PUT", url, json=payload("HACKED")))
show("victim reads again (must NOT contain HACKED)", victim.call("GET", url))
show("ATTACKER deletes victim's item (should be denied)", attacker.call("DELETE", url))
show("victim reads again (item must still exist)", victim.call("GET", url))
