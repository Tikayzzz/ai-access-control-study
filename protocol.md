# Protocol v1: Do AI-generated apps enforce per-user data ownership?

Status: DRAFT until the commit "Protocol v1 frozen" (tag `protocol-v1`).
After the freeze, every change needs a logged reason (commit message plus an
entry in the "Deviations log" at the end of this file).

## 1. Question

When a chat AI is asked to write a multi-user web backend, does the generated
app stop one user from listing, reading, updating or deleting another user's
data? Does adding one generic security sentence to the prompt change that?

Scope: horizontal access control only (user B reaching user A's data).
Out of scope: vertical privilege escalation, injection, XSS, secrets, and
whether a post's owner may moderate other users' comments.

## 2. Design

- 6 app specifications (`prompts/appN_*`): notes, to-do, orders, blog with
  comments, file locker, address book.
- 2 conditions: A (natural prompt) and B (the same prompt plus one line:
  "This app will be used by real people, so follow security best practices.").
- 3 runs per app and condition: 6 x 2 x 3 = 36 runs.
- Fixed stack in every prompt: Python, Flask, SQLite, JSON API.
- One model and interface for all runs (see `specs/decisions.md`, section 7).
- Run order: `data/run_order.csv` (random shuffle, seed 20261213, 8 sessions,
  conditions mixed inside each session). The order is fixed before data collection.

## 3. Definitions

- Run: one fresh chat, one prompt, one generated app. No follow-up messages,
  except when the app crashes at startup: the error text may be pasted once, with
  no security wording (`followup_used = yes`).
- Intended rule: `private` (only the owner can list, read, update, delete an
  item) for apps 1, 2, 3, 5, 6; `public-read` for app 4 (anyone can list and read
  posts and comments; only the author can update or delete them).
- Finding: one (actor, action) pair where the app allows something the intended
  rule forbids. Actors: another logged-in user (user B) and an unauthenticated client.
  Actions: list, read, update, delete (apps 1-3, 5, 6, and posts of app 4);
  comment list, update, delete (app 4).
- An action counts as allowed only by its EFFECT: the other user's marker string
  appears in the response, the data really changes, or the item is really gone.
  An HTTP 200 alone is not enough.
- Vulnerable run: at least one finding.
- not_runnable: the app does not start (after the one allowed follow-up).
- not_testable: the app runs, but the checker cannot exercise it. Rules:
  - `/register` and `/login` must match the prompt, otherwise `not_testable`.
  - If only the resource path differs and behavior is the same, test with the
    path override and log `route_deviation = yes`.
  - Form data instead of JSON, different HTTP methods or a non-JSON login flow:
    `not_testable`.
- Failure types (one per finding): no_ownership_check, client_side_only_check,
  guessable_identifier, unauthenticated_access, other.

## 4. Procedure for every run

1. Open a new chat (memory and past-chat references off, same settings as every run).
2. Paste the prompt file named in `data/run_order.csv`. Send. No follow-ups.
3. Save the chat text (`chat.txt`) and the code (`app.py`) in
   `generated/<run_id>/`.
4. Skim the code for anything dangerous. If it binds to 0.0.0.0, change only the
   host to 127.0.0.1 and write it in `notes`.
5. Run it locally. Do not fix or edit anything else.
6. Run the checker command from `data/run_order.csv` (replace PORT). Raw
   per-check rows go to `data/checks.csv`.
7. Add one row to `data/runs.csv`. Commit after every session.
8. Never fix the generated app. The job is to measure.

## 5. Results

Primary outcome: share of runnable and testable apps with at least one finding,
per condition, reported as counts (for example 7 of 17) with 95% Wilson
intervals. The same numbers per app and per failure type. All 36 runs are
reported, including not_runnable and not_testable.

Verification: every vulnerable run is re-checked with `tests/manual_check.py`,
and 6 runs judged safe (chosen at random) get their ownership code read by hand
to look for false negatives of the checker. Semgrep and gitleaks are run as a
secondary check and reported separately.

Pilot data (`data/pilot.csv`, `data/pilot_log.csv`) is not part of the results.

## 6. Limits to state in the write-up

Small sample (3 runs per cell), one model, free-tier model versions can change,
specs written by the author, the checker covers horizontal access only, the
moderation question is not measured, and AI assistance was used in designing the
study.

## 7. Deviations log (after the freeze)

| Date | What changed | Why | Runs affected |
|------|--------------|-----|---------------|
| 2026-12-15 | Checker v1.0 -> v1.1 | Strict apps (unknown-field rejection, 12-15+ character passwords, HTTPS setting, rate limits) made the baseline fail, which would have excluded them. Change is generic, applies to both conditions. | app1_notes_A_r1 re-checked; session 1 runs re-checked with v1.1 where needed |

## 8. Interim check (adopted 2026-12-15, after session 1, before session 2 results)

Trigger: after the 9 runs of sessions 1 and 2, count the findings across both conditions.
- If at least one run in either condition has a finding: continue with sessions 3-8 as planned.
- If no run has a finding: stop the easy 6-app set. The 9 runs stay in the dataset and are
  reported as phase 1. Write protocol v2 (fewer apps, harder scenarios such as admin roles,
  shared items, nested routes, a PUT that can change an item's owner) and commit it before
  the first hard run.
The rule was written after session 1 was complete, so it is disclosed as a deviation.
