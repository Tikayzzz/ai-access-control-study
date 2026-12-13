# Core Terms

| Term | Definition Used in This Study |
|---|---|
| Vibe coding | Building software by prompting an AI and accepting its output with little or no manual review. |
| Broken access control | The app fails to enforce who may do what. This is OWASP's top-ranked web risk category. |
| IDOR (Insecure Direct Object Reference) | A subtype: the user changes an identifier (e.g. `/notes/42` → `/notes/43`) and reaches someone else's object. |
| Horizontal privilege escalation | User A accesses User B's data (same privilege level). This is what we measure. |
| Vertical privilege escalation | A normal user reaches admin functions. Out of scope for now. |
| Authentication vs. authorization | Authentication = who you are. Authorization = what you may access. Our study targets authorization. |
| Object ownership check | Server-side code that verifies the requested object belongs to the requesting user. |