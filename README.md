@'
# Defensive Security Assessment Capstone (Task 05)

 1. Scope, Authorization & Rules of Engagement
- **Target:** Local Flask application at `http://127.0.0.1:5000` (`app.py`)
- **Authorization:** Self-authorized assessment on a local lab environment owned by the student
- **Rules of Engagement:** Testing restricted strictly to `127.0.0.1:5000`; no external targets, no destructive denial-of-service floods, and no real credentials or personal data stored in the repository.

 2. Assessment Findings
| Area | Severity | Baseline Finding | Evidence |
| :--- | :--- | :--- | :--- |
| Configuration | Medium | Debug mode enabled (`DEBUG=True`) and security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Content-Security-Policy`) missing | `/search?q=test` response lacked defensive headers; server banner exposed `Werkzeug/3.1.9 Python/3.13.15` |
| Authentication | High | No rate limiting on `/login` and `session_id` cookie lacked `HttpOnly` and `SameSite` flags | 6 rapid failed logins all returned HTTP `401`; `HttpOnly` reported `False` |
| Validation | High | Reflected XSS in `/search` via unescaped `q` query parameter | Unescaped query parameter allowed arbitrary HTML/script injection |
| Dependencies | Low | Packages inspected via `pip list` on Python 3.13.15 (`Flask`, `Werkzeug` 3.1.9) | Baseline dependency inventory recorded |
| Logging | Medium | No structured audit log for failed logins or blocked attempts | No timestamped authentication event log in baseline |

 3. Remediations & Retest Results
- **Configuration:** Set `DEBUG=False` and added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Content-Security-Policy: default-src 'self'` via `@app.after_request`.
- **Authentication:** Added per-IP rate limiting (3 failed attempts per 60 seconds returning HTTP `429`) and set `httponly=True` and `samesite="Strict"` on `session_id`.
- **Validation:** Escaped user input with `html.escape()` and capped query length in `/search`.
- **Logging:** Added `security_audit.log` recording `LOGIN_FAILURE` and `RATE_LIMIT_BLOCKED` events with timestamps, source IP, and username without logging plaintext passwords.
- **Retest Proof:** Repeated failed logins returned `401`, `401`, `401`, `429`, `429`, and `security_audit.log` recorded `LOGIN_FAILURE` and `RATE_LIMIT_BLOCKED` entries.
'@ | Set-Content -Path "README.md" -Encoding UTF8