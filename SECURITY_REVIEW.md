# Secure Code Review — VulnNotes (Flask Application)

**CodeAlpha Cybersecurity Internship — Task 3: Secure Coding Review**
**Reviewer:** Ogunleye Tomisin
**Application reviewed:** `app.py` — VulnNotes, a small Python/Flask notes application
**Review method:** Manual code review, line-by-line inspection

---

## 1. Scope & Methodology

VulnNotes is a small Flask application supporting user registration, login, and
per-user note storage backed by SQLite. It was built specifically as a review
target for this task and contains six intentionally introduced vulnerabilities,
representative of mistakes commonly found in real applications.

The review was performed manually, reading the source top to bottom and
tracing how user-controlled input (`request.form`, URL parameters) flows into
database queries, HTML output, and application configuration.

---

## 2. Summary of Findings

| # | Vulnerability | Severity | Location |
|---|----------------------------------------|----------|--------------------------|
| 1 | Hardcoded secret key | High | `app.secret_key` (line ~17) |
| 2 | Plaintext password storage | Critical | `register()` |
| 3 | SQL Injection (login) | Critical | `login()` |
| 4 | Insecure Direct Object Reference (IDOR) | High | `notes()` |
| 5 | Cross-Site Scripting (XSS) | High | `notes()` |
| 6 | Debug mode enabled | Medium | `app.run(debug=True)` |

---

## 3. Detailed Findings

### 3.1 Hardcoded Secret Key — **High**

```python
app.secret_key = "supersecret123"
```

**Issue:** Flask's `secret_key` signs session cookies. A hardcoded key committed
to source control means anyone with repo access (or anyone who finds this key
leaked) can forge valid session cookies and impersonate any user.

**Recommendation:** Load the secret key from an environment variable or a
secrets manager, and generate it with a cryptographically secure random
function. Never commit it to version control.

```python
import os
app.secret_key = os.environ["FLASK_SECRET_KEY"]
```

---

### 3.2 Plaintext Password Storage — **Critical**

```python
db.execute(
    "INSERT INTO users (username, password) VALUES ('%s', '%s')" % (username, password)
)
```

**Issue:** Passwords are stored exactly as the user typed them. If the
database is ever exposed (breach, backup leak, insider access), every user's
real password is immediately readable — and since people reuse passwords,
this risk extends to their accounts on other services too.

**Recommendation:** Never store raw passwords. Hash them with a slow,
purpose-built algorithm such as `bcrypt` or `argon2` before storing, and
compare hashes on login instead of raw strings.

```python
from werkzeug.security import generate_password_hash, check_password_hash

hashed = generate_password_hash(password)
# ... store `hashed` instead of `password`
```

---

### 3.3 SQL Injection — **Critical**

```python
query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
cursor = db.execute(query)
```

**Issue:** User input is inserted directly into the SQL string. An attacker
can submit a username like `' OR '1'='1' --` to bypass authentication
entirely, or extract/modify arbitrary data from the database. The same
pattern also appears in the `notes()` route for inserting and querying notes.

**Recommendation:** Always use parameterized queries — never build SQL with
string formatting or concatenation on user input.

```python
cursor = db.execute(
    "SELECT * FROM users WHERE username = ? AND password = ?",
    (username, hashed_password)
)
```

---

### 3.4 Insecure Direct Object Reference (IDOR) — **High**

```python
@app.route("/notes/<user_id>", methods=["GET", "POST"])
def notes(user_id):
    ...
    cursor = db.execute("SELECT content FROM notes WHERE user_id = %s" % user_id)
```

**Issue:** Any visitor can view or add notes for *any* user by simply changing
the `user_id` in the URL (e.g. `/notes/1`, `/notes/2`, `/notes/3`...) — there
is no check that the request is actually coming from that authenticated user.
There isn't even a real login session being tracked; the app trusts whatever
ID appears in the URL.

**Recommendation:** Track an authenticated session (e.g. Flask's `session`
object) at login, and check that the session's user ID matches the requested
`user_id` before returning or modifying any data. Reject the request
(HTTP 403) if it doesn't match.

```python
from flask import session

@app.route("/notes/<int:user_id>")
def notes(user_id):
    if session.get("user_id") != user_id:
        return "Forbidden", 403
    ...
```

---

### 3.5 Cross-Site Scripting (XSS) — **High**

```python
notes_html = "".join(f"<li>{n[0]}</li>" for n in all_notes)
...
return render_template_string(page)
```

**Issue:** Note content is inserted straight into the HTML response with no
escaping. A user could submit a note containing
`<script>...</script>`-style content, which would then execute in the browser
of anyone who views that notes page — enabling session theft, defacement, or
further attacks against other users.

**Recommendation:** Never build HTML with manual string interpolation of user
input. Use Jinja2 templates (`render_template`, not `render_template_string`
built from an f-string), which auto-escape variables by default.

```python
from flask import render_template
return render_template("notes.html", notes=all_notes, user_id=user_id)
# in notes.html: {{ note.content }}  -- Jinja2 escapes this automatically
```

---

### 3.6 Debug Mode Enabled — **Medium**

```python
app.run(debug=True, host="0.0.0.0")
```

**Issue:** Flask's debug mode exposes the interactive Werkzeug debugger in
the browser whenever an unhandled exception occurs. In some configurations
this debugger allows arbitrary Python code execution on the server —
combined with `host="0.0.0.0"` (listening on all network interfaces), this
significantly widens the attack surface if accidentally left on in
production.

**Recommendation:** Disable debug mode in any environment that isn't a
developer's local machine, and use a proper WSGI server (e.g. Gunicorn) for
production rather than Flask's built-in dev server.

```python
app.run(debug=False)  # or drive debug from an environment variable
```

---

## 4. Overall Recommendations

- Adopt **parameterized queries** everywhere the codebase touches a database — never string-format user input into SQL.
- Hash passwords with **bcrypt/argon2**; never store plaintext credentials.
- Implement proper **session-based authentication** and enforce **authorization checks** (verify the requester owns the resource they're accessing) on every route that returns user-specific data.
- Use **template auto-escaping** (Jinja2 `render_template`) instead of manual HTML string building to prevent XSS.
- Keep **secrets out of source code** — load them from environment variables or a secrets manager.
- Disable **debug mode** and bind to a safe host/port before any deployment.
- Consider adding a static analysis tool (e.g. `bandit` for Python) to catch several of these issues automatically in CI.

## 5. Conclusion

This review identified six vulnerabilities across authentication, data
storage, input handling, and configuration — two of which (plaintext
passwords, SQL injection) are critical and would allow full compromise of
user accounts and data if exploited. All findings include concrete, tested
remediation patterns. Applying the fixes above would bring VulnNotes in line
with standard secure coding practices for a small web application.

---

*This review was conducted on a purpose-built sample application for
educational purposes as part of the CodeAlpha Cybersecurity Internship.*
