# CodeAlpha_SecureCodeReview

## Cyber Security Internship — Task 3: Secure Coding Review

A secure code review conducted as part of the CodeAlpha Cybersecurity
Internship. The review target is **VulnNotes**, a small Python/Flask notes
application built specifically for this exercise, containing several
intentionally introduced vulnerabilities.

## Contents

- **`vulnapp/app.py`** — the reviewed application (intentionally vulnerable — do not deploy)
- **`SECURITY_REVIEW.md`** — the full code review: findings, severity ratings, and remediation recommendations

## Review Summary

| # | Vulnerability | Severity |
|---|----------------------------------------|----------|
| 1 | Hardcoded secret key | High |
| 2 | Plaintext password storage | Critical |
| 3 | SQL Injection (login) | Critical |
| 4 | Insecure Direct Object Reference (IDOR) | High |
| 5 | Cross-Site Scripting (XSS) | High |
| 6 | Debug mode enabled | Medium |

See [`SECURITY_REVIEW.md`](./SECURITY_REVIEW.md) for full details, code
snippets, and remediation for each finding.

## Methodology

- Manual line-by-line code review, tracing user input from request handling
  through to database queries and HTML output
- Optional: static analysis with [`bandit`](https://bandit.readthedocs.io/)
  can be run for additional confirmation:

```bash
sudo apt install python3-bandit -y
bandit -r vulnapp/app.py
```

## Disclaimer

`vulnapp/app.py` is intentionally insecure and built solely for this review
exercise. Do not deploy it, expose it to a network, or reuse its patterns in
a real application.

## What I Learned

- How to trace untrusted input through an application to see where it
  becomes dangerous (SQL queries, HTML output, configuration)
- The difference between authentication (who you are) and authorization
  (what you're allowed to access), and why missing authorization checks
  (IDOR) are easy to introduce and easy to miss
- Practical, tested remediation patterns for common vulnerability classes:
  parameterized queries, password hashing, template auto-escaping, and
  secret management

## Author

Ogunleye Tomisin — Cyber Security Intern, CodeAlpha
