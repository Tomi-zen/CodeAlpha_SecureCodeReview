"""
VulnNotes - A small notes application with intentional security
vulnerabilities, built for a secure code review exercise.

CodeAlpha Cybersecurity Internship - Task 3: Secure Coding Review

DO NOT deploy this application anywhere public. It is deliberately
insecure for educational/review purposes only.
"""

from flask import Flask, request, g, redirect, render_template_string
import sqlite3

app = Flask(__name__)

# --- VULNERABILITY 1: Hardcoded secret key committed to source control ---
app.secret_key = "supersecret123"

DATABASE = "vulnnotes.db"


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
    return db


def init_db():
    db = get_db()
    db.execute(
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, user_id INTEGER, content TEXT)"
    )
    db.commit()


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # --- VULNERABILITY 2: Passwords stored in plaintext ---
        db = get_db()
        db.execute(
            "INSERT INTO users (username, password) VALUES ('%s', '%s')" % (username, password)
        )
        db.commit()
        return redirect("/login")

    return """
        <form method="post">
            Username: <input name="username"><br>
            Password: <input name="password" type="password"><br>
            <input type="submit">
        </form>
    """


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        # --- VULNERABILITY 3: SQL Injection via string formatting ---
        db = get_db()
        query = "SELECT * FROM users WHERE username = '%s' AND password = '%s'" % (username, password)
        cursor = db.execute(query)
        user = cursor.fetchone()

        if user:
            return redirect(f"/notes/{user[0]}")
        else:
            return "Invalid login"

    return """
        <form method="post">
            Username: <input name="username"><br>
            Password: <input name="password" type="password"><br>
            <input type="submit">
        </form>
    """


@app.route("/notes/<user_id>", methods=["GET", "POST"])
def notes(user_id):
    db = get_db()

    if request.method == "POST":
        content = request.form["content"]
        # SQL injection risk here too (string formatting again)
        db.execute("INSERT INTO notes (user_id, content) VALUES (%s, '%s')" % (user_id, content))
        db.commit()

    # --- VULNERABILITY 4: Insecure Direct Object Reference (IDOR) ---
    # No check that the logged-in user actually owns this user_id's notes -
    # anyone can view/add notes for any user_id just by changing the URL.
    cursor = db.execute("SELECT content FROM notes WHERE user_id = %s" % user_id)
    all_notes = cursor.fetchall()

    notes_html = "".join(f"<li>{n[0]}</li>" for n in all_notes)

    # --- VULNERABILITY 5: Reflected/Stored XSS ---
    # Note content is inserted directly into HTML with no escaping,
    # and render_template_string on user-influenced content is risky.
    page = f"""
        <h2>Notes for user {user_id}</h2>
        <ul>{notes_html}</ul>
        <form method="post">
            New note: <input name="content"><br>
            <input type="submit">
        </form>
    """
    return render_template_string(page)


@app.route("/")
def index():
    return "Welcome to VulnNotes. <a href='/register'>Register</a> | <a href='/login'>Login</a>"


if __name__ == "__main__":
    with app.app_context():
        init_db()
    # --- VULNERABILITY 6: Debug mode enabled ---
    # Exposes the interactive Werkzeug debugger (remote code execution risk)
    # and detailed stack traces to end users if an error occurs.
    app.run(debug=True, host="0.0.0.0")
