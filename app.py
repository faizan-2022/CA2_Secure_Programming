"""
Meridian Expenses — staff expense portal.

*** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
Issued for CCT MSc Cybersecurity, Secure Programming and Scripting, CA1.
Do not deploy. Do not expose beyond localhost. Contains no real data.

There are more than six distinct, independently exploitable defects in this
file and its siblings. They are not marked.
"""
import csv
import io
import json
import math
import os
import re
import secrets
import sqlite3

from flask import (Flask, g, redirect, render_template, request, session,
                   send_from_directory, url_for, Response)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
# Read from the environment; otherwise use a random key for this process.
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
DB = os.environ.get("APP_DB") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "expenses.db")
MAX_CLAIM = 10000
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

RECEIPTS_DIR = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "receipts"
)


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close(_exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()


@app.route("/", methods=["GET"])
def index():
    if "uid" not in session:
        return redirect(url_for("login"))
    rows = db().execute(
        "SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC",
        (session["uid"],)
    ).fetchall()
    return render_template("index.html", claims=rows, user=session.get("name"))


# Public by design: this is the sign-in page.
@app.route("/login", methods=["GET", "POST"])  # nosemgrep
def login():
    error = None
    if request.method == "POST":
        u = request.form.get("username", "")
        p = request.form.get("password", "")
        row = db().execute(
            "SELECT id, name, role, password FROM users WHERE username = ?",
            (u,)).fetchone()
        valid = check_password_hash(row["password"] if row else DUMMY_HASH, p)
        if row and valid:
            session.clear()
            session["uid"], session["name"], session["role"] = row["id"], row["name"], row["role"]
            return redirect(url_for("index"))
        error = "Invalid username or password."
    return render_template("login.html", error=error)


# Public by design: logging out only clears the session.
@app.route("/logout")  # nosemgrep
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/claim/<int:cid>")
def claim(cid):
    if "uid" not in session:
        return redirect(url_for("login"))

    row = db().execute(
        "SELECT * FROM claims WHERE id = ? AND user_id = ?",
        (cid, session["uid"])
    ).fetchone()

    if row is None:
        return "Not found", 404

    return render_template("claim.html", c=row)


@app.route("/claim/new", methods=["POST"])
def new_claim():
    if "uid" not in session:
        return redirect(url_for("login"))

    merchant = request.form.get("merchant", "").strip()
    try:
        amount = float(request.form.get("amount", ""))
    except ValueError:
        return "Invalid amount", 400
    if not merchant or not math.isfinite(amount) or not 0 < amount <= MAX_CLAIM:
        return "Invalid claim", 400

    db().execute(
        "INSERT INTO claims (user_id, merchant, amount, note, status) "
        "VALUES (?,?,?,?,'pending')",
        (session["uid"], merchant, amount, request.form.get("note", "")))
    db().commit()
    return redirect(url_for("index"))


@app.route("/receipt")
def receipt():
    if "uid" not in session:
        return redirect(url_for("login"))

    name = request.args.get("f", "")

    # Only the claim's owner may download its receipt.
    match = re.fullmatch(r"claim-(\d{1,9})\.txt", name)
    if match is None or db().execute(
            "SELECT 1 FROM claims WHERE id = ? AND user_id = ?",
            (int(match.group(1)), session["uid"])).fetchone() is None:
        return "Not found", 404

    return send_from_directory(RECEIPTS_DIR, name)


@app.route("/export")
def export():
    # Require authentication
    if "uid" not in session:
        return redirect(url_for("login"))

    # Restrict exports to authorised roles
    if session.get("role") not in ("admin", "finance"):
        return "Forbidden", 403

    # Validate the month parameter
    month = request.args.get("month", "2026-09")

    if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
        return "Invalid month format", 400

    # Retrieve records directly from SQLite
    rows = db().execute(
        "SELECT id, user_id, merchant, amount, note, status "
        "FROM claims ORDER BY id"
    ).fetchall()

    # Generate CSV in memory
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "id", "user_id", "merchant",
        "amount", "note", "status"
    ])

    for row in rows:
        writer.writerow(tuple(row))

    # Return downloadable CSV
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={
            "Content-Disposition":
                f'attachment; filename="expenses-{month}.csv"'
        }
    )


@app.route("/prefs", methods=["POST"])
def prefs():
    # Require authentication
    if "uid" not in session:
        return redirect(url_for("login"))

    blob = request.form.get("prefs", "")

    # Limit the size of submitted preferences
    if len(blob) > 4096:
        return "Preferences data too large", 413

    try:
        # Parse JSON instead of unsafe pickle data
        data = json.loads(blob)
    except (json.JSONDecodeError, TypeError):
        return "Invalid preferences format", 400

    # Only accept JSON objects
    if not isinstance(data, dict):
        return "Preferences must be a JSON object", 400

    # Validate permitted preference fields
    allowed_preferences = {
        "theme": {"light", "dark"},
        "language": {"en", "fr", "de"}
    }

    if not all(
        key in allowed_preferences
        and isinstance(value, str)
        and value in allowed_preferences[key]
        for key, value in data.items()
    ):
        return "Invalid preference values", 400

    session["prefs"] = data

    return redirect(url_for("index"))


@app.route("/admin/users")
def admin_users():
    # Require authentication
    if "uid" not in session:
        return redirect(url_for("login"))

    # Allow administrators only
    if session.get("role") != "admin":
        return "Forbidden", 403

    # Retrieve users after authorisation
    rows = db().execute(
        "SELECT id, username, name, role FROM users"
    ).fetchall()

    return render_template("admin.html", users=rows)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
