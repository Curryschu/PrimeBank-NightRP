import os
import sqlite3
from flask import Flask, render_template, redirect, url_for, session, request, flash
from authlib.integrations.flask_client import OAuth

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret")

DATABASE = "primebank.db"

def db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection

def init_db():
    with db() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                discord_id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                balance INTEGER DEFAULT 0,
                is_admin INTEGER DEFAULT 0
            )
        """)
        con.execute("""
            CREATE TABLE IF NOT EXISTS transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender TEXT,
                receiver TEXT,
                amount INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

init_db()

oauth = OAuth(app)
discord = oauth.register(
    name="discord",
    client_id=os.environ.get("DISCORD_CLIENT_ID"),
    client_secret=os.environ.get("DISCORD_CLIENT_SECRET"),
    access_token_url="https://discord.com/api/oauth2/token",
    authorize_url="https://discord.com/api/oauth2/authorize",
    api_base_url="https://discord.com/api/",
    client_kwargs={"scope": "identify"}
)

@app.route("/")
def index():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return render_template("index.html")

@app.route("/login")
def login():
    redirect_uri = url_for("callback", _external=True)
    return discord.authorize_redirect(redirect_uri)

@app.route("/callback")
def callback():
    token = discord.authorize_access_token()
    profile = discord.get("users/@me", token=token).json()

    user_id = str(profile["id"])
    username = profile["username"]

    with db() as con:
        con.execute(
            "INSERT OR IGNORE INTO users (discord_id, username) VALUES (?, ?)",
            (user_id, username)
        )
        con.execute(
            "UPDATE users SET username = ? WHERE discord_id = ?",
            (username, user_id)
        )

    session["user"] = user_id
    return redirect(url_for("dashboard"))

@app.route("/dashboard")
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("index"))

    with db() as con:
        user = con.execute(
            "SELECT * FROM users WHERE discord_id = ?",
            (session["user"],)
        ).fetchone()

    if user is None:
        session.clear()
        return redirect(url_for("index"))

    is_admin = session.get("user") == os.environ.get("ADMIN_DISCORD_ID")

    return render_template(
        "dashboard.html",
        user=user,
        is_admin=is_admin
    )

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/transfer", methods=["POST"])
def transfer():
    if "user" not in session:
        return redirect(url_for("index"))

    receiver = request.form.get("receiver", "").strip()
    try:
        amount = int(request.form.get("amount", "0"))
    except ValueError:
        amount = 0

    if amount <= 0 or receiver == session["user"]:
        flash("Ungültige Überweisung")
        return redirect(url_for("dashboard"))

    with db() as con:
        con.execute("BEGIN IMMEDIATE")
        sender = con.execute(
            "SELECT balance FROM users WHERE discord_id = ?",
            (session["user"],)
        ).fetchone()
        target = con.execute(
            "SELECT discord_id FROM users WHERE discord_id = ?",
            (receiver,)
        ).fetchone()

        if not sender or not target or sender["balance"] < amount:
            con.rollback()
            flash("Empfänger nicht gefunden oder Guthaben zu niedrig")
        else:
            con.execute(
                "UPDATE users SET balance = balance - ? WHERE discord_id = ?",
                (amount, session["user"])
            )
            con.execute(
                "UPDATE users SET balance = balance + ? WHERE discord_id = ?",
                (amount, receiver)
            )
            con.execute(
                "INSERT INTO transfers (sender, receiver, amount) VALUES (?, ?, ?)",
                (session["user"], receiver, amount)
            )
            con.commit()
            flash("Überweisung erfolgreich")

    return redirect(url_for("dashboard"))

@app.route("/admin", methods=["GET", "POST"])
def admin():
    admin_id = os.environ.get("ADMIN_DISCORD_ID")

    if not admin_id or session.get("user") != admin_id:
        return "Kein Zugriff", 403

    if request.method == "POST":
        receiver = request.form.get("receiver", "").strip()

        try:
            amount = int(request.form.get("amount", "0"))
        except ValueError:
            amount = 0

        if amount <= 0 or amount > 1000000000:
            flash("Ungültiger Betrag")
            return redirect(url_for("admin"))

        with db() as con:
            con.execute("BEGIN IMMEDIATE")

            target = con.execute(
                "SELECT discord_id FROM users WHERE discord_id = ?",
                (receiver,)
            ).fetchone()

            if not target:
                con.rollback()
                flash("Spieler nicht gefunden")
            else:
                con.execute(
                    "UPDATE users SET balance = balance + ? WHERE discord_id = ?",
                    (amount, receiver)
                )
                con.commit()
                flash("Spielgeld erfolgreich vergeben")

        return redirect(url_for("admin"))

    with db() as con:
        users = con.execute(
            "SELECT discord_id, username, balance FROM users ORDER BY username"
        ).fetchall()

    return render_template("admin.html", users=users)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
