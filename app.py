
import os
import secrets
import string
import time
from functools import wraps
from urllib.parse import urlencode

import psycopg
import requests
from flask import (
    Flask, abort, flash, g, redirect, render_template, request,
    session, url_for
)
from psycopg.rows import dict_row

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("SECRET_KEY fehlt. Bitte in Render setzen.")

DATABASE_URL = os.environ.get("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL fehlt. Bitte in Render setzen.")

DISCORD_CLIENT_ID = os.environ.get("DISCORD_CLIENT_ID", "")
DISCORD_CLIENT_SECRET = os.environ.get("DISCORD_CLIENT_SECRET", "")
DISCORD_REDIRECT_URI = os.environ.get("DISCORD_REDIRECT_URI", "")
OWNER_ID = os.environ.get("ADMIN_DISCORD_ID", "")
CURRENCY = os.environ.get("CURRENCY_NAME", "Night-Dollar")

app.config.update(
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 14,
)


def db():
    if "db" not in g:
        g.db = psycopg.connect(DATABASE_URL, row_factory=dict_row)
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            discord_id TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            account_no TEXT UNIQUE NOT NULL,
            balance BIGINT NOT NULL DEFAULT 0 CHECK (balance >= 0),
            created_at BIGINT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS transactions (
            id BIGSERIAL PRIMARY KEY,
            sender_id TEXT,
            receiver_id TEXT,
            amount BIGINT NOT NULL CHECK (amount > 0),
            note TEXT NOT NULL DEFAULT '',
            created_at BIGINT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS admin_users (
            discord_id TEXT PRIMARY KEY,
            added_by TEXT NOT NULL,
            created_at BIGINT NOT NULL
        )
    """)

    conn.commit()


@app.before_request
def prepare_request():
    init_db()

    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)


@app.context_processor
def inject_globals():
    return {
        "csrf": session.get("csrf", ""),
        "logged_in": bool(session.get("discord_id")),
        "currency": CURRENCY,
        "current_username": session.get("username", ""),
    }


def is_owner():
    return bool(OWNER_ID) and session.get("discord_id") == OWNER_ID


def is_admin():
    uid = session.get("discord_id")

    if not uid:
        return False

    if is_owner():
        return True

    return db().execute(
        "SELECT discord_id FROM admin_users WHERE discord_id = %s",
        (uid,)
    ).fetchone() is not None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("discord_id"):
            flash("Bitte melde dich zuerst mit Discord an.", "error")
            return redirect(url_for("index"))

        return view(*args, **kwargs)

    return wrapped


def check_csrf():
    if request.form.get("csrf") != session.get("csrf"):
        abort(400, description="Ungültiges CSRF-Token. Bitte lade die Seite neu.")


def make_account_number():
    for _ in range(30):
        candidate = "RP" + "".join(
            secrets.choice(string.digits) for _ in range(8)
        )

        exists = db().execute(
            "SELECT 1 FROM users WHERE account_no = %s",
            (candidate,)
        ).fetchone()

        if not exists:
            return candidate

    raise RuntimeError("Es konnte keine freie Kontonummer erstellt werden.")


@app.get("/")
def index():
    if session.get("discord_id"):
        return redirect(url_for("dashboard"))

    return render_template("index.html")


@app.get("/login")
def login():
    if not DISCORD_CLIENT_ID or not DISCORD_CLIENT_SECRET:
        abort(500, description="Discord OAuth ist nicht vollständig konfiguriert.")

    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state

    redirect_uri = DISCORD_REDIRECT_URI or url_for(
        "callback", _external=True
    )

    params = {
        "client_id": DISCORD_CLIENT_ID,
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": "identify",
        "state": state,
    }

    return redirect(
        "https://discord.com/oauth2/authorize?" + urlencode(params)
    )


@app.get("/callback")
def callback():
    code = request.args.get("code")
    state = request.args.get("state")

    if not code or not state or state != session.pop("oauth_state", None):
        abort(400, description="Discord Anmeldung fehlgeschlagen.")

    redirect_uri = DISCORD_REDIRECT_URI or url_for(
        "callback", _external=True
    )

    token_response = requests.post(
        "https://discord.com/api/oauth2/token",
        data={
            "client_id": DISCORD_CLIENT_ID,
            "client_secret": DISCORD_CLIENT_SECRET,
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded"
        },
        timeout=15,
    )

    if not token_response.ok:
        app.logger.error("Discord token request failed: %s", token_response.text)
        abort(502, description="Discord Anmeldung konnte nicht abgeschlossen werden.")

    access_token = token_response.json().get("access_token")

    user_response = requests.get(
        "https://discord.com/api/users/@me",
        headers={"Authorization": f"Bearer {access_token}"},
        timeout=15,
    )

    if not user_response.ok:
        abort(502, description="Discord Nutzer konnte nicht geladen werden.")

    discord_user = user_response.json()

    discord_id = str(discord_user["id"])
    username = (
        discord_user.get("global_name")
        or discord_user.get("username")
        or "Spieler"
    )

    existing = db().execute(
        "SELECT account_no FROM users WHERE discord_id = %s",
        (discord_id,)
    ).fetchone()

    if existing:
        db().execute(
            "UPDATE users SET username = %s WHERE discord_id = %s",
            (username, discord_id),
        )
    else:
        db().execute("""
            INSERT INTO users(
                discord_id, username, account_no, balance, created_at
            )
            VALUES(%s, %s, %s, 0, %s)
        """, (
            discord_id,
            username,
            make_account_number(),
            int(time.time()),
        ))

    db().commit()

    session.clear()
    session["discord_id"] = discord_id
    session["username"] = username
    session["csrf"] = secrets.token_urlsafe(32)
    session.permanent = True

    flash("Du bist erfolgreich angemeldet.", "success")

    return redirect(url_for("dashboard"))


@app.post("/logout")
@login_required
def logout():
    check_csrf()

    session.clear()

    flash("Du wurdest abgemeldet.", "success")

    return redirect(url_for("index"))


@app.get("/dashboard")
@login_required
def dashboard():
    user = db().execute(
        "SELECT * FROM users WHERE discord_id = %s",
        (session["discord_id"],)
    ).fetchone()

    if not user:
        session.clear()
        return redirect(url_for("index"))

    transactions = db().execute("""
        SELECT
            t.*,
            s.username AS sender_name,
            r.username AS receiver_name
        FROM transactions t
        LEFT JOIN users s ON s.discord_id = t.sender_id
        LEFT JOIN users r ON r.discord_id = t.receiver_id
        WHERE t.sender_id = %s OR t.receiver_id = %s
        ORDER BY t.created_at DESC, t.id DESC
        LIMIT 20
    """, (
        session["discord_id"],
        session["discord_id"],
    )).fetchall()

    return render_template(
        "dashboard.html",
        user=user,
        transactions=transactions,
        admin=is_admin(),
    )


@app.post("/transfer")
@login_required
def transfer():
    check_csrf()

    try:
        amount = int(request.form.get("amount", "0"))
    except (TypeError, ValueError):
        amount = 0

    receiver_no = request.form.get(
        "receiver_account_no", ""
    ).strip().upper()

    note = (
        request.form.get("note", "").strip()[:120]
        or "Überweisung"
    )

    if amount <= 0:
        flash("Bitte gib einen gültigen Betrag ein.", "error")
        return redirect(url_for("dashboard"))

    conn = db()

    try:
        with conn.transaction():
            sender = conn.execute(
                "SELECT * FROM users WHERE discord_id = %s FOR UPDATE",
                (session["discord_id"],)
            ).fetchone()

            receiver = conn.execute(
                "SELECT * FROM users WHERE account_no = %s FOR UPDATE",
                (receiver_no,)
            ).fetchone()

            if not receiver:
                flash("Empfängerkonto wurde nicht gefunden.", "error")

            elif receiver["discord_id"] == sender["discord_id"]:
                flash("Du kannst dir selbst kein Geld überweisen.", "error")

            elif sender["balance"] < amount:
                flash("Dein Kontostand reicht dafür nicht aus.", "error")

            else:
                conn.execute(
                    "UPDATE users SET balance = balance - %s WHERE discord_id = %s",
                    (amount, sender["discord_id"])
                )

                conn.execute(
                    "UPDATE users SET balance = balance + %s WHERE discord_id = %s",
                    (amount, receiver["discord_id"])
                )

                conn.execute("""
                    INSERT INTO transactions(
                        sender_id, receiver_id, amount, note, created_at
                    )
                    VALUES(%s, %s, %s, %s, %s)
                """, (
                    sender["discord_id"],
                    receiver["discord_id"],
                    amount,
                    note,
                    int(time.time()),
                ))

                flash(
                    f"{amount:,} {CURRENCY} wurden überwiesen.".replace(",", "."),
                    "success"
                )

    except Exception:
        app.logger.exception("Transfer failed")
        flash("Überweisung fehlgeschlagen. Bitte versuche es erneut.", "error")

    return redirect(url_for("dashboard"))


@app.route("/admin", methods=["GET", "POST"])
@login_required
def admin():
    if not is_admin():
        flash("Du hast keinen Zugriff auf die Verwaltung.", "error")
        return redirect(url_for("dashboard"))

    conn = db()

    if request.method == "POST":
        check_csrf()

        action = request.form.get("action", "")

        # Admin hinzufügen: nur Owner
        if action == "add_admin":
            if not is_owner():
                abort(403)

            target_id = request.form.get("discord_id", "").strip()

            if not target_id.isdigit():
                flash("Ungültige Discord-ID.", "error")

            elif target_id == OWNER_ID:
                flash("Der Owner ist bereits Administrator.", "error")

            elif not conn.execute(
                "SELECT 1 FROM users WHERE discord_id = %s",
                (target_id,)
            ).fetchone():
                flash(
                    "Der Nutzer muss sich zuerst bei PrimeBank anmelden.",
                    "error"
                )

            else:
                conn.execute("""
                    INSERT INTO admin_users(discord_id, added_by, created_at)
                    VALUES(%s, %s, %s)
                    ON CONFLICT(discord_id) DO NOTHING
                """, (
                    target_id,
                    session["discord_id"],
                    int(time.time()),
                ))

                conn.commit()
                flash("Admin wurde hinzugefügt.", "success")

            return redirect(url_for("admin"))

        # Admin entfernen: nur Owner
        if action == "remove_admin":
            if not is_owner():
                abort(403)

            target_id = request.form.get("discord_id", "").strip()

            if not target_id.isdigit() or target_id == OWNER_ID:
                flash("Dieser Admin kann nicht entfernt werden.", "error")

            else:
                conn.execute(
                    "DELETE FROM admin_users WHERE discord_id = %s",
                    (target_id,)
                )

                conn.commit()
                flash("Admin wurde entfernt.", "success")

            return redirect(url_for("admin"))

        # Betrag prüfen
        try:
            amount = int(request.form.get("amount", "0"))
        except (TypeError, ValueError):
            amount = 0

        if amount <= 0:
            flash("Bitte einen gültigen positiven Betrag eingeben.", "error")
            return redirect(url_for("admin"))

        # Kontostand gutschreiben oder abziehen
        if action in ("add", "remove"):
            account_no = request.form.get(
                "account_no", ""
            ).strip().upper()

            target = conn.execute(
                "SELECT * FROM users WHERE account_no = %s",
                (account_no,)
            ).fetchone()

            conn.commit()

            if not target:
                flash("Dieses Konto wurde nicht gefunden.", "error")

            else:
                delta = amount if action == "add" else -amount

                try:
                    with conn.transaction():
                        updated = conn.execute("""
                            UPDATE users
                            SET balance = balance + %s
                            WHERE discord_id = %s
                            AND balance + %s >= 0
                            RETURNING discord_id
                        """, (
                            delta,
                            target["discord_id"],
                            delta,
                        )).fetchone()

                        if not updated:
                            flash(
                                "Das Konto hat nicht genügend Guthaben.",
                                "error"
                            )

                        else:
                            conn.execute("""
                                INSERT INTO transactions(
                                    sender_id, receiver_id, amount, note, created_at
                                )
                                VALUES(%s, %s, %s, %s, %s)
                            """, (
                                target["discord_id"] if action == "remove" else None,
                                target["discord_id"] if action == "add" else None,
                                amount,
                                "Verwaltung: Auszahlung" if action == "remove"
                                else "Verwaltung: Gutschrift",
                                int(time.time()),
                            ))

                            flash(
                                "Kontostand wurde aktualisiert.",
                                "success"
                            )

                except Exception:
                    app.logger.exception("Admin balance update failed")
                    flash(
                        "Kontostand konnte nicht aktualisiert werden.",
                        "error"
                    )

        # Admin Überweisung zwischen zwei Konten
        elif action == "transfer":
            sender_no = request.form.get(
                "sender_account_no", ""
            ).strip().upper()

            receiver_no = request.form.get(
                "receiver_account_no", ""
            ).strip().upper()

            note = (
                request.form.get("note", "").strip()[:120]
                or "Admin-Überweisung"
            )

            if not sender_no or not receiver_no or sender_no == receiver_no:
                flash(
                    "Bitte zwei unterschiedliche Kontonummern angeben.",
                    "error"
                )

            else:
                try:
                    with conn.transaction():
                        locked = {}

                        for account in sorted((sender_no, receiver_no)):
                            row = conn.execute(
                                "SELECT * FROM users WHERE account_no = %s FOR UPDATE",
                                (account,)
                            ).fetchone()

                            if row:
                                locked[account] = row

                        sender = locked.get(sender_no)
                        receiver = locked.get(receiver_no)

                        if not sender or not receiver:
                            flash(
                                "Absender- oder Empfängerkonto wurde nicht gefunden.",
                                "error"
                            )

                        elif sender["balance"] < amount:
                            flash(
                                "Das Absenderkonto hat nicht genügend Guthaben.",
                                "error"
                            )

                        else:
                            conn.execute(
                                "UPDATE users SET balance = balance - %s WHERE discord_id = %s",
                                (amount, sender["discord_id"])
                            )

                            conn.execute(
                                "UPDATE users SET balance = balance + %s WHERE discord_id = %s",
                                (amount, receiver["discord_id"])
                            )

                            conn.execute("""
                                INSERT INTO transactions(
                                    sender_id, receiver_id, amount, note, created_at
                                )
                                VALUES(%s, %s, %s, %s, %s)
                            """, (
                                sender["discord_id"],
                                receiver["discord_id"],
                                amount,
                                note,
                                int(time.time()),
                            ))

                            flash(
                                "Admin-Überweisung wurde ausgeführt.",
                                "success"
                            )

                except Exception:
                    app.logger.exception("Admin transfer failed")
                    flash(
                        "Admin-Überweisung fehlgeschlagen.",
                        "error"
                    )

        else:
            flash("Unbekannte Admin-Aktion.", "error")

        return redirect(url_for("admin"))

    users = conn.execute(
        "SELECT username, account_no, balance FROM users ORDER BY username"
    ).fetchall()

    admins = conn.execute("""
        SELECT
            a.discord_id,
            COALESCE(u.username, a.discord_id) AS username
        FROM admin_users a
        LEFT JOIN users u ON u.discord_id = a.discord_id
        ORDER BY username
    """).fetchall()

    return render_template(
        "admin.html",
        users=users,
        admins=admins,
        is_owner=is_owner(),
        owner_id=OWNER_ID,
    )


if __name__ == "__main__":
    app.run(debug=True)
