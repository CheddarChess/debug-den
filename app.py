
import os
import sqlite3

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    jsonify
)

from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user
)

from werkzeug.security import generate_password_hash, check_password_hash

from RestrictedPython import compile_restricted, safe_globals
from RestrictedPython import PrintCollector
from RestrictedPython.Guards import safer_getattr, guarded_iter_unpack_sequence


app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "debug-den-local-development-key-change-before-launch"
)

DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "debugden.db")

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"


def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def create_database():
    connection = get_db()

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            xp INTEGER DEFAULT 0
        )
    """)

    connection.commit()
    connection.close()


# Automatically create the database when the app starts.
create_database()


class User(UserMixin):
    def __init__(self, user_id, username, xp):
        self.id = user_id
        self.username = username
        self.xp = xp


@login_manager.user_loader
def load_user(user_id):
    connection = get_db()

    user = connection.execute(
        "SELECT * FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    connection.close()

    if user:
        return User(user["id"], user["username"], user["xp"])

    return None


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/playground")
def playground():
    return render_template("playground.html")


@app.route("/learn")
def learn():
    return render_template("learn.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("profile"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3:
            flash("Username must be at least 3 characters long.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must be at least 8 characters long.")
            return redirect(url_for("register"))

        connection = get_db()

        try:
            hashed_password = generate_password_hash(password)

            connection.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hashed_password)
            )

            connection.commit()

            user = connection.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

            login_user(User(user["id"], user["username"], user["xp"]))

            return redirect(url_for("profile"))

        except sqlite3.IntegrityError:
            flash("That username is already taken.")
            return redirect(url_for("register"))

        finally:
            connection.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("profile"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        connection = get_db()

        user = connection.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        connection.close()

        if user and check_password_hash(user["password"], password):
            login_user(User(user["id"], user["username"], user["xp"]))
            return redirect(url_for("profile"))

        flash("Incorrect username or password.")

    return render_template("login.html")


@app.route("/profile")
@login_required
def profile():
    connection = get_db()

    user = connection.execute(
        "SELECT * FROM users WHERE id = ?",
        (current_user.id,)
    ).fetchone()

    connection.close()

    return render_template("profile.html", user=user)


@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect(url_for("home"))


@app.route("/get-xp")
def get_xp():
    if not current_user.is_authenticated:
        return jsonify({
            "success": False,
            "message": "Please log in to view your XP."
        }), 401

    connection = get_db()

    user = connection.execute(
        "SELECT xp FROM users WHERE id = ?",
        (current_user.id,)
    ).fetchone()

    connection.close()

    if user is None:
        return jsonify({
            "success": False,
            "message": "Account not found."
        }), 404

    current_user.xp = user["xp"]

    return jsonify({
        "success": True,
        "xp": user["xp"]
    })


@app.route("/award-xp", methods=["POST"])
def award_xp():
    if not current_user.is_authenticated:
        return jsonify({
            "success": False,
            "message": "Please log in to save your XP."
        }), 401

    connection = get_db()

    connection.execute(
        "UPDATE users SET xp = xp + 10 WHERE id = ?",
        (current_user.id,)
    )

    connection.commit()

    user = connection.execute(
        "SELECT xp FROM users WHERE id = ?",
        (current_user.id,)
    ).fetchone()

    connection.close()

    if user is None:
        return jsonify({
            "success": False,
            "message": "Account not found."
        }), 404

    current_user.xp = user["xp"]

    return jsonify({
        "success": True,
        "xp": user["xp"],
        "message": "10 XP saved!"
    })


@app.route("/run-code", methods=["POST"])
def run_code():
    data = request.get_json(silent=True) or {}
    code = data.get("code", "")

    try:
        byte_code = compile_restricted(code, "<user_code>", "exec")

        restricted_globals = safe_globals.copy()
        restricted_globals["_print_"] = PrintCollector
        restricted_globals["_getiter_"] = iter
        restricted_globals["_iter_unpack_sequence_"] = guarded_iter_unpack_sequence
        restricted_globals["_getattr_"] = safer_getattr

        exec(byte_code, restricted_globals)

        output = ""

        if "_print" in restricted_globals:
            output = restricted_globals["_print"]()

        return {"output": output}

    except Exception as error:
        return {"output": f"Error: {error}"}


if __name__ == "__main__":
    app.run(debug=True)
