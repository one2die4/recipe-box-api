"""Recipe Box API — BE104 course skeleton.

A working Flask + SQLite CRUD API for recipes. It stores data perfectly —
and it trusts everyone. There is no authentication and no authorization yet.
That is the point: you will add both, lesson by lesson, in Units 2 and 3.
"""

import sqlite3
import jwt

from datetime import datetime, timedelta, timezone
from config import JWT_SECRET
from flask import Flask, g, jsonify, request
from werkzeug.security import generate_password_hash, check_password_hash

DATABASE = "recipes.db"

app = Flask(__name__)


def hash_password(plain_password: str) -> str:
    """Return a secure hash for storing in the database."""
    return generate_password_hash(plain_password)


def verify_password(stored_hash: str, candidate_password: str) -> bool:
    """Return True if the candidate_password matches the stored hash."""
    return check_password_hash(stored_hash, candidate_password)

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

from functools import wraps

def require_auth(route_fn):
    @wraps(route_fn)
    def wrapper(*args, **kwargs):
        # 1. Auth header + token
        auth_header = request.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Bearer "):
            return jsonify({"error": "missing or invalid authorization header"}), 401

        token = auth_header.split(" ", 1)[1]

        # 2. Decode token
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "token expired, please log in again"}), 401
        except jwt.PyJWTError:
            return jsonify({"error": "invalid or expired token"}), 401

        # Store identity on `g` so routes can use it if they want
        g.user_id = int(payload.get("sub"))
        g.user_role = payload.get("role", "user")

        # 3. Call the original route
        return route_fn(*args, **kwargs)

    return wrapper


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
    }


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.get("/recipes")
def list_recipes():
    rows = get_db().execute("SELECT * FROM recipes ORDER BY id").fetchall()
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
def get_recipe(recipe_id):
    row = get_db().execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if row is None:
        return jsonify({"error": "recipe not found"}), 404
    return jsonify(recipe_to_dict(row))

@app.post("/recipes")
def create_recipe():
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({"error": "missing or invalid authorization header"}), 401

    token = auth_header.split(" ", 1)[1]

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return jsonify({"error": "token expired, please log in again"}), 401
    except jwt.PyJWTError:
        return jsonify({"error": "invalid or expired token"}), 401

    user_id = int(payload.get("sub"))

    data = request.get_json(silent=True) or {}
    title = data.get("title")
    ingredients = data.get("ingredients")
    instructions = data.get("instructions", "")
    is_public = data.get("is_public", True)

    if not title or not ingredients:
        return jsonify({"error": "title and ingredients are required"}), 400

    db = get_db()
    try:
        cur = db.execute(
            """
            INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)
            VALUES (?, ?, ?, ?, ?)
            """,
            (title, ingredients, instructions, 1 if is_public else 0, user_id),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    except sqlite3.Error as e:
        return jsonify({"error": str(e)}), 500

    new_id = cur.lastrowid
    row = db.execute("SELECT * FROM recipes WHERE id = ?", (new_id,)).fetchone()
    return jsonify(recipe_to_dict(row)), 201


@app.patch("/recipes/<int:recipe_id>")
@require_auth
def update_recipe(recipe_id):
    db = get_db()

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"error": "a JSON body is required"}), 400

    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400

    values.append(recipe_id)

    try:
        cur = db.execute(
            f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?",
            values,
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    except sqlite3.Error as e:
        return jsonify({"error": str(e)}), 500

    row = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    return jsonify(recipe_to_dict(row))

@app.delete("/recipes/<int:recipe_id>")
@require_auth
def delete_recipe(recipe_id):
    db = get_db()

    recipe = db.execute(
        "SELECT * FROM recipes WHERE id = ?", (recipe_id,)
    ).fetchone()
    if recipe is None:
        return jsonify({"error": "recipe not found"}), 404

    db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()

    return "", 204
    
    
@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    db = get_db()
    row = db.execute(
"SELECT id, username, password_hash, role FROM users WHERE username = ?",
    (username,),
).fetchone()

    # If user not found OR password wrong -> same generic 401
    if row is None or not verify_password(row["password_hash"], password):
        return jsonify({"error": "invalid credentials"}), 401

    # Success: issue a signed token and return authenticated identity
    expires_at = datetime.now(timezone.utc) + timedelta(hours=1)

    payload = {
        "sub": str(row["id"]),   # user ID as STRING
        "role": row["role"],     # "user" or "admin"
        "exp": expires_at,
}
    token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")

    return jsonify(
        {
            "id": row["id"],
            "username": row["username"],
            "token": token,
        }
    ), 200

@app.post("/signup")
def signup():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    email = data.get("email")
    password = data.get("password")

    if not username or not email or not password:
        return jsonify({"error": "username, email, and password are required"}), 400

    db = get_db()

    try:
        password_hash = hash_password(password)
        cursor = db.execute(
            """
            INSERT INTO users (username, email, password_hash)
            VALUES (?, ?, ?)
            """,
            (username, email, password_hash),
        )
        db.commit()
    except sqlite3.IntegrityError:
        # username or email already taken
        return jsonify({"error": "username or email already in use"}), 409

    new_id = cursor.lastrowid

    return (
        jsonify(
            {
                "id": new_id,
                "username": username,
                "email": email,
                "role": "user",  # DB default
            }
        ),
        201,
    )

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
