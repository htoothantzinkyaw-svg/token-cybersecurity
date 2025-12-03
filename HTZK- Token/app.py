from flask import Flask, request, jsonify, render_template
from flask_bcrypt import Bcrypt
import secrets
import datetime
import sqlite3
import os

# Flask app setup
app = Flask(__name__)
bcrypt = Bcrypt(app)
DATABASE = 'database.db'

# Initialise the database
def init_db():
    with sqlite3.connect(DATABASE) as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            );
        ''')
        conn.execute('''
            CREATE TABLE IF NOT EXISTS tokens (
                token TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );
        ''')

# Home route
@app.route('/')
def index():
    return render_template('Front-end.html')  

# Register route
@app.route('/register', methods=['POST'])
def register():
    data = request.json
    username = data.get('username')
    password = data.get('password')
    role = data.get('role', 'user')

    hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')

    try:
        with sqlite3.connect(DATABASE) as conn:
            conn.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                (username, hashed_pw, role)
            )
        return jsonify('User registered successfully.'), 201
    except sqlite3.IntegrityError:
        return jsonify('Username already exists.'), 409

# Login route — generates and stores a random token
@app.route('/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username')
    password = data.get('password')

    with sqlite3.connect(DATABASE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT password, role FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()

    if user and bcrypt.check_password_hash(user[0], password):
        token = secrets.token_urlsafe(32)
        exp_time = (datetime.datetime.utcnow() + datetime.timedelta(seconds=30)).isoformat()

        with sqlite3.connect(DATABASE) as conn:
            conn.execute("INSERT INTO tokens (token, username, role, Expires_at) VALUES (?, ?, ?, ?)",
                         (token, username, user[1], exp_time))

        return jsonify({'token': token,
            'Expires_at': exp_time})

    return jsonify('Invalid username or password.'), 401

# Token verification route
@app.route('/verify', methods=['POST'])
def verify():
    token = request.json.get('token')
    now = datetime.datetime.utcnow().isoformat()

    with sqlite3.connect(DATABASE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username, role, expires_at FROM tokens WHERE token = ?", (token,))
        row = cursor.fetchone()

    if not row:
        return jsonify('Token not found'), 403
    if now > row[2]:
        return jsonify('Token has expired'), 401

    return jsonify(
        f"User : {row[0]} \n"
        f"Role : {row[1]}")

# WhoAmI route
@app.route('/whoami', methods=['POST'])
def whoami():
    token = request.json.get('token')
    now = datetime.datetime.utcnow().isoformat()

    with sqlite3.connect(DATABASE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username, role, expires_at FROM tokens WHERE token = ?", (token,))
        row = cursor.fetchone()

    if not row:
        return jsonify('Token not found'), 403
    if now > row[2]:
        return jsonify('Token expired'), 401

    return jsonify(
        f"Hello!! {row[1]} {row[0]}")

# Logout route    
@app.route('/logout', methods=['POST'])
def logout():
    token = request.json.get('token')
    with sqlite3.connect(DATABASE) as conn:
        conn.execute("DELETE FROM tokens WHERE token = ?", (token,))
    return jsonify("Logout successful. Token deleted."), 200

# Admin-only route
@app.route('/admin', methods=['POST'])
def admin_only():
    token = request.json.get('token')
    now = datetime.datetime.utcnow().isoformat()

    with sqlite3.connect(DATABASE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT username, role, expires_at FROM tokens WHERE token = ?", (token,))
        row = cursor.fetchone()

    if not row:
        return jsonify('Token not found'), 403
    if now > row[2]:
        return jsonify('Token expired'), 401
    if row[1] != 'admin':
        return jsonify('Access denied. Admins only'), 403

    return jsonify(f'Welcome, admin {row[0]}!')

# Run server
if __name__ == '__main__':
    init_db()
    app.run(debug=True)
