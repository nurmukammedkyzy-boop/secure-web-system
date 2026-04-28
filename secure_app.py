from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs
from http.cookies import SimpleCookie
import sqlite3
import bcrypt
import secrets
import html

DB_NAME = "secure.db"
sessions = {}


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash BLOB NOT NULL,
            role TEXT DEFAULT 'user'
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


def page(title, body):
    safe_title = html.escape(title)
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <title>{safe_title}</title>
    </head>
    <body>
        <h1>{safe_title}</h1>
        {body}
    </body>
    </html>
    """


class SecureHandler(BaseHTTPRequestHandler):
    def send_html(self, html_body, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(html_body.encode("utf-8"))

    def redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()

    def get_current_user(self):
        cookie_header = self.headers.get("Cookie")

        if not cookie_header:
            return None

        cookie = SimpleCookie(cookie_header)

        if "session" not in cookie:
            return None

        sid = cookie["session"].value
        return sessions.get(sid)

    def read_form(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length).decode("utf-8")
        return parse_qs(data)

    def do_GET(self):
        user = self.get_current_user()

        if self.path == "/":
            if user:
                username = html.escape(user["username"])
                body = f"""
                <p>Logged in as: {username}</p>
                <a href='/comments'>My comments</a><br>
                <a href='/logout'>Logout</a>
                """
            else:
                body = """
                <a href='/register'>Register</a><br>
                <a href='/login'>Login</a>
                """
            self.send_html(page("Home", body))

        elif self.path == "/register":
            body = """
            <form method='POST' action='/register'>
                Username: <input name='username' required><br>
                Password: <input name='password' type='password' required><br>
                <button type='submit'>Register</button>
            </form>
            """
            self.send_html(page("Register", body))

        elif self.path == "/login":
            body = """
            <form method='POST' action='/login'>
                Username: <input name='username' required><br>
                Password: <input name='password' type='password' required><br>
                <button type='submit'>Login</button>
            </form>
            """
            self.send_html(page("Login", body))

        elif self.path == "/comments":
            if not user:
                self.redirect("/login")
                return

            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()

            cur.execute("""
                SELECT id, content
                FROM comments
                WHERE user_id = ?
                ORDER BY id DESC
            """, (user["id"],))

            rows = cur.fetchall()
            conn.close()

            comments_html = "<h2>My comments</h2>"

            for comment_id, content in rows:
                safe_content = html.escape(content)
                comments_html += f"""
                <p>{safe_content}</p>
                <form method='POST' action='/delete_comment'>
                    <input type='hidden' name='comment_id' value='{comment_id}'>
                    <button type='submit'>Delete</button>
                </form>
                <hr>
                """

            comments_html += """
            <h2>Add comment</h2>
            <form method='POST' action='/comments'>
                <textarea name='content' required></textarea><br>
                <button type='submit'>Post</button>
            </form>
            """

            self.send_html(page("Comments", comments_html))

        elif self.path == "/logout":
            cookie_header = self.headers.get("Cookie")

            if cookie_header:
                cookie = SimpleCookie(cookie_header)

                if "session" in cookie:
                    sid = cookie["session"].value
                    sessions.pop(sid, None)

            self.send_response(302)
            self.send_header("Set-Cookie", "session=deleted; Max-Age=0; HttpOnly; SameSite=Strict")
            self.send_header("Location", "/")
            self.end_headers()

        else:
            self.send_html(page("404", "Not found"), 404)

    def do_POST(self):
        form = self.read_form()

        if self.path == "/register":
            username = form.get("username", [""])[0].strip()
            password = form.get("password", [""])[0]

            if len(username) < 3 or len(password) < 8:
                self.send_html(
                    page("Error", "Username must be at least 3 characters and password at least 8 characters."),
                    400
                )
                return

            password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

            try:
                conn = sqlite3.connect(DB_NAME)
                cur = conn.cursor()

                cur.execute(
                    "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                    (username, password_hash)
                )

                conn.commit()
                conn.close()

            except sqlite3.IntegrityError:
                self.send_html(page("Error", "Username already exists."), 400)
                return

            self.send_html(page("Registered", "User registered. <a href='/login'>Login</a>"))

        elif self.path == "/login":
            username = form.get("username", [""])[0].strip()
            password = form.get("password", [""])[0]

            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()

            cur.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,)
            )

            user = cur.fetchone()
            conn.close()

            if user and bcrypt.checkpw(password.encode("utf-8"), user[2]):
                sid = secrets.token_urlsafe(32)

                sessions[sid] = {
                    "id": user[0],
                    "username": user[1],
                    "role": user[3]
                }

                self.send_response(302)
                self.send_header("Set-Cookie", f"session={sid}; HttpOnly; SameSite=Strict")
                self.send_header("Location", "/comments")
                self.end_headers()

            else:
                self.send_html(page("Login failed", "Invalid username or password."), 401)

        elif self.path == "/comments":
            user = self.get_current_user()

            if not user:
                self.send_html(page("Forbidden", "Login required."), 403)
                return

            content = form.get("content", [""])[0].strip()

            if not content:
                self.send_html(page("Error", "Comment cannot be empty."), 400)
                return

            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()

            cur.execute(
                "INSERT INTO comments (user_id, content) VALUES (?, ?)",
                (user["id"], content)
            )

            conn.commit()
            conn.close()

            self.redirect("/comments")

        elif self.path == "/delete_comment":
            user = self.get_current_user()

            if not user:
                self.send_html(page("Forbidden", "Login required."), 403)
                return

            comment_id = form.get("comment_id", [""])[0]

            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()

            cur.execute(
                "DELETE FROM comments WHERE id = ? AND user_id = ?",
                (comment_id, user["id"])
            )

            conn.commit()
            conn.close()

            self.redirect("/comments")

        else:
            self.send_html(page("404", "Not found"), 404)


if __name__ == "__main__":
    init_db()
    server = HTTPServer(("localhost", 8081), SecureHandler)
    print("Secure app running at http://localhost:8081")
    server.serve_forever()