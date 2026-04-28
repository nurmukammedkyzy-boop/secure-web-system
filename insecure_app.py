from http.server import HTTPServer, BaseHTTPRequestHandler # HTTPServer — запускает сервер. BaseHTTPRequestHandler — обрабатывает запросы от браузера.
from urllib.parse import parse_qs #Эта штука читает данные из формы.
import sqlite3
import hashlib #библиотека для хеширования
import uuid #Используется для создания session ID

DB_NAME = "insecure.db"
sessions = {}


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT,
            password TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            content TEXT
        )
    """)
    conn.commit()
    conn.close()


# Эта функция создаёт обычную HTML-страницу
# Проблема: здесь данные вставляются напрямую. В secure version мы используем html.escape()
def page(title, body):
    return f"""
    <html>
    <head><title>{title}</title></head>
    <body>
        <h1>{title}</h1>
        {body}
    </body>
    </html>
    """

class InsecureHandler(BaseHTTPRequestHandler):
    #Эта функция отправляет HTML-страницу в браузер.
    def send_html(self, html, status=200):
        self.send_response(status)
        self.send_header("Content-Type", "text/html") #Это HTML-страница
        self.end_headers()
        self.wfile.write(html.encode())

    def get_current_user(self):
        cookie = self.headers.get("Cookie") #проверяет, вошёл ли пользователь
        if not cookie:
            return None
        for part in cookie.split(";"):
            if part.strip().startswith("session="): #Ищет именно cookie, которая начинается с: session=
                sid = part.strip().split("=", 1)[1]
                return sessions.get(sid)
        return None

    def do_GET(self):
        user = self.get_current_user()

        if self.path == "/" or self.path == "":
            body = """
            <a href='/register'>Register</a><br>
            <a href='/login'>Login</a><br>
            <a href='/comments'>Comments</a><br>
            """
            self.send_html(page("Home", body))

        elif self.path == "/register":
            body = """
            <form method='POST' action='/register'>
                Username: <input name='username'><br>
                Password: <input name='password' type='password'><br>
                <button type='submit'>Register</button>
            </form>
            """
            self.send_html(page("Register", body))

        elif self.path == "/login":
            body = """
            <form method='POST' action='/login'>
                Username: <input name='username'><br>
                Password: <input name='password' type='password'><br>
                <button type='submit'>Login</button>
            </form>
            """
            self.send_html(page("Login", body))

        elif self.path == "/comments":
            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()
            cur.execute("""
                SELECT users.username, comments.content
                FROM comments
                JOIN users ON users.id = comments.user_id
            """)
            rows = cur.fetchall()
            conn.close()

            comments_html = "<h2>All comments</h2>"
            for username, content in rows:
                #Показывает каждый комментарий на странице.
                comments_html += f"<p><b>{username}</b>: {content}</p>"

            #Если пользователь вошёл, ему показывается форма комментария
            if user:
                comments_html += """
                <h2>Add comment</h2>
                <form method='POST' action='/comments'>
                    <textarea name='content'></textarea><br>
                    <button type='submit'>Post</button>
                </form>
                """
            else:
                comments_html += "<p>Please login to post comments.</p>"

            self.send_html(page("Comments", comments_html))

        else:
            self.send_html(page("404", "Not found"), 404)

    #отправка форм
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        data = self.rfile.read(length).decode()
        form = parse_qs(data) #Преобразует данные в словарь

        if self.path == "/register":
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]

            # Vulnerable: weak SHA-256 hashing without salt
            password_hash = hashlib.sha256(password.encode()).hexdigest()

            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()
            # Vulnerable: SQL injection because values are concatenated into SQL
            sql = f"INSERT INTO users (username, password) VALUES ('{username}', '{password_hash}')"
            cur.execute(sql)
            conn.commit()
            conn.close()

            self.send_html(page("Registered", "User registered. <a href='/login'>Login</a>"))

        elif self.path == "/login":
            username = form.get("username", [""])[0]
            password = form.get("password", [""])[0]
            password_hash = hashlib.sha256(password.encode()).hexdigest() #сравнить с тем, что в базе.

            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()
            # Vulnerable: SQL injection in login query
            sql = f"SELECT id, username FROM users WHERE username = '{username}' AND password = '{password_hash}'"
            cur.execute(sql)
            user = cur.fetchone()
            conn.close()

            if user:
                sid = str(uuid.uuid4()) #Создаёт session ID.
                sessions[sid] = {"id": user[0], "username": user[1]} #Сохраняет session на сервере.
                self.send_response(302)
                # Vulnerable: missing HttpOnly, Secure, SameSite
                self.send_header("Set-Cookie", f"session={sid}")
                self.send_header("Location", "/comments")
                self.end_headers()
            else:
                self.send_html(page("Login failed", "Invalid username or password"))

        elif self.path == "/comments":
            user = self.get_current_user()
            if not user:
                self.send_html(page("Forbidden", "Login required"), 403)
                return

            content = form.get("content", [""])[0]

            conn = sqlite3.connect(DB_NAME)
            cur = conn.cursor()
            # Vulnerable: SQL injection and stored XSS possible
            sql = f"INSERT INTO comments (user_id, content) VALUES ({user['id']}, '{content}')"
            cur.execute(sql)
            conn.commit()
            conn.close()

            self.send_response(302)
            self.send_header("Location", "/comments")
            self.end_headers()

if __name__ == "__main__":
    init_db()
    server = HTTPServer(("localhost", 8080), InsecureHandler)
    print("Insecure app running at http://localhost:8080")
    server.serve_forever()