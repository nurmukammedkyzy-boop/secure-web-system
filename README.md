# Secure Web System from Scratch

## Description

This project is a minimal web application built without web frameworks. It includes user registration, login, session-based authentication, and a comment system.

The project contains two versions:

- `insecure_app.py` — intentionally vulnerable version
- `secure_app.py` — secured version with security fixes

The goal of this project is to demonstrate common web vulnerabilities from the OWASP Top 10 and then fix them using secure coding practices.

## Technologies Used

- Python
- `http.server`
- `sqlite3`
- `bcrypt`
- `html`
- `secrets`
- Server-side sessions

## Project Structure

```text
secure-web-system/
│
├── insecure_app.py
├── secure_app.py
├── README.md
└── .gitignore
```

## How to Run the Insecure Version

Run the insecure version:

```bash
python insecure_app.py
```

Open in browser:

```text
http://localhost:8080
```

The insecure version is intentionally vulnerable and is used for attack simulation.

## How to Run the Secure Version

Install bcrypt first:

```bash
pip install bcrypt
```

Run the secure version:

```bash
python secure_app.py
```

Open in browser:

```text
http://localhost:8081
```

The secure version contains fixes for the vulnerabilities found in the insecure version.

## Features

### Insecure Version

- User registration
- User login
- Session-based authentication
- Comment posting
- Viewing comments
- Intentionally vulnerable SQL queries
- Intentionally vulnerable HTML rendering
- Weak password hashing

### Secure Version

- User registration
- User login
- Server-side sessions
- Comment posting
- Comment deletion
- Password hashing with bcrypt
- SQL Injection prevention
- XSS prevention
- Secure cookie flags
- Access control
- Security headers

## Part 1 — Insecure Implementation

The insecure application allows users to register, log in, and post comments.

However, it contains several security vulnerabilities on purpose. These vulnerabilities are later tested and fixed in the secure version.

## Part 2 — Vulnerability Discovery

### 1. SQL Injection

OWASP Category: Injection

Vulnerable code location:

```python
sql = f"SELECT id, username FROM users WHERE username = '{username}' AND password = '{password_hash}'"
cur.execute(sql)
```

Why it is vulnerable:

The application directly inserts user input into the SQL query. This allows an attacker to change the meaning of the SQL command.

Example attack:

```text
' OR 1=1 --
```

Explanation:

If the attacker enters this value into the username field, the SQL condition can become always true. This may allow the attacker to bypass authentication.

### 2. Cross-Site Scripting XSS

OWASP Category: Injection / Cross-Site Scripting

Vulnerable code location:

```python
comments_html += f"<p><b>{username}</b>: {content}</p>"
```

Why it is vulnerable:

The application inserts user-generated content directly into the HTML page without escaping it.

Example attack:

```html
<script>alert("XSS")</script>
```

Explanation:

If the application renders this input as raw HTML, the browser may execute the JavaScript code.

### 3. Broken Authentication

OWASP Category: Identification and Authentication Failures

Vulnerable code location:

```python
password_hash = hashlib.sha256(password.encode()).hexdigest()
```

Why it is vulnerable:

The insecure version uses SHA-256 for password hashing. SHA-256 is too fast for password storage and does not automatically add salt.

If the database is leaked, attackers may crack weak passwords more easily.

### 4. Security Misconfiguration

OWASP Category: Security Misconfiguration

Vulnerable code location:

```python
self.send_header("Set-Cookie", f"session={sid}")
```

Why it is vulnerable:

The cookie does not use important security flags such as:

```text
HttpOnly
SameSite
Secure
```

The insecure version also does not set security headers.

### 5. Sensitive Data Exposure

OWASP Category: Cryptographic Failures

Problem:

Passwords are protected using weak hashing. The insecure version does not use bcrypt or argon2.

This may expose user passwords if the database is compromised.

### 6. Broken Access Control

OWASP Category: Broken Access Control

Problem:

The insecure version does not properly enforce ownership rules for user data. In a secure system, users should only be able to access or modify their own data.

## Part 3 — Attack Simulation

### SQL Injection Attack

Test input in the username field:

```text
' OR 1=1 --
```

Password field:

```text
test
```

Result in insecure version:

The application may allow login without the correct password because the SQL query logic is changed by the attacker.

Explanation:

The SQL query becomes logically unsafe because user input is treated as SQL code.

### XSS Attack

Test input in the comment field:

```html
<script>alert("XSS")</script>
```

Alternative test input:

```html
<h1>XSS TEST</h1>
```

Result in insecure version:

The application renders the input as HTML or JavaScript instead of plain text.

Explanation:

User input is displayed directly on the page without escaping.

### Session Security Observation

The insecure version creates a session cookie without important security flags.

Missing protections:

```text
HttpOnly
SameSite
Secure
```

This makes the session less secure.

## Part 4 — Securing the Application

### 1. Password Security

The secure version uses bcrypt for password hashing.

Secure code:

```python
password_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
```

Password verification:

```python
bcrypt.checkpw(password.encode("utf-8"), user[2])
```

Why this is secure:

bcrypt is designed for password storage. It is slower than SHA-256 and automatically includes salt.

### 2. SQL Injection Prevention

The secure version uses parameterized queries.

Secure code:

```python
cur.execute(
    "SELECT id, username, password_hash, role FROM users WHERE username = ?",
    (username,)
)
```

Why this is secure:

User input is treated as data, not as SQL code.

### 3. XSS Prevention

The secure version escapes user-generated content before rendering it.

Secure code:

```python
safe_content = html.escape(content)
```

Why this is secure:

HTML tags and JavaScript code are displayed as text and are not executed by the browser.

### 4. Session Security

The secure version uses strong random session IDs.

Secure code:

```python
sid = secrets.token_urlsafe(32)
```

The session is stored server-side:

```python
sessions[sid] = {
    "id": user[0],
    "username": user[1],
    "role": user[3]
}
```

The cookie uses security flags:

```python
self.send_header("Set-Cookie", f"session={sid}; HttpOnly; SameSite=Strict")
```

Explanation:

- `HttpOnly` prevents JavaScript from reading the cookie.
- `SameSite=Strict` helps protect against CSRF attacks.
- `Secure` should be added when the app is deployed with HTTPS.

### 5. Access Control

The secure version ensures that users can only see and delete their own comments.

Secure code for viewing comments:

```python
cur.execute("""
    SELECT id, content
    FROM comments
    WHERE user_id = ?
    ORDER BY id DESC
""", (user["id"],))
```

Secure code for deleting comments:

```python
cur.execute(
    "DELETE FROM comments WHERE id = ? AND user_id = ?",
    (comment_id, user["id"])
)
```

Why this is secure:

The application checks both the comment ID and the owner ID before deleting a comment.

### 6. Security Headers

The secure version adds HTTP security headers.

Secure code:

```python
self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
self.send_header("X-Frame-Options", "DENY")
self.send_header("X-Content-Type-Options", "nosniff")
self.send_header("Referrer-Policy", "no-referrer")
```

Explanation:

- `Content-Security-Policy` helps reduce the risk of XSS.
- `X-Frame-Options` protects against clickjacking.
- `X-Content-Type-Options` prevents MIME type sniffing.
- `Referrer-Policy` improves privacy.

## Part 5 — Security Principles

### Least Privilege

Users only have access to the data they need. In the secure version, users can only view and delete their own comments.

### Defense in Depth

The secure version uses multiple layers of protection:

- bcrypt password hashing
- parameterized SQL queries
- HTML escaping
- secure session IDs
- server-side sessions
- secure cookie flags
- security headers
- access control checks

### Fail Securely

The secure version does not reveal whether the username or password was incorrect.

Example:

```text
Invalid username or password.
```

This prevents attackers from discovering which usernames exist.

### Zero Trust

The application treats all user input as untrusted. User input is validated, escaped, or passed through parameterized queries.

### Secure by Design

Security is included directly in the application design. The secure version was built with password security, database protection, session protection, XSS prevention, and access control.

## Part 6 — Testing and Verification

### SQL Injection Retest

Attack input:

```text
' OR 1=1 --
```

Result in secure version:

```text
Invalid username or password.
```

Explanation:

The secure version uses parameterized queries, so the attack input is treated as normal text and not as SQL code.

### XSS Retest

Attack input:

```html
<script>alert("XSS")</script>
```

Result in secure version:

The script is displayed as plain text and does not execute.

Explanation:

The secure version uses:

```python
html.escape(content)
```

This prevents the browser from interpreting user input as HTML or JavaScript.

### Session Security Retest

Result in secure version:

The session ID is generated using:

```python
secrets.token_urlsafe(32)
```

The cookie includes:

```text
HttpOnly
SameSite=Strict
```

This improves session security compared to the insecure version.

## Conclusion

This project demonstrates how common web vulnerabilities can appear in a simple web application. The insecure version shows SQL Injection, XSS, weak password storage, insecure sessions, security misconfiguration, and broken access control.

The secure version fixes these issues using secure coding practices such as bcrypt password hashing, parameterized queries, HTML escaping, server-side sessions, secure cookie flags, access control checks, and security headers.

The same attacks were tested again after applying the fixes, and they no longer worked in the secure version.