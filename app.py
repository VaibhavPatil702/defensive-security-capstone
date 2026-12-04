import logging
import time
from collections import defaultdict
from html import escape
from flask import Flask, request, make_response

app = Flask(__name__)
app.config["DEBUG"] = False

logging.basicConfig(
    filename="security_audit.log",
    level=logging.INFO,
    format="%(asctime)sZ | %(levelname)s | %(message)s",
)

USERS = {"student1": "Pass@1234"}
FAILED_ATTEMPTS = defaultdict(list)
MAX_ATTEMPTS = 3
WINDOW_SECONDS = 60

@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Content-Security-Policy"] = "default-src 'self'"
    return resp

@app.route("/login", methods=["POST"])
def login():
    client_ip = request.remote_addr or "127.0.0.1"
    user = request.form.get("username", "").strip()
    pwd = request.form.get("password", "")
    now = time.time()

    FAILED_ATTEMPTS[client_ip] = [t for t in FAILED_ATTEMPTS[client_ip] if now - t < WINDOW_SECONDS]
    if len(FAILED_ATTEMPTS[client_ip]) >= MAX_ATTEMPTS:
        logging.warning(f"RATE_LIMIT_BLOCKED | ip={client_ip} | user={user}")
        return "Too many login attempts. Try again later.", 429

    if USERS.get(user) == pwd:
        FAILED_ATTEMPTS[client_ip].clear()
        logging.info(f"LOGIN_SUCCESS | ip={client_ip} | user={user}")
        resp = make_response("Login successful")
        resp.set_cookie("session_id", "lab-session-token", httponly=True, samesite="Strict")
        return resp

    FAILED_ATTEMPTS[client_ip].append(now)
    logging.warning(f"LOGIN_FAILURE | ip={client_ip} | user={user}")
    return "Invalid credentials", 401

@app.route("/search")
def search():
    q = request.args.get("q", "")[:100]
    return f"<h3>Search results for: {escape(q)}</h3>"

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
