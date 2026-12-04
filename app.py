from flask import Flask, request, make_response

app = Flask(__name__)
app.config["DEBUG"] = True

USERS = {"student1": "Pass@1234"}

@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("username", "")
    pwd = request.form.get("password", "")
    if USERS.get(user) == pwd:
        resp = make_response("Login successful")
        resp.set_cookie("session_id", "lab-session-token")
        return resp
    return "Invalid credentials", 401

@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<h3>Search results for: {q}</h3>"

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
