"""Deliberately vulnerable demo app used to show dm-triage output. Do not deploy."""
import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def get_user():
    user_id = request.args.get("id", "")
    conn = sqlite3.connect("app.db")
    # SQL injection: user input formatted into the query
    query = "SELECT name FROM users WHERE id = '%s'" % user_id
    return str(conn.execute(query).fetchall())


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Command injection: user input reaches a shell
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.route("/safe-user")
def safe_user():
    user_id = request.args.get("id", "")
    conn = sqlite3.connect("app.db")
    return str(conn.execute("SELECT name FROM users WHERE id = ?", (user_id,)).fetchall())


if __name__ == "__main__":
    app.run(debug=True)
