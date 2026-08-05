"""Sample app for the DevSecOps lab — findings remediated."""
import os
import shutil
import sqlite3
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/health")
def health():
    return jsonify(status="ok")


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # FIX (was command injection): validate input, then use a fixed argument
    # list — no shell string is ever built, so user input can't become a command.
    if not all(c.isalnum() or c in ".-" for c in host):
        return jsonify(error="invalid host"), 400
    ping_bin = shutil.which("ping")
    result = subprocess.run(
        [ping_bin, "-c", "1", host],
        capture_output=True, text=True, timeout=5,
    )
    return result.stdout


@app.route("/user")
def user():
    uid = request.args.get("id", "1")
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    # FIX (was SQL injection): parameterised query. The "?" is a placeholder;
    # the driver binds uid safely as data, never as executable SQL.
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    return jsonify(rows=cur.fetchall())


if __name__ == "__main__":
    # FIX (was debug=True + 0.0.0.0): debug off, and read the host from the
    # environment (defaulting to loopback) instead of hardcoding 0.0.0.0.
    host = os.environ.get("APP_HOST", "127.0.0.1")
    app.run(host=host, port=5000, debug=False)
