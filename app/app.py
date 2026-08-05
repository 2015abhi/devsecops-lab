"""Intentionally vulnerable sample app for the DevSecOps lab.

The three vulnerabilities below are DELIBERATE — they exist so your SAST gate
(Semgrep) has real issues to catch. Each fix is written in the comment beside it.
"""
'''import os
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)          # create the web app


@app.route("/health")          # a harmless endpoint at GET /health
def health():
    return jsonify(status="ok")


@app.route("/ping")            # GET /ping?host=...
def ping():
    host = request.args.get("host", "127.0.0.1")   # read the "host" query param from the user
    # VULN — OS command injection: user input is concatenated straight into a shell command.
    #   Semgrep flags this. Fix: subprocess.run(["ping", "-c", "1", host]) — no shell string.
    return os.popen("ping -c 1 " + host).read()


@app.route("/user")            # GET /user?id=...
def user():
    uid = request.args.get("id", "1")              # read the "id" query param
    conn = sqlite3.connect(":memory:")             # throwaway in-memory database
    cur = conn.cursor()
    # VULN — SQL injection: the id is formatted directly into the query string.
    #   Fix: parameterise -> cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
    cur.execute("SELECT * FROM users WHERE id = '%s'" % uid)
    return jsonify(rows=cur.fetchall())


if __name__ == "__main__":     # runs only when you start the file directly
    # VULN — debug=True exposes the interactive debugger (RCE); 0.0.0.0 binds to every interface.
    #   Fix: debug=False, and serve via a real server (gunicorn) in the container.
    app.run(host="0.0.0.0", port=5000, debug=True)

'''

"""Sample app for the DevSecOps lab — findings remediated."""
import os
import shutil
import sqlite3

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
