"""
quicknote — a tiny notes API.

⚠️  INTENTIONALLY VULNERABLE.  This app ships known-vulnerable dependencies and a
   few planted code-level bugs for a Semgrep workshop demo.  DO NOT deploy it.
"""
import os
import sqlite3
import subprocess

import requests
import urllib3
import yaml
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
DB = "notes.db"
http = urllib3.PoolManager()


def db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/search")
def search():
    """Look up notes whose title matches the query."""
    q = request.args.get("q", "")
    conn = db()
    # VULN (SQL injection): user input concatenated straight into the query.
    # Autofix target -> parameterized query.
    rows = conn.execute(
        "SELECT id, title, body FROM notes WHERE title LIKE '%" + q + "%'"
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/ping")
def ping():
    """Naive connectivity check."""
    host = request.args.get("host", "127.0.0.1")
    # VULN (command injection): user input handed to a shell.
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/config", methods=["POST"])
def load_config():
    """Accept a YAML config blob."""
    data = request.get_data()
    # VULN (unsafe deserialization): yaml.load with the full loader can execute
    # arbitrary Python. Also surfaced via the PyYAML CVE in requirements.txt,
    # which makes that advisory *reachable* from first-party code.
    cfg = yaml.load(data, Loader=yaml.FullLoader)
    return jsonify(cfg)


@app.route("/fetch")
def fetch():
    """Fetch a URL on behalf of the caller."""
    url = request.args.get("url", "https://example.com")
    # Reachable use of `requests`: this first-party call makes the requests
    # advisory (CVE-2018-18074) *reachable* in Semgrep SCA. Sends an auth header
    # and follows redirects by default — exactly the credential-leak scenario.
    resp = requests.get(
        url, auth=("svc", os.environ.get("SVC_TOKEN", "")), timeout=5
    )
    return resp.text


@app.route("/login")
def login():
    """Authenticate a user by username + password."""
    user = request.args.get("user", "")
    pw = request.args.get("pw", "")
    conn = db()
    # VULN (SQL injection / auth bypass): credentials concatenated into the query.
    # Autofix target -> parameterized query.
    row = conn.execute(
        "SELECT id FROM users WHERE username = '" + user + "' AND password = '" + pw + "'"
    ).fetchone()
    return jsonify({"authenticated": row is not None})


@app.route("/calc")
def calc():
    """Evaluate a simple arithmetic expression."""
    expr = request.args.get("expr", "1+1")
    # VULN (code injection / RCE): user input passed straight to eval().
    # Autofix target -> ast.literal_eval or a real expression parser.
    return jsonify({"result": eval(expr)})


@app.route("/greet")
def greet():
    """Render a personalized greeting."""
    name = request.args.get("name", "world")
    # VULN (server-side template injection / RCE): user input concatenated into a
    # Jinja template string and rendered. Autofix target -> pass `name` as a
    # template context variable instead of building the template from input.
    template = "<h1>Hello, " + name + "!</h1>"
    return render_template_string(template)


@app.route("/proxy")
def proxy():
    """Proxy a request to an upstream service."""
    method = request.args.get("method", "GET")
    url = request.args.get("url", "http://127.0.0.1/")
    # Reachable use of `urllib3`: user controls the method and URL passed to
    # request()/urlopen(). This makes the urllib3 advisories (e.g. CVE-2019-11236
    # CRLF, request smuggling) *reachable* in Semgrep SCA — first-party code calls
    # the vulnerable functions.
    resp = http.request(method, url)
    return resp.data


@app.route("/download")
def download():
    """Stream a file from a remote URL."""
    url = request.args.get("url", "http://127.0.0.1/file")
    # Second reachable urllib3 entry point (urlopen) to cover advisories whose
    # reachability rules key on PoolManager.urlopen rather than request().
    resp = http.urlopen("GET", url, redirect=True)
    return resp.data


@app.route("/health")
def health():
    return {"status": "ok"}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
