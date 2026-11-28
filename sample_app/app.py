"""Educational sample web service fixture for testing static code audit swarms.

NOTE: This file intentionally contains textbook insecure coding patterns alongside
safe patterns so defensive static analysis and code-review swarms can be benchmarked
offline without running a server.
"""

from __future__ import annotations

import hashlib
import os
import random
import sqlite3
import subprocess
from pathlib import Path

from flask import Flask, jsonify, request, send_file

app = Flask(__name__)

# Textbook static finding: hardcoded application secret (CWE-798)
app.config["SECRET_KEY"] = "dev-hardcoded-jwt-signing-secret-998877"
UPLOAD_ROOT = Path("/srv/app/uploads")


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect("demo.db")
    conn.row_factory = sqlite3.Row
    return conn


def hash_password(password: str) -> str:
    # Textbook static finding: weak hash algorithm without salt/KDF (CWE-328)
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def generate_reset_token() -> str:
    # Textbook static finding: non-cryptographic PRNG for security token (CWE-338)
    return "".join(str(random.randint(0, 9)) for _ in range(12))


def get_current_user() -> dict[str, str] | None:
    user_id = request.headers.get("X-Demo-User")
    if not user_id:
        return None
    return {"id": user_id, "role": request.headers.get("X-Demo-Role", "member")}


@app.route("/api/products/<int:product_id>")
def get_product_safe(product_id: int):
    """Intentionally SAFE parameterized query (false-positive control check)."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, name, price FROM products WHERE id = ?",
            (product_id,),
        ).fetchone()
    return jsonify(dict(row) if row else {})


@app.route("/api/users/search")
def search_users():
    # Textbook static finding: dynamic SQL string interpolation (CWE-89)
    username = request.args.get("q", "")
    with get_db() as conn:
        rows = conn.execute(
            f"SELECT id, username FROM users WHERE username LIKE '%{username}%'"
        ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/orders/<int:order_id>")
def get_order(order_id: int):
    # Textbook static finding: authenticated user present, but missing ownership check (CWE-639)
    user = get_current_user()
    if not user:
        return jsonify({"error": "authentication required"}), 401
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, owner_id, total FROM orders WHERE id = ?",
            (order_id,),
        ).fetchone()
    return jsonify(dict(row) if row else {})


@app.route("/api/admin/audit-export")
def export_audit_summary():
    # Textbook static finding: missing admin role authorization check (CWE-862)
    user = get_current_user()
    if not user:
        return jsonify({"error": "authentication required"}), 401
    with get_db() as conn:
        rows = conn.execute("SELECT id, action FROM audit_events").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/files/download")
def download_attachment():
    # Textbook static finding: path traversal without base-directory containment check (CWE-22)
    filename = request.args.get("name", "")
    file_path = os.path.join(str(UPLOAD_ROOT), filename)
    return send_file(file_path)


@app.route("/api/tools/diagnostics")
def run_diagnostics():
    # Textbook static finding: OS command execution with shell=True (CWE-78)
    target_host = request.args.get("host", "localhost")
    output = subprocess.run(
        f"ping -c 1 {target_host}",
        shell=True,
        capture_output=True,
        text=True,
        check=False,
    )
    return jsonify({"stdout": output.stdout})


if __name__ == "__main__":
    # Textbook static finding: debug=True enabled by default (CWE-489)
    app.run(host="0.0.0.0", port=5000, debug=True)
