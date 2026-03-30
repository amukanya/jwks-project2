from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import base64
import datetime
import json
import sqlite3
import jwt
import os

HOST_NAME = "127.0.0.1"
SERVER_PORT = 8080
DB_FILE = "totally_not_my_privateKeys.db"


def utc_now_ts() -> int:
    return int(datetime.datetime.now(datetime.timezone.utc).timestamp())


def int_to_base64(value: int) -> str:
    """
    Convert an integer to a Base64URL-encoded string without padding.
    """
    value_hex = format(value, "x")
    if len(value_hex) % 2 == 1:
        value_hex = "0" + value_hex
    value_bytes = bytes.fromhex(value_hex)
    encoded = base64.urlsafe_b64encode(value_bytes).rstrip(b"=")
    return encoded.decode("utf-8")


def generate_private_key_pem() -> bytes:
    """
    Generate an RSA private key and serialize it to PEM.
    """
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key_from_pem(pem_data: bytes):
    """
    Deserialize a PEM-encoded RSA private key.
    """
    return serialization.load_pem_private_key(pem_data, password=None)


def get_connection():
    """
    Return a SQLite connection.
    """
    return sqlite3.connect(DB_FILE)


def init_db():
    """
    Create the database and required table if it does not exist.
    Also ensure at least one expired key and one valid key exist.
    """
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
        """)

        now = utc_now_ts()

        cur.execute("SELECT COUNT(*) FROM keys WHERE exp <= ?", (now,))
        expired_count = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM keys WHERE exp > ?", (now,))
        valid_count = cur.fetchone()[0]

        if expired_count == 0:
            expired_key = generate_private_key_pem()
            expired_exp = now - 3600
            cur.execute(
                "INSERT INTO keys(key, exp) VALUES(?, ?)",
                (expired_key, expired_exp),
            )

        if valid_count == 0:
            valid_key = generate_private_key_pem()
            valid_exp = now + 3600
            cur.execute(
                "INSERT INTO keys(key, exp) VALUES(?, ?)",
                (valid_key, valid_exp),
            )

        conn.commit()
    finally:
        conn.close()


def fetch_signing_key(use_expired: bool):
    """
    Fetch a single signing key from the database.
    If use_expired is False, fetch an unexpired key.
    If use_expired is True, fetch an expired key.
    """
    conn = get_connection()
    try:
        cur = conn.cursor()
        now = utc_now_ts()

        if use_expired:
            cur.execute(
                "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY exp DESC LIMIT 1",
                (now,),
            )
        else:
            cur.execute(
                "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY exp ASC LIMIT 1",
                (now,),
            )

        row = cur.fetchone()
        return row
    finally:
        conn.close()


def fetch_valid_keys():
    """
    Fetch all valid keys from the database.
    """
    conn = get_connection()
    try:
        cur = conn.cursor()
        now = utc_now_ts()
        cur.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid ASC",
            (now,),
        )
        return cur.fetchall()
    finally:
        conn.close()


def build_jwks():
    """
    Read all valid private keys from the DB and return a JWKS dictionary.
    Only non-expired keys are included.
    """
    rows = fetch_valid_keys()
    jwks_keys = []

    for kid, pem_data, _exp in rows:
        private_key = load_private_key_from_pem(pem_data)
        public_numbers = private_key.private_numbers().public_numbers

        jwks_keys.append(
            {
                "alg": "RS256",
                "kty": "RSA",
                "use": "sig",
                "kid": str(kid),
                "n": int_to_base64(public_numbers.n),
                "e": int_to_base64(public_numbers.e),
            }
        )

    return {"keys": jwks_keys}


def issue_jwt(use_expired: bool) -> str:
    """
    Issue a JWT using either a valid key or an expired key.
    """
    row = fetch_signing_key(use_expired)
    if row is None:
        raise RuntimeError("No suitable key found in database")

    kid, pem_data, exp = row

    headers = {"kid": str(kid)}
    payload = {
        "user": "userABC",
        "exp": exp,
    }

    token = jwt.encode(payload, pem_data, algorithm="RS256", headers=headers)
    return token


class MyServer(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict):
        response = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def _send_text(self, status_code: int, text: str):
        response = text.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def do_PUT(self):
        self.send_response(405)
        self.end_headers()

    def do_PATCH(self):
        self.send_response(405)
        self.end_headers()

    def do_DELETE(self):
        self.send_response(405)
        self.end_headers()

    def do_HEAD(self):
        self.send_response(405)
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/.well-known/jwks.json":
            jwks = build_jwks()
            self._send_json(200, jwks)
            return

        self.send_response(405)
        self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)

        if parsed.path == "/auth":
            # The project explicitly says we are mocking auth.
            # So we do not validate the HTTP Basic auth or JSON body.
            use_expired = "expired" in params

            try:
                token = issue_jwt(use_expired)
                self._send_text(200, token)
            except RuntimeError as exc:
                self._send_text(500, str(exc))
            return

        self.send_response(405)
        self.end_headers()


def run_server():
    init_db()
    web_server = HTTPServer((HOST_NAME, SERVER_PORT), MyServer)
    try:
        web_server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        web_server.server_close()


if __name__ == "__main__":
    run_server()