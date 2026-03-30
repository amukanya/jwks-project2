import os
import json
import time
import sqlite3
import jwt
import main


def setup_function():
    if os.path.exists(main.DB_FILE):
        os.remove(main.DB_FILE)
    main.init_db()


def teardown_function():
    if os.path.exists(main.DB_FILE):
        os.remove(main.DB_FILE)


def test_db_file_created():
    assert os.path.exists(main.DB_FILE)


def test_db_table_exists():
    conn = sqlite3.connect(main.DB_FILE)
    try:
        cur = conn.cursor()
        cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='keys'")
        row = cur.fetchone()
        assert row is not None
        assert row[0] == "keys"
    finally:
        conn.close()


def test_init_db_creates_expired_and_valid_keys():
    conn = sqlite3.connect(main.DB_FILE)
    try:
        cur = conn.cursor()
        now = main.utc_now_ts()

        cur.execute("SELECT COUNT(*) FROM keys WHERE exp <= ?", (now,))
        expired_count = cur.fetchone()[0]

        cur.execute("SELECT COUNT(*) FROM keys WHERE exp > ?", (now,))
        valid_count = cur.fetchone()[0]

        assert expired_count >= 1
        assert valid_count >= 1
    finally:
        conn.close()


def test_fetch_valid_key():
    row = main.fetch_signing_key(False)
    assert row is not None
    kid, pem_data, exp = row
    assert isinstance(kid, int)
    assert isinstance(pem_data, bytes)
    assert exp > main.utc_now_ts()


def test_fetch_expired_key():
    row = main.fetch_signing_key(True)
    assert row is not None
    kid, pem_data, exp = row
    assert isinstance(kid, int)
    assert isinstance(pem_data, bytes)
    assert exp <= main.utc_now_ts()


def test_issue_valid_jwt_contains_valid_kid_and_exp():
    token = main.issue_jwt(False)
    header = jwt.get_unverified_header(token)
    payload = jwt.decode(token, options={"verify_signature": False})

    assert "kid" in header
    assert payload["user"] == "userABC"
    assert payload["exp"] > main.utc_now_ts()


def test_issue_expired_jwt_contains_expired_exp():
    token = main.issue_jwt(True)
    header = jwt.get_unverified_header(token)
    payload = jwt.decode(token, options={"verify_signature": False})

    assert "kid" in header
    assert payload["user"] == "userABC"
    assert payload["exp"] <= main.utc_now_ts()


def test_build_jwks_contains_only_valid_keys():
    jwks = main.build_jwks()
    assert "keys" in jwks
    assert isinstance(jwks["keys"], list)
    assert len(jwks["keys"]) >= 1

    for key in jwks["keys"]:
        assert key["kty"] == "RSA"
        assert key["alg"] == "RS256"
        assert key["use"] == "sig"
        assert "kid" in key
        assert "n" in key
        assert "e" in key


def test_expired_key_not_in_jwks():
    jwks = main.build_jwks()
    valid_kids = {key["kid"] for key in jwks["keys"]}

    expired_row = main.fetch_signing_key(True)
    expired_kid = str(expired_row[0])

    assert expired_kid not in valid_kids


def test_int_to_base64_returns_string():
    result = main.int_to_base64(65537)
    assert isinstance(result, str)
    assert len(result) > 0


def test_generate_private_key_pem_returns_bytes():
    pem = main.generate_private_key_pem()
    assert isinstance(pem, bytes)
    assert b"BEGIN RSA PRIVATE KEY" in pem


def test_load_private_key_from_pem():
    pem = main.generate_private_key_pem()
    key = main.load_private_key_from_pem(pem)
    assert key is not None