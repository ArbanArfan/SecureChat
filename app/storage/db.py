# app/storage/db.py
"""MySQL users table + salted hashing (no chat storage)."""

import os
from typing import Optional, Tuple

import pymysql

from app.common.utils import sha256_hex


def get_conn():
    return pymysql.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "securechat"),
        password=os.getenv("DB_PASS", "changeme"),
        database=os.getenv("DB_NAME", "securechat"),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.Cursor,
        autocommit=True,
    )


def init_schema():
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    email VARCHAR(255) NOT NULL,
                    username VARCHAR(64) NOT NULL UNIQUE,
                    salt VARBINARY(16) NOT NULL,
                    pwd_hash CHAR(64) NOT NULL,
                    PRIMARY KEY (username)
                )
                """
            )
    finally:
        conn.close()


def register_user(email: str, username: str, password: str) -> bool:
    """
    Generate random salt, store hex(sha256(salt||password)).
    Returns True on success, False if username already exists.
    """
    import os

    salt = os.urandom(16)
    pwd_hash = sha256_hex(salt + password.encode("utf-8"))

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            try:
                cur.execute(
                    "INSERT INTO users (email, username, salt, pwd_hash) VALUES (%s, %s, %s, %s)",
                    (email, username, salt, pwd_hash),
                )
                return True
            except pymysql.err.IntegrityError:
                return False
    finally:
        conn.close()


def get_user_by_email(email: str) -> Optional[Tuple[str, str, bytes, str]]:
    """
    Returns (email, username, salt, pwd_hash) or None.
    """
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT email, username, salt, pwd_hash FROM users WHERE email=%s",
                (email,),
            )
            row = cur.fetchone()
            return row
    finally:
        conn.close()


def verify_login(email: str, password: str) -> Optional[str]:
    """
    Check email+password; returns username if OK, else None.
    """
    row = get_user_by_email(email)
    if not row:
        return None
    _, username, salt, stored_hash = row
    candidate = sha256_hex(salt + password.encode("utf-8"))
    if candidate == stored_hash:
        return username
    return None
