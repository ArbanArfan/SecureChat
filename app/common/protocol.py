# app/common/protocol.py
"""Pydantic models: hello, server_hello, register, login, dh_client, dh_server, msg, receipt."""

import json
from typing import Literal, Optional, Union

from pydantic import BaseModel

from app.common.utils import now_ms, b64e, b64d


# --- Pydantic message models ---


class Hello(BaseModel):
    type: Literal["hello"] = "hello"
    client_cert: str  # PEM
    nonce: str        # base64


class ServerHello(BaseModel):
    type: Literal["server_hello"] = "server_hello"
    server_cert: str  # PEM
    nonce: str        # base64


class DHClient(BaseModel):
    type: Literal["dh_client"] = "dh_client"
    phase: Literal["control", "session"]  # 'control' for login AES, 'session' for chat AES
    g: int
    p: int
    A: int


class DHServer(BaseModel):
    type: Literal["dh_server"] = "dh_server"
    phase: Literal["control", "session"]
    B: int


class RegisterEnc(BaseModel):
    type: Literal["register_enc"] = "register_enc"
    blob: str  # base64(AES-enc JSON)


class LoginEnc(BaseModel):
    type: Literal["login_enc"] = "login_enc"
    blob: str


class Msg(BaseModel):
    type: Literal["msg"] = "msg"
    seqno: int
    ts: int
    ct: str  # base64 ciphertext
    sig: str  # base64 RSA signature


class Receipt(BaseModel):
    type: Literal["receipt"] = "receipt"
    peer: Literal["client", "server"]
    first_seq: int
    last_seq: int
    transcript_sha256: str  # hex
    sig: str  # base64 signature


WireMessage = Union[
    Hello,
    ServerHello,
    DHClient,
    DHServer,
    RegisterEnc,
    LoginEnc,
    Msg,
    Receipt,
]


# --- Simple line-based framing helpers ---


def encode_message(msg: BaseModel) -> bytes:
    return (msg.model_dump_json() + "\n").encode("utf-8")


def decode_message(raw_line: bytes) -> WireMessage:
    data = json.loads(raw_line.decode("utf-8"))
    t = data.get("type")
    mapping = {
        "hello": Hello,
        "server_hello": ServerHello,
        "dh_client": DHClient,
        "dh_server": DHServer,
        "register_enc": RegisterEnc,
        "login_enc": LoginEnc,
        "msg": Msg,
        "receipt": Receipt,
    }
    cls = mapping.get(t)
    if not cls:
        raise ValueError(f"Unknown message type: {t}")
    return cls.model_validate(data)


def send_msg(sock, msg: BaseModel):
    sock.sendall(encode_message(msg))


def recv_msg(sock) -> Optional[WireMessage]:
    """
    Read until '\n', parse JSON into appropriate model.
    Returns None on EOF before any data.
    """
    buf = b""
    while True:
        chunk = sock.recv(1)
        if not chunk:
            if buf:
                raise ConnectionError("EOF mid-message")
            return None
        if chunk == b"\n":
            break
        buf += chunk
    return decode_message(buf)
