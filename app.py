import base64
import json
import re
import time
import random
import string
import hmac
import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode

import httpx
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from flask import Flask, Response, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)
app.json.sort_keys = False

BD_IP = "103.109.214.211"
AES_KEY = b"4>!?DMF*4U+:T$.4"
AES_IV = b"tru1*eN!tIC.b}j~"

GRANT_SERVERS = (
    "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant",
    "https://ffmconnect.ppmainecoonghj.com/oauth/guest/token/grant",
)

LOGIN_SERVERS = {
    "BD": "https://loginbp.ppmainecoonghj.com",
    "IND": "https://loginbp.ggmainpugachev.com",
    "ME": "https://loginbp.ppmainecoonghj.com",
    "SG": "https://loginbp.ppmainecoonghj.com",
}

BUILD_PROFILES = (
    ("1.135.3", "OB56", "1789534056"),
    ("1.135.1", "OB56", "1789534056"),
)

class SessionCrypto:
    def __init__(self, key_bytes: bytes, iv_bytes: bytes):
        self._key = key_bytes
        self._iv = iv_bytes

    def encrypt_block(self, raw: bytes) -> bytes:
        engine = AES.new(self._key, AES.MODE_CBC, self._iv)
        return engine.encrypt(pad(raw, AES.block_size))

    def decrypt_block(self, enc: bytes) -> Optional[bytes]:
        if len(enc) < AES.block_size or len(enc) % AES.block_size != 0:
            return None
        try:
            engine = AES.new(self._key, AES.MODE_CBC, self._iv)
            return unpad(engine.decrypt(enc), AES.block_size)
        except Exception:
            return None

class BinaryFrame:
    @staticmethod
    def write_varint(num: int) -> bytes:
        if num < 0:
            raise ValueError("varint cannot encode negative numbers")
        out = bytearray()
        while True:
            part = num & 0x7F
            num >>= 7
            if num:
                part |= 0x80
            out.append(part)
            if not num:
                break
        return bytes(out)

    @classmethod
    def write_str_field(cls, field_id: int, value: str) -> bytes:
        encoded = value.encode("utf-8")
        header = (field_id << 3) | 2
        return cls.write_varint(header) + cls.write_varint(len(encoded)) + encoded

    @staticmethod
    def read_varint(data: bytes, cursor: int) -> Tuple[Optional[int], int]:
        result = 0
        shift = 0
        while cursor < len(data):
            byte = data[cursor]
            cursor += 1
            result |= (byte & 0x7F) << shift
            if not (byte & 0x80):
                return result, cursor
            shift += 7
            if shift > 64:
                return None, cursor
        return None, cursor

    @classmethod
    def read_fields(cls, data: bytes) -> Dict[int, Any]:
        items: Dict[int, Any] = {}
        cursor = 0
        size = len(data)
        while cursor < size:
            tag, cursor = cls.read_varint(data, cursor)
            if tag is None:
                break
            wtype = tag & 0x07
            fid = tag >> 3
            if fid == 0 or fid > 250:
                break
            if wtype == 0:
                val, cursor = cls.read_varint(data, cursor)
                if val is None:
                    break
                items[fid] = val
            elif wtype == 2:
                length, cursor = cls.read_varint(data, cursor)
                if length is None or length < 0 or cursor + length > size:
                    break
                items[fid] = data[cursor : cursor + length]
                cursor += length
            elif wtype == 1:
                cursor += 8
            elif wtype == 5:
                cursor += 4
            else:
                break
        return items

def make_json_response(data: dict, status_code: int = 200) -> Response:
    body = json.dumps(data, indent=2, ensure_ascii=False)
    return Response(body, status=status_code, mimetype="application/json; charset=utf-8")

class FFJwtService:
    AGENT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
    APP_ID = "100067"
    APP_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
    JWT_REGEX = re.compile(rb"eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+")

    def __init__(self):
        self.crypto = SessionCrypto(AES_KEY, AES_IV)
        self.client = httpx.Client(
            limits=httpx.Limits(max_keepalive_connections=25, max_connections=60),
            timeout=httpx.Timeout(15.0, connect=5.0),
            verify=False,
        )

    def _fetch_grant(self, uid: str, password: str) -> List[Tuple[str, str, str]]:
        body = urlencode({
            "uid": uid,
            "password": password,
            "response_type": "token",
            "client_type": "2",
            "client_secret": self.APP_SECRET,
            "client_id": self.APP_ID,
        })
        headers = {
            "User-Agent": self.AGENT,
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "X-Forwarded-For": BD_IP,
            "X-Real-IP": BD_IP,
            "Content-Type": "application/x-www-form-urlencoded",
        }
        grants = []
        for url in GRANT_SERVERS:
            try:
                resp = self.client.post(url, content=body, headers=headers).json()
                tok = resp.get("access_token")
                oid = resp.get("open_id") or resp.get("openId") or resp.get("openid")
                if tok and oid:
                    grants.append((str(tok), str(oid), url))
            except Exception:
                pass
        if not grants:
            raise ValueError("Invalid UID or Password or Grant Server Rate Limited")
        return grants

    def _decode_login_packet(self, raw: bytes) -> Tuple[str, str]:
        candidates = [raw]
        unsealed = self.crypto.decrypt_block(raw)
        if unsealed:
            candidates.insert(0, unsealed)

        for chunk in candidates:
            for offset in range(0, min(len(chunk), 160) + 1):
                parsed = BinaryFrame.read_fields(chunk[offset:])
                token_bytes = parsed.get(8)
                if isinstance(token_bytes, bytes) and token_bytes.startswith(b"eyJ"):
                    jwt_token = token_bytes.decode("utf-8", errors="ignore")
                    uid_val = parsed.get(1)
                    real_uid = str(uid_val) if isinstance(uid_val, int) else ""
                    return real_uid, jwt_token

            found = self.JWT_REGEX.search(chunk)
            if found:
                jwt_token = found.group(0).decode("utf-8", errors="ignore")
                return "", jwt_token

        raise RuntimeError("Unrecognized login payload from Free Fire server")

    def create_jwt_token(self, uid: str, password: str, region: str = "BD") -> Dict[str, Any]:
        reg = region.upper() if region and region.upper() in LOGIN_SERVERS else "BD"
        target_host = LOGIN_SERVERS[reg]

        grants = self._fetch_grant(uid, password)
        last_err = "Login failed"

        for access_token, open_id, _ in grants:
            proto_raw = (
                BinaryFrame.write_str_field(7, "1.135.3")
                + BinaryFrame.write_str_field(22, open_id)
                + BinaryFrame.write_str_field(23, "4")
                + BinaryFrame.write_str_field(29, access_token)
                + BinaryFrame.write_str_field(57, "7428b253defc164018c604a1ebbfebdf")
                + BinaryFrame.write_str_field(83, "2019121489")
                + BinaryFrame.write_str_field(93, "android")
                + BinaryFrame.write_str_field(99, "4")
            )
            encrypted_payload = self.crypto.encrypt_block(proto_raw)

            for app_ver, ob_ver, ga_sv in BUILD_PROFILES:
                headers = {
                    "User-Agent": self.AGENT,
                    "Accept": "*/*",
                    "Accept-Encoding": "deflate, gzip",
                    "X-Ga-Sv": str(int(time.time())),
                    "Authorization": "Bearer",
                    "X-Ga": "v1 1",
                    "X-Forwarded-For": BD_IP,
                    "X-Real-IP": BD_IP,
                    "Releaseversion": ob_ver,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-Unity-Version": "2018.4.12f1",
                    "PlAy_VeR": app_ver,
                    "Ob_VeR": ob_ver,
                    "Host": "loginbp.ppmainecoonghj.com",
                }
                try:
                    resp = self.client.post(f"{target_host}/MajorLogin", content=encrypted_payload, headers=headers)
                    if resp.status_code == 200 and resp.content:
                        real_uid, jwt_token = self._decode_login_packet(resp.content)
                        return {
                            "status": "success",
                            "developer": "riad vai",
                            "telegram": "https://t.me/TribhujBhai",
                            "uid": real_uid if real_uid else str(uid),
                            "region": reg,
                            "version": "OB56",
                            "access_token": access_token,
                            "jwt_token": jwt_token,
                        }
                except Exception as err:
                    last_err = str(err)

        raise RuntimeError(f"Login failed: {last_err}")

jwt_service = FFJwtService()

@app.route("/", methods=["GET"])
def root():
    return make_json_response({
        "service": "Free Fire OB56 JWT Token Extractor API",
        "developer": "riad vai",
        "telegram": "https://t.me/TribhujBhai",
        "status": "online",
        "endpoint": "/jwt?uid={uid}&pass={password}&region=BD"
    })

@app.route("/jwt", methods=["GET", "POST"])
@app.route("/token", methods=["GET", "POST"])
def get_jwt():
    payload = {}
    if request.is_json:
        payload = request.get_json(silent=True) or {}
    elif request.form:
        payload = request.form.to_dict()

    uid = str(payload.get("uid") or request.args.get("uid") or "").strip()
    password = str(payload.get("pass") or payload.get("password") or request.args.get("pass") or request.args.get("password") or "").strip()
    region = str(payload.get("region") or request.args.get("region") or "BD").strip()

    if not uid or not password:
        return make_json_response({
            "status": "error",
            "developer": "riad vai",
            "telegram": "https://t.me/TribhujBhai",
            "message": "Both 'uid' and 'pass' (or 'password') parameter are required."
        }, 400)

    try:
        data = jwt_service.create_jwt_token(uid, password, region)
        return make_json_response(data, 200)
    except ValueError as val_err:
        return make_json_response({
            "status": "error",
            "developer": "riad vai",
            "telegram": "https://t.me/TribhujBhai",
            "message": str(val_err)
        }, 401)
    except Exception as err:
        return make_json_response({
            "status": "error",
            "developer": "riad vai",
            "telegram": "https://t.me/TribhujBhai",
            "message": str(err)
        }, 500)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5004, debug=False)
