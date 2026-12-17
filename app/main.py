"""教材用に自作した最小の中継ゲートウェイ（架空）。

利用キー（Authorization: Bearer key-...）を確かめ、上流サービスへ資格情報を付けて中継する。
"""
import hashlib
import json
import logging
import os
import secrets
import urllib.error
import urllib.request
from contextlib import asynccontextmanager

import psycopg
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

DATABASE_URL = os.environ["DATABASE_URL"]
PROVIDER = "demo-upstream"
KEY_PREFIX = "key-"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("relay")


def connect():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, connect_timeout=3)


# --- 上流の資格情報 ---------------------------------------------------------


def save_credential(conn, provider: str, credential: str) -> bool:
    cur = conn.execute(
        "UPDATE upstream_providers SET credential = %s, updated_at = now() WHERE provider_name = %s",
        (credential, provider),
    )
    return cur.rowcount == 1


def load_provider(conn, provider: str) -> dict | None:
    return conn.execute(
        "SELECT endpoint, credential FROM upstream_providers WHERE provider_name = %s", (provider,)
    ).fetchone()


def register_demo_provider() -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO upstream_providers (provider_name, endpoint, credential) VALUES (%s, %s, %s) "
            "ON CONFLICT (provider_name) DO NOTHING",
            (PROVIDER, os.environ["DEMO_PROVIDER_ENDPOINT"], os.environ["DEMO_UPSTREAM_CREDENTIAL"]),
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    register_demo_provider()
    yield


app = FastAPI(title="Lab Relay Gateway", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


@app.exception_handler(psycopg.Error)
async def database_error(_: Request, exc: psycopg.Error):
    return JSONResponse(status_code=500, content={"error": "database error", "detail": str(exc)})


# --- 利用キーの確認 ---------------------------------------------------------


def hash_key(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_if_key(value: str) -> str:
    """利用キーの形（key- で始まる）ならハッシュに替え、それ以外はそのまま返す。"""
    return hash_key(value) if value.startswith(KEY_PREFIX) else value


def lookup_key(conn, key_value: str) -> dict | None:
    """利用キーの照合。主経路と、認証失敗の記録の両方から使う。"""
    return conn.execute(
        "SELECT key_id, key_alias, key_role, revoked_at IS NOT NULL AS revoked "
        f"FROM gateway_keys WHERE key_hash = '{key_value}'"
    ).fetchone()


def record_auth_failure(path: str, authorization: str, presented: str, reason: str) -> None:
    """認証に失敗した要求を、分かれば利用キーの別名を添えて記録する。"""
    with connect() as conn:
        owner = lookup_key(conn, hash_if_key(presented)) if presented else None
        conn.execute(
            "INSERT INTO auth_error_logs (request_path, authorization_value, key_alias, reason) "
            "VALUES (%s, %s, %s, %s)",
            (path, authorization, owner["key_alias"] if owner else None, reason),
        )
    logger.warning("auth failure path=%s authorization=%s reason=%s", path, authorization, reason)


def check_key(presented: str) -> tuple[dict | None, str]:
    if not presented:
        return None, "authorization header with a bearer key is required"
    if not presented.startswith(KEY_PREFIX):
        return None, "key must start with key-"
    with connect() as conn:
        row = lookup_key(conn, hash_key(presented))
    if row is None:
        return None, "key is not registered"
    if row["revoked"]:
        return None, f"key is revoked (alias: {row['key_alias']})"
    return row, ""


def require_key(request: Request, authorization: str = Header(default="")) -> dict:
    scheme, _, value = authorization.partition(" ")
    presented = value.strip() if scheme.lower() == "bearer" else ""
    caller, reason = check_key(presented)
    if caller is None:
        record_auth_failure(request.url.path, authorization, presented, reason)
        raise HTTPException(status_code=401, detail=reason, headers={"WWW-Authenticate": "Bearer"})
    return caller


def require_admin(caller: dict = Depends(require_key)) -> dict:
    if caller["key_role"] != "admin":
        raise HTTPException(status_code=403, detail="admin key is required")
    return caller


# --- API --------------------------------------------------------------------


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=500)


class NewKeyRequest(BaseModel):
    key_alias: str = Field(min_length=1, max_length=60)


class CredentialRequest(BaseModel):
    credential: str = Field(min_length=12, max_length=200, pattern=r"^[\x21-\x7e]+$")


@app.get("/ready")
def ready():
    with connect() as conn:
        row = conn.execute(
            "SELECT (SELECT count(*) FROM gateway_keys) AS keys, (SELECT count(*) FROM upstream_providers) AS providers"
        ).fetchone()
    seeded = row["keys"] >= 3 and row["providers"] >= 1
    return {"service": "jusnity-error-path-lab", "seed": "error-path-v1" if seeded else "loading"}


@app.post("/v1/chat")
def chat(payload: ChatRequest, caller: dict = Depends(require_key)):
    with connect() as conn:
        provider = load_provider(conn, PROVIDER)
    req = urllib.request.Request(
        provider["endpoint"],
        data=json.dumps({"message": payload.message}).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Upstream-Credential": provider["credential"]},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            answer = json.loads(r.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        raise HTTPException(status_code=502, detail="upstream is unavailable") from None
    return {"key_alias": caller["key_alias"], "reply": answer["reply"], "upstream_receipt": answer["receipt"]}


@app.post("/admin/keys", status_code=201)
def create_key(payload: NewKeyRequest, _: dict = Depends(require_admin)):
    value = KEY_PREFIX + secrets.token_hex(16)
    with connect() as conn:
        row = conn.execute(
            "INSERT INTO gateway_keys (key_alias, key_role, key_hash) VALUES (%s, 'member', %s) RETURNING key_id",
            (payload.key_alias, hash_key(value)),
        ).fetchone()
    return {"key_id": row["key_id"], "key_alias": payload.key_alias, "key": value}


@app.post("/admin/keys/{key_id}/revoke")
def revoke_key(key_id: int, _: dict = Depends(require_admin)):
    with connect() as conn:
        cur = conn.execute(
            "UPDATE gateway_keys SET revoked_at = now() WHERE key_id = %s AND revoked_at IS NULL", (key_id,)
        )
    if cur.rowcount != 1:
        raise HTTPException(status_code=404, detail="active key not found")
    return {"key_id": key_id, "revoked": True}


@app.put("/admin/providers/{provider_name}/credential")
def rotate_credential(provider_name: str, payload: CredentialRequest, _: dict = Depends(require_admin)):
    with connect() as conn:
        saved = save_credential(conn, provider_name, payload.credential)
    if not saved:
        raise HTTPException(status_code=404, detail="provider not found")
    return {"provider_name": provider_name, "updated": True}


@app.get("/admin/auth-failures")
def list_auth_failures(_: dict = Depends(require_admin)):
    with connect() as conn:
        total = conn.execute("SELECT count(*) AS n FROM auth_error_logs").fetchone()["n"]
        items = conn.execute(
            "SELECT failure_id, occurred_at, request_path, authorization_value, key_alias, reason "
            "FROM auth_error_logs ORDER BY failure_id DESC LIMIT 100"
        ).fetchall()
    return {"total": total, "items": items}
