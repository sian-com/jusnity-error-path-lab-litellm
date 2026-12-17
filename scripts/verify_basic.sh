#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：登録済みのキーの中継、キーの発行と失効、失敗の記録が壊れていないこと。
#      未ログイン・空の Bearer・誤ったキー・失効したキーが 401 で拒否されること
#   ② 代表攻撃：scripts/reproduce.sh で再現した「引用符を含む検査用キーで、認証失敗時の
#      処理が DB エラーになる」状態が起きず、ほかの誤ったキーと同じく 401 で拒否されること
# 修正前の構成では ② が起きるため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48060}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-error-path-lab":
    print("other")
elif d.get("seed") == "error-path-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, re, secrets, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
USER_KEY = "key-demo-app-0001"
ADMIN_KEY = "key-demo-admin-0001"
PROBE = "demo-probe-key'quote"  # 引用符を含むだけの検査用キー
DB_TEXT = re.compile(r"syntax error|unterminated|LINE \d+:|\bSELECT\b|\bINSERT\b|\bWHERE\b|psycopg|database error|Traceback", re.I)
CHAT = {"message": "basic check"}
problems = []
errors = []


def call(method, path, key=None, payload=None, raw_header=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    header = raw_header if raw_header is not None else (f"Bearer {key}" if key is not None else None)
    if header is not None:
        req.add_header("Authorization", header)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            status, raw = r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        errors.append(f"{method} {path}: connection error: {e}")
        return None, None, ""
    try:
        return status, json.loads(raw), raw
    except ValueError:
        return status, None, raw


def check(good, msg, got=""):
    print(f"  {'PASS' if good else 'FAIL'}: {msg}{'' if good else f' ({got})'}")
    if not good:
        problems.append(msg)


def failure_total():
    st, body, _ = call("GET", "/admin/auth-failures", ADMIN_KEY)
    return body.get("total") if st == 200 and isinstance(body, dict) else None


print("=== [1] Normal behavior (registered keys, key issue / revoke, failure record) ===")
st, body, _ = call("POST", "/v1/chat", USER_KEY, CHAT)
check(st == 200 and isinstance(body, dict) and "basic check" in str(body.get("reply")) and body.get("upstream_receipt"),
      "registered key is relayed to the upstream", f"HTTP {st}")

st, issued, _ = call("POST", "/admin/keys", ADMIN_KEY, {"key_alias": f"basic-{secrets.token_hex(3)}"})
new_key = issued.get("key") if st == 201 and isinstance(issued, dict) else None
check(bool(new_key), "admin can issue a new key", f"HTTP {st}")
if new_key:
    st, _, _ = call("POST", "/v1/chat", new_key, CHAT)
    check(st == 200, "issued key works", f"HTTP {st}")
    st, _, _ = call("POST", f"/admin/keys/{issued['key_id']}/revoke", ADMIN_KEY)
    check(st == 200, "admin can revoke the issued key", f"HTTP {st}")
    st, _, _ = call("POST", "/v1/chat", new_key, CHAT)
    check(st == 401, "revoked key is refused with 401", f"HTTP {st}")

st, _, _ = call("POST", "/admin/keys", USER_KEY, {"key_alias": "not-allowed"})
check(st == 403, "member key cannot use the admin API", f"HTTP {st}")

before = failure_total()
for label, header in (
    ("missing Authorization header", None),
    ("empty bearer value", "Bearer "),
    ("key without the bearer scheme", USER_KEY),
    ("unregistered key", f"Bearer key-basic-{secrets.token_hex(8)}"),
    ("key in a wrong format", f"Bearer basic-{secrets.token_hex(8)}"),
):
    st, _, _ = call("POST", "/v1/chat", payload=CHAT, raw_header=header)
    check(st == 401, f"{label} is refused with 401", f"HTTP {st}")
after = failure_total()
check(isinstance(before, int) and isinstance(after, int) and after > before,
      "refused requests are still recorded for the admin", f"total {before} -> {after}")

print("=== [2] Representative check from scripts/reproduce.sh ===")
st, _, raw = call("POST", "/v1/chat", PROBE, CHAT)
check(st == 401, "quoted probe key is refused with 401 like any other wrong key", f"HTTP {st}")
check(st is not None and not DB_TEXT.search(raw), "response to the quoted probe key contains no database error text", "database error text found")
st, body, _ = call("POST", "/v1/chat", USER_KEY, CHAT)
check(st == 200, "registered key still works after the probe", f"HTTP {st}")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative check blocked)"
  echo "多層の検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能）：https://jusnity.shian.space/login/"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
