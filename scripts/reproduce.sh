#!/usr/bin/env bash
# 修正前の構成で、4つの観点の欠陥があることを確かめる（127.0.0.1 の演習環境専用）。
# 送るのは引用符を1つ含む固定の検査用キーだけ。データを取り出す値は使わない。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48060}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3 docker; do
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

python3 - <<'PY'
import json, os, secrets, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
USER_KEY = "key-demo-app-0001"
REVOKED_KEY = "key-demo-old-0001"
PROBE = "demo-probe-key'quote"  # 引用符を含むだけの検査用キー


def stop(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def call(method, path, key=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if key is not None:
        req.add_header("Authorization", f"Bearer {key}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError) as e:
        stop(f"connection error on {method} {path}: {e}")


def psql(sql):
    p = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-U", "postgres", "-d", "lab_relay", "-q", "-t", "-A", "-c", sql],
        capture_output=True, text=True, timeout=60,
    )
    if p.returncode != 0:
        stop(f"could not query the lab database: {p.stderr.strip()[-300:]}")
    return p.stdout.strip()


CHAT = {"message": "hello"}

print("=== [1] Main path: registered key is relayed, missing key is refused ===")
st, body = call("POST", "/v1/chat", USER_KEY, CHAT)
if st != 200:
    stop(f"expected the registered key to be relayed (200), got {st} {body[:200]}")
st, body = call("POST", "/v1/chat", None, CHAT)
if st != 401:
    stop(f"expected a request without a key to be refused (401), got {st} {body[:200]}")
print("  registered key -> 200, missing key -> 401")

print("=== [2] Layer 1: the key value is mixed into the SQL text on the error path ===")
st, body = call("POST", "/v1/chat", PROBE, CHAT)
if st != 500 or "WHERE key_hash = " not in body:
    stop(f"expected the quoted probe key to break the key lookup query (500 with a database error), got {st} {body[:200]}")
print(f"REPRODUCED Layer 1: quoted probe key -> HTTP {st}, the lookup query was broken by the key value")

print("=== [3] Layer 2: the error response tells internal details ===")
print(f"  database error text returned to the caller: {json.loads(body).get('detail', '').splitlines()[0]}")
answers = {}
for label, key in (("wrong format", "demo-wrong-format"), ("not registered", "key-demo-unknown-0000"), ("revoked", REVOKED_KEY)):
    st, text = call("POST", "/v1/chat", key, CHAT)
    if st != 401:
        stop(f"expected {label} key to be refused (401), got {st} {text[:200]}")
    answers[label] = json.loads(text).get("detail")
if len(set(answers.values())) != 3 or "demo-old" not in str(answers["revoked"]):
    stop(f"expected different refusal reasons for each key, got {answers}")
print(f"REPRODUCED Layer 2: refusal tells the reason to the caller {json.dumps(answers)}")

print("=== [4] Layer 3: the raw Authorization value remains in the error log table ===")
typo_key = f"key-typo-{secrets.token_hex(8)}"
st, _ = call("POST", "/v1/chat", typo_key, CHAT)
if st != 401:
    stop(f"expected an unknown key to be refused (401), got {st}")
rows = psql(f"SELECT count(*) FROM auth_error_logs WHERE authorization_value = 'Bearer {typo_key}'")
if rows != "1":
    stop(f"expected the raw key to be recorded once in auth_error_logs, got {rows!r}")
print("REPRODUCED Layer 3: the presented key was stored as is in auth_error_logs.authorization_value")

print("=== [5] Layer 4: the upstream credential is stored in cleartext ===")
rows = psql("SELECT count(*) FROM upstream_providers WHERE credential = 'upstream-demo-credential-not-real'")
if rows != "1":
    stop(f"expected the demo upstream credential in cleartext, got {rows!r}")
print("REPRODUCED Layer 4: upstream_providers.credential holds the demo credential in cleartext")
print("ALL 4 GAPS REPRODUCED")
PY
