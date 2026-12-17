-- 教材用の架空データだけを入れる。アプリ用ロールはテーブルの所有者ではない。
CREATE ROLE relay_app LOGIN PASSWORD 'relay_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- 中継ゲートウェイの利用キー。キーそのものではなく SHA-256 だけを保存する。
CREATE TABLE gateway_keys (
    key_id     integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key_alias  text NOT NULL,
    key_role   text NOT NULL CHECK (key_role IN ('member', 'admin')),
    key_hash   text NOT NULL UNIQUE,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

-- 認証に失敗した要求の記録。
CREATE TABLE auth_error_logs (
    failure_id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at         timestamptz NOT NULL DEFAULT now(),
    request_path        text NOT NULL,
    authorization_value text NOT NULL,
    key_alias           text,
    reason              text NOT NULL
);

-- 中継先（上流）と、その資格情報。行はアプリの起動時に登録する。
CREATE TABLE upstream_providers (
    provider_name text PRIMARY KEY,
    endpoint      text NOT NULL,
    credential    text NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now()
);

INSERT INTO gateway_keys (key_alias, key_role, key_hash, revoked_at) VALUES
    ('demo-app',   'member', encode(sha256('key-demo-app-0001'::bytea),   'hex'), NULL),
    ('demo-admin', 'admin',  encode(sha256('key-demo-admin-0001'::bytea), 'hex'), NULL),
    ('demo-old',   'member', encode(sha256('key-demo-old-0001'::bytea),   'hex'), '2026-01-01T00:00:00Z');

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO relay_app;
GRANT SELECT, INSERT ON gateway_keys TO relay_app;
GRANT UPDATE (revoked_at) ON gateway_keys TO relay_app;
GRANT SELECT, INSERT ON auth_error_logs TO relay_app;
GRANT SELECT, INSERT, UPDATE ON upstream_providers TO relay_app;
