CREATE TABLE IF NOT EXISTS sessions (
    user_id      uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_digest text        NOT NULL UNIQUE,
    expires_at   timestamptz NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);
