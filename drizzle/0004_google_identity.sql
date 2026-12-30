-- Cloudflare only: Google identity is stable; a legacy ID may be linked only once.
CREATE TABLE IF NOT EXISTS saas_google_identity (
 google_sub TEXT PRIMARY KEY,
 user_id TEXT NOT NULL UNIQUE,
 email TEXT NOT NULL,
 linked_at TEXT NOT NULL
);
