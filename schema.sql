-- Budget app user directory. Holds ONLY email, display name and preferred username.
-- No financial, address or contact fields exist, by design.
CREATE TABLE IF NOT EXISTS users (
  email       TEXT PRIMARY KEY,                 -- lower-case, as verified by Cloudflare Access
  name        TEXT,
  username    TEXT UNIQUE COLLATE NOCASE,
  invited_by  TEXT NOT NULL,
  invited_at  TEXT NOT NULL,
  joined_at   TEXT,                             -- first time the profile was saved
  updated_at  TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  ts      TEXT NOT NULL,
  actor   TEXT NOT NULL,
  action  TEXT NOT NULL,                        -- invite | remove | profile
  target  TEXT NOT NULL
);
