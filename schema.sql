CREATE TABLE IF NOT EXISTS runs (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, created BIGINT NOT NULL,
 scenario TEXT NOT NULL CHECK (scenario IN ('duplicate','disconnect','race','gateway','latency')),
 mode TEXT NOT NULL CHECK (mode IN ('protected','vulnerable')),
 result TEXT NOT NULL CHECK (result IN ('PASS','FAIL')), evidence TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS runs_owner_created ON runs(owner,created DESC);
