-- Modseal D1 schema. Run once: wrangler d1 execute modseal --file schema.sql (or paste in the D1 console).
CREATE TABLE IF NOT EXISTS guilds (
  id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL DEFAULT 1,
  enabled_at TEXT NOT NULL,
  after_id TEXT NOT NULL,          -- last audit log id recorded (or the enable-time snowflake)
  seq INTEGER NOT NULL DEFAULT 0,  -- last entry number
  head TEXT NOT NULL,              -- hash of the last entry (genesis hash when empty)
  failures INTEGER NOT NULL DEFAULT 0,
  gen INTEGER NOT NULL DEFAULT 0,  -- bumped on every enable/disable; a stale cron run can't write
  last_run TEXT
);

CREATE TABLE IF NOT EXISTS entries (
  guild_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  aid TEXT NOT NULL,
  body TEXT NOT NULL,              -- canonical JSON of the full entry
  PRIMARY KEY (guild_id, seq),
  UNIQUE (guild_id, aid)
);

CREATE TABLE IF NOT EXISTS checkpoints (
  guild_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  body TEXT NOT NULL,
  PRIMARY KEY (guild_id, seq)
);

-- Discord interaction ids already handled (blocks replays inside the 5-minute window).
CREATE TABLE IF NOT EXISTS seen (
  id TEXT PRIMARY KEY,
  at INTEGER NOT NULL
);
