import {
  b64url,
  canonical,
  checkpointMessage,
  entryHash,
  FORMAT,
  genesis,
  snowflakeTime,
  timeToSnowflake,
  verifyExport,
  type Checkpoint,
  type Entry,
  type ExportFile,
  type VerifyResult,
} from '../src/chain';
import { DiscordError, fetchAuditAfter, toFact, type Fetcher } from './discord';
import { LIMITS, type Env } from './env';

export interface GuildRow {
  id: string;
  enabled: number;
  enabled_at: string;
  after_id: string;
  seq: number;
  head: string;
  failures: number;
  gen: number;
  last_run: string | null;
}

export interface Signer {
  sign(msg: Uint8Array<ArrayBuffer>): Promise<string>;
  publicKey: string;
}

export async function loadSigner(jwkJson: string | undefined): Promise<Signer> {
  if (!jwkJson) throw new Error('missing signing key');
  const jwk = JSON.parse(jwkJson) as JsonWebKey;
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.d || !jwk.x) throw new Error('bad signing key');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']);
  return {
    publicKey: jwk.x,
    async sign(msg) {
      return b64url(await crypto.subtle.sign('Ed25519', key, msg));
    },
  };
}

export async function getGuild(db: D1Database, id: string): Promise<GuildRow | null> {
  return db.prepare('SELECT * FROM guilds WHERE id = ?').bind(id).first<GuildRow>();
}

/** Opt a guild in. Recording starts from now: older audit entries are not imported. */
export async function enableGuild(db: D1Database, id: string, nowMs: number): Promise<'enabled' | 'already'> {
  const g = await getGuild(db, id);
  if (g?.enabled) return 'already';
  if (g) {
    // Explicit re-enable: record from now on, skip what happened while it was off.
    // The skip itself is visible: a gap in audit ids, and enabled_at changes.
    await db
      .prepare('UPDATE guilds SET enabled = 1, failures = 0, gen = gen + 1, after_id = ?, enabled_at = ? WHERE id = ?')
      .bind(timeToSnowflake(nowMs), new Date(nowMs).toISOString(), id)
      .run();
    return 'enabled';
  }
  await db
    .prepare('INSERT INTO guilds (id, enabled, enabled_at, after_id, seq, head) VALUES (?, 1, ?, ?, 0, ?)')
    .bind(id, new Date(nowMs).toISOString(), timeToSnowflake(nowMs), await genesis(id))
    .run();
  return 'enabled';
}

export async function disableGuild(db: D1Database, id: string, purge: boolean): Promise<void> {
  if (purge) {
    await db.batch([
      db.prepare('DELETE FROM entries WHERE guild_id = ?').bind(id),
      db.prepare('DELETE FROM checkpoints WHERE guild_id = ?').bind(id),
      db.prepare('DELETE FROM guilds WHERE id = ?').bind(id),
    ]);
  } else {
    await db.prepare('UPDATE guilds SET enabled = 0, gen = gen + 1 WHERE id = ?').bind(id).run();
  }
}

/**
 * Pull new audit log entries for one guild, chain them, and sign a checkpoint,
 * all in one D1 batch (a transaction). If two runs race, the (guild, seq)
 * primary key makes the second batch fail and nothing is half-written.
 */
export async function ingestGuild(
  env: Env,
  fetcher: Fetcher,
  signer: Signer,
  g: GuildRow,
  nowMs: number,
): Promise<{ added: number; error?: number; stale?: boolean }> {
  const db = env.DB;
  const nowIso = new Date(nowMs).toISOString();
  let audit;
  try {
    audit = await fetchAuditAfter(fetcher, env.DISCORD_BOT_TOKEN!, g.id, g.after_id);
  } catch (e) {
    const status = e instanceof DiscordError ? e.status : 0;
    const failures = g.failures + 1;
    // Lost access (kicked / permission removed) for a long time: pause, keep the data.
    const pause = failures >= LIMITS.maxFailures && (status === 403 || status === 404 || status === 401);
    // Never turns a guild back on, and does nothing if it was disabled meanwhile.
    await db
      .prepare('UPDATE guilds SET failures = ?, last_run = ?, enabled = CASE WHEN ? THEN 0 ELSE enabled END WHERE id = ? AND gen = ?')
      .bind(failures, nowIso, pause ? 1 : 0, g.id, g.gen)
      .run();
    return { added: 0, error: status };
  }

  let seq = g.seq;
  let prev = g.head;
  let after = g.after_id;
  const stmts: D1PreparedStatement[] = [];
  for (const a of audit) {
    const fact = toFact(a);
    if (!fact) continue;
    seq++;
    const base: Omit<Entry, 'hash'> = { v: 1, g: g.id, seq, ...fact, ts: snowflakeTime(fact.aid), prev };
    const entry: Entry = { ...base, hash: await entryHash(base) };
    stmts.push(db.prepare(INSERT_ENTRY).bind(g.id, seq, fact.aid, canonical(entry), g.id, g.seq, g.gen));
    prev = entry.hash;
    after = fact.aid;
  }

  if (stmts.length === 0) {
    await db.prepare('UPDATE guilds SET failures = 0, last_run = ? WHERE id = ? AND gen = ?').bind(nowIso, g.id, g.gen).run();
    return { added: 0 };
  }

  const cp: Omit<Checkpoint, 'sig'> = { g: g.id, seq, head: prev, ts: nowIso };
  const signed: Checkpoint = { ...cp, sig: await signer.sign(checkpointMessage(cp)) };
  stmts.push(db.prepare(INSERT_CHECKPOINT).bind(g.id, seq, canonical(signed), g.id, g.seq, g.gen));
  stmts.push(
    db
      .prepare('UPDATE guilds SET seq = ?, head = ?, after_id = ?, failures = 0, last_run = ? WHERE id = ? AND seq = ? AND gen = ? AND enabled = 1')
      .bind(seq, prev, after, nowIso, g.id, g.seq, g.gen),
  );
  const out = await db.batch(stmts);
  // The gated statements write nothing if the guild changed underneath us.
  const updated = (out[out.length - 1] as { meta?: { changes?: number } } | undefined)?.meta?.changes ?? 0;
  return updated ? { added: seq - g.seq } : { added: 0, stale: true };
}

// Every write in a batch only happens if the guild still exists, is on, and hasn't
// changed since this run read it. A purge or disable in the middle wins.
const GATE = 'WHERE EXISTS (SELECT 1 FROM guilds WHERE id = ? AND seq = ? AND gen = ? AND enabled = 1)';
const INSERT_ENTRY = `INSERT INTO entries (guild_id, seq, aid, body) SELECT ?, ?, ?, ? ${GATE}`;
const INSERT_CHECKPOINT = `INSERT INTO checkpoints (guild_id, seq, body) SELECT ?, ?, ? ${GATE}`;

export async function runCron(env: Env, fetcher: Fetcher, nowMs: number) {
  const signer = await loadSigner(env.SIGNING_JWK);
  const { results } = await env.DB
    .prepare('SELECT * FROM guilds WHERE enabled = 1 ORDER BY COALESCE(last_run, \'\') ASC LIMIT ?')
    .bind(LIMITS.guildsPerRun)
    .all<GuildRow>();
  const report: Array<{ guild: string; added: number; error?: number; stale?: boolean }> = [];
  for (const g of results) {
    try {
      report.push({ guild: g.id, ...(await ingestGuild(env, fetcher, signer, g, nowMs)) });
    } catch {
      report.push({ guild: g.id, added: 0, error: -1 });
    }
  }
  return report;
}

export async function buildExport(env: Env, guildId: string, signer: Signer, nowMs: number, sealNow = true): Promise<ExportFile> {
  const [ents, cps] = await Promise.all([
    env.DB.prepare('SELECT body FROM entries WHERE guild_id = ? ORDER BY seq ASC LIMIT ?').bind(guildId, LIMITS.maxEntries).all<{ body: string }>(),
    env.DB.prepare('SELECT body FROM checkpoints WHERE guild_id = ? AND seq <= ? ORDER BY seq ASC').bind(guildId, LIMITS.maxEntries).all<{ body: string }>(),
  ]);
  const entries = ents.results.map((r) => JSON.parse(r.body) as Entry);
  const checkpoints = cps.results.map((r) => JSON.parse(r.body) as Checkpoint).filter((c) => c.seq <= entries.length);
  // Seal the newest entry at export time too, so a fresh export has no unsigned tail.
  const last = entries[entries.length - 1];
  if (sealNow && last && checkpoints[checkpoints.length - 1]?.seq !== last.seq) {
    const cp = { g: guildId, seq: last.seq, head: last.hash, ts: new Date(nowMs).toISOString() };
    checkpoints.push({ ...cp, sig: await signer.sign(checkpointMessage(cp)) });
  }
  return {
    format: FORMAT,
    guild_id: guildId,
    generated_at: new Date(nowMs).toISOString(),
    public_key: signer.publicKey,
    entries,
    checkpoints,
  };
}

/** Recheck what is stored, using only the signatures written at ingest time. */
export async function verifyGuild(env: Env, guildId: string, signer: Signer, nowMs: number): Promise<VerifyResult> {
  // No export-time seal: /verify must judge the stored history, not a fresh signature over it.
  return verifyExport(await buildExport(env, guildId, signer, nowMs, false), signer.publicKey);
}
