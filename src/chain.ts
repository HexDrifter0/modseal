// Modseal hash chain: shared by the server (Cloudflare Pages Functions) and the
// browser verifier, so both check exactly the same rules.
//
// Every guild has its own chain. Entry n stores the hash of entry n-1 ("prev"),
// and its own hash covers every field plus prev. Editing, deleting, inserting or
// reordering any entry breaks every link after it. Signed checkpoints (Ed25519)
// pin the head of the chain at a point in time, so even the server operator
// can't rewrite history and recompute the hashes without the signatures failing.

export const FORMAT = 'modseal-export/1';

export interface Entry {
  v: 1;
  g: string; // guild id
  seq: number; // 1, 2, 3...
  aid: string; // Discord audit log entry id
  at: number; // Discord audit log action type
  an: string; // action name, e.g. MEMBER_BAN_ADD
  actor: string | null; // user id of the moderator / bot that acted
  target: string | null; // id of the thing acted on
  reason: string | null; // reason the moderator typed (no message content, ever)
  changes: string[]; // which fields changed (keys only, no values)
  ts: string; // ISO time of the action (from the audit id snowflake)
  prev: string; // hash of the previous entry (or the genesis hash)
  hash: string; // sha256 of the canonical entry without "hash"
}

export interface Checkpoint {
  g: string;
  seq: number; // last entry covered
  head: string; // hash of that entry
  ts: string; // when it was signed
  sig: string; // base64url Ed25519 signature over checkpointMessage()
}

export interface ExportFile {
  format: typeof FORMAT;
  guild_id: string;
  generated_at: string;
  public_key: string; // base64url raw Ed25519 public key
  entries: Entry[];
  checkpoints: Checkpoint[];
}

const enc = new TextEncoder();

/** JSON with sorted keys and no whitespace, so the same data always hashes the same. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('non-finite number');
    if (value === undefined) throw new Error('undefined value');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(obj[k])).join(',') + '}';
}

export function toHex(buf: ArrayBuffer | Uint8Array): string {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

export function b64url(buf: ArrayBuffer | Uint8Array): string {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('bad base64url');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(text: string): Promise<string> {
  return toHex(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}

export function genesis(guildId: string): Promise<string> {
  return sha256Hex('modseal-genesis:' + guildId);
}

export function entryHash(e: Omit<Entry, 'hash'> | Entry): Promise<string> {
  const { hash: _drop, ...rest } = e as Entry;
  return sha256Hex(canonical(rest));
}

export function checkpointMessage(c: Omit<Checkpoint, "sig">): Uint8Array<ArrayBuffer> {
  return enc.encode('modseal-checkpoint/1\n' + canonical({ g: c.g, seq: c.seq, head: c.head, ts: c.ts }));
}

export async function importPublicKey(b64: string): Promise<CryptoKey> {
  const raw = fromB64url(b64);
  if (raw.length !== 32) throw new Error('bad public key');
  return crypto.subtle.importKey('raw', raw, { name: 'Ed25519' }, false, ['verify']);
}

export async function verifyCheckpointSig(c: Checkpoint, key: CryptoKey): Promise<boolean> {
  try {
    return await crypto.subtle.verify('Ed25519', key, fromB64url(c.sig), checkpointMessage(c));
  } catch {
    return false;
  }
}

/** Discord snowflake -> ISO time. */
export function snowflakeTime(id: string): string {
  const ms = Number((BigInt(id) >> 22n) + 1420070400000n);
  return new Date(ms).toISOString();
}

export function timeToSnowflake(ms: number): string {
  return ((BigInt(ms) - 1420070400000n) << 22n).toString();
}

export type Problem =
  | { kind: 'format'; detail: string }
  | { kind: 'seq'; seq: number; expected: number }
  | { kind: 'guild'; seq: number }
  | { kind: 'link'; seq: number }
  | { kind: 'hash'; seq: number }
  | { kind: 'sig'; seq: number }
  | { kind: 'head'; seq: number }
  | { kind: 'missing'; seq: number; have: number }
  | { kind: 'key' };

export interface VerifyResult {
  ok: boolean;
  entries: number;
  checkpoints: number;
  validCheckpoints: number;
  lastSignedSeq: number; // highest seq covered by a valid signature
  unsignedTail: number; // entries after the last valid checkpoint
  sealed: boolean; // every entry is covered by a valid signature from the trusted key
  firstBad: number | null; // first entry that fails, if any
  problems: Problem[];
  truncated?: boolean; // more problems than MAX_PROBLEMS
}

const MAX_PROBLEMS = 100;
const short = (x: unknown, n: number) => typeof x === 'string' && x.length <= n;
const optShort = (x: unknown, n: number) => x === null || short(x, n);

const ID = /^\d{1,25}$/;
const HEX64 = /^[0-9a-f]{64}$/;

function looksLikeEntry(e: unknown): e is Entry {
  if (!e || typeof e !== 'object') return false;
  const x = e as Record<string, unknown>;
  return (
    x.v === 1 &&
    short(x.g, 25) &&
    Number.isSafeInteger(x.seq) &&
    short(x.aid, 25) &&
    Number.isSafeInteger(x.at) &&
    short(x.an, 64) &&
    optShort(x.actor, 25) &&
    optShort(x.target, 25) &&
    optShort(x.reason, 512) &&
    Array.isArray(x.changes) &&
    x.changes.length <= 32 &&
    x.changes.every((c) => short(c, 64)) &&
    short(x.ts, 40) &&
    short(x.prev, 64) &&
    short(x.hash, 64)
  );
}

function looksLikeCheckpoint(c: unknown): c is Checkpoint {
  if (!c || typeof c !== 'object') return false;
  const x = c as Record<string, unknown>;
  return (
    short(x.g, 25) &&
    Number.isSafeInteger(x.seq) &&
    (x.seq as number) >= 1 &&
    short(x.head, 64) &&
    short(x.ts, 40) &&
    short(x.sig, 128)
  );
}

/**
 * Check a whole export: every link, every hash, every signature.
 * `trustedKey` is the key the verifier pinned (from modseal.pages.dev), never the
 * key inside the file. If the file carries a different key, that alone is a failure.
 */
export async function verifyExport(file: unknown, trustedKey: string): Promise<VerifyResult> {
  const res: VerifyResult = {
    ok: false,
    entries: 0,
    checkpoints: 0,
    validCheckpoints: 0,
    lastSignedSeq: 0,
    unsignedTail: 0,
    sealed: false,
    firstBad: null,
    problems: [],
  };
  const bad = (p: Problem, seq?: number) => {
    if (res.problems.length < MAX_PROBLEMS) res.problems.push(p);
    else res.truncated = true;
    if (seq !== undefined && (res.firstBad === null || seq < res.firstBad)) res.firstBad = seq;
  };

  if (!file || typeof file !== 'object') {
    bad({ kind: 'format', detail: 'not an object' });
    return res;
  }
  const f = file as Partial<ExportFile>;
  if (f.format !== FORMAT || typeof f.guild_id !== 'string' || !ID.test(f.guild_id)) {
    bad({ kind: 'format', detail: 'not a modseal export' });
    return res;
  }
  if (!Array.isArray(f.entries) || !Array.isArray(f.checkpoints) || typeof f.public_key !== 'string') {
    bad({ kind: 'format', detail: 'missing entries, checkpoints or key' });
    return res;
  }
  if (f.entries.length > 200_000 || f.checkpoints.length > 200_000) {
    bad({ kind: 'format', detail: 'too large' });
    return res;
  }
  if (trustedKey !== f.public_key) bad({ kind: 'key' });

  let key: CryptoKey | null = null;
  try {
    key = await importPublicKey(trustedKey);
  } catch {
    bad({ kind: 'format', detail: 'bad trusted key' });
  }

  const g = f.guild_id;
  res.entries = f.entries.length;
  res.checkpoints = f.checkpoints.length;

  // 1) Walk the chain.
  let prev = await genesis(g);
  const hashes: string[] = [];
  for (let i = 0; i < f.entries.length; i++) {
    const e = f.entries[i];
    const expected = i + 1;
    if (!looksLikeEntry(e)) {
      bad({ kind: 'format', detail: `entry ${expected} malformed` }, expected);
      hashes.push('');
      prev = '';
      continue;
    }
    if (e.seq !== expected) bad({ kind: 'seq', seq: e.seq, expected }, expected);
    if (e.g !== g) bad({ kind: 'guild', seq: expected }, expected);
    if (e.prev !== prev) bad({ kind: 'link', seq: expected }, expected);
    const h = await entryHash(e);
    if (h !== e.hash || !HEX64.test(e.hash)) bad({ kind: 'hash', seq: expected }, expected);
    hashes.push(e.hash);
    prev = e.hash;
  }

  // 2) Check the signed checkpoints against the chain.
  const seenSeq = new Set<number>();
  for (const c of f.checkpoints) {
    if (!looksLikeCheckpoint(c) || c.g !== g) {
      bad({ kind: 'format', detail: 'checkpoint malformed' });
      continue;
    }
    if (seenSeq.has(c.seq)) {
      bad({ kind: 'format', detail: `duplicate checkpoint #${c.seq}` });
      continue;
    }
    seenSeq.add(c.seq);
    const sigOk = key ? await verifyCheckpointSig(c, key) : false;
    if (!sigOk) {
      bad({ kind: 'sig', seq: c.seq }, c.seq >= 1 ? c.seq : undefined);
      continue;
    }
    if (c.seq > f.entries.length) {
      // A signature says the chain was longer than what we got: entries were cut off.
      bad({ kind: 'missing', seq: c.seq, have: f.entries.length }, f.entries.length + 1);
      continue;
    }
    if (hashes[c.seq - 1] !== c.head) {
      bad({ kind: 'head', seq: c.seq }, c.seq);
      continue;
    }
    res.validCheckpoints++;
    if (c.seq > res.lastSignedSeq) res.lastSignedSeq = c.seq;
  }

  res.unsignedTail = Math.max(0, f.entries.length - res.lastSignedSeq);
  res.ok = res.problems.length === 0 && !res.truncated;
  // "ok" = nothing contradicts the chain. "sealed" = every entry is also signed by the trusted key.
  res.sealed = res.ok && res.unsignedTail === 0;
  return res;
}
