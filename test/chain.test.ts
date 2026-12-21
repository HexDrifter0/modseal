import { describe, expect, it } from 'vitest';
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
} from '../src/chain';

const G = '1500000000000000001';

async function keypair() {
  const k = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey('jwk', k.privateKey);
  return { priv: k.privateKey, pub: jwk.x!, jwk };
}

async function sign(priv: CryptoKey, c: Omit<Checkpoint, 'sig'>): Promise<Checkpoint> {
  return { ...c, sig: b64url(await crypto.subtle.sign('Ed25519', priv, checkpointMessage(c))) };
}

/** Build a valid chain of n entries with a checkpoint every `every` entries and at the end. */
export async function buildFile(n: number, every = 3) {
  const kp = await keypair();
  const entries: Entry[] = [];
  const checkpoints: Checkpoint[] = [];
  let prev = await genesis(G);
  for (let i = 1; i <= n; i++) {
    const base = {
      v: 1 as const,
      g: G,
      seq: i,
      aid: String(1600000000000000000n + BigInt(i)),
      at: 22,
      an: 'MEMBER_BAN_ADD',
      actor: '111',
      target: String(200 + i),
      reason: `spam ${i}`,
      changes: [],
      ts: new Date(1_700_000_000_000 + i * 1000).toISOString(),
      prev,
    };
    const e: Entry = { ...base, hash: await entryHash(base) };
    entries.push(e);
    prev = e.hash;
    if (i % every === 0 || i === n) checkpoints.push(await sign(kp.priv, { g: G, seq: i, head: e.hash, ts: base.ts }));
  }
  const file: ExportFile = { format: FORMAT, guild_id: G, generated_at: new Date().toISOString(), public_key: kp.pub, entries, checkpoints };
  return { file, kp };
}

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));

describe('canonical JSON', () => {
  it('sorts keys and is stable', () => {
    expect(canonical({ b: 1, a: [2, { d: null, c: 'x' }] })).toBe('{"a":[2,{"c":"x","d":null}],"b":1}');
    expect(canonical({ a: 1, b: 2 })).toBe(canonical({ b: 2, a: 1 }));
  });
  it('rejects non-finite numbers', () => {
    expect(() => canonical({ a: NaN })).toThrow();
  });
});

describe('snowflakes', () => {
  it('round-trips time', () => {
    const ms = 1_766_275_200_000;
    expect(snowflakeTime(timeToSnowflake(ms))).toBe(new Date(ms).toISOString());
  });
});

describe('verifyExport', () => {
  it('accepts an untouched chain', async () => {
    const { file, kp } = await buildFile(7);
    const r = await verifyExport(file, kp.pub);
    expect(r.ok).toBe(true);
    expect(r.entries).toBe(7);
    expect(r.lastSignedSeq).toBe(7);
    expect(r.unsignedTail).toBe(0);
  });

  it('accepts an empty log', async () => {
    const kp = await keypair();
    const r = await verifyExport({ format: FORMAT, guild_id: G, generated_at: '', public_key: kp.pub, entries: [], checkpoints: [] }, kp.pub);
    expect(r.ok).toBe(true);
  });

  it('catches an edited reason', async () => {
    const { file, kp } = await buildFile(6);
    const f = clone(file);
    f.entries[2]!.reason = 'totally justified';
    const r = await verifyExport(f, kp.pub);
    expect(r.ok).toBe(false);
    expect(r.firstBad).toBe(3);
  });

  it('catches an edit even when every hash after it is recomputed', async () => {
    const { file, kp } = await buildFile(6);
    const f = clone(file);
    f.entries[1]!.actor = '999';
    let prev = f.entries[0]!.hash;
    for (let i = 1; i < f.entries.length; i++) {
      f.entries[i]!.prev = prev;
      f.entries[i]!.hash = await entryHash(f.entries[i]!);
      prev = f.entries[i]!.hash;
    }
    const r = await verifyExport(f, kp.pub);
    expect(r.ok).toBe(false);
    expect(r.problems.some((p) => p.kind === 'head')).toBe(true);
  });

  it('catches a deleted entry in the middle', async () => {
    const { file, kp } = await buildFile(6);
    const f = clone(file);
    f.entries.splice(3, 1);
    const r = await verifyExport(f, kp.pub);
    expect(r.ok).toBe(false);
    expect(r.firstBad).toBe(4);
  });

  it('catches entries cut off the end', async () => {
    const { file, kp } = await buildFile(6);
    const f = clone(file);
    f.entries.length = 4;
    const r = await verifyExport(f, kp.pub);
    expect(r.ok).toBe(false);
    expect(r.problems.some((p) => p.kind === 'missing')).toBe(true);
  });

  it('catches reordered entries', async () => {
    const { file, kp } = await buildFile(5);
    const f = clone(file);
    [f.entries[1], f.entries[2]] = [f.entries[2]!, f.entries[1]!];
    expect((await verifyExport(f, kp.pub)).ok).toBe(false);
  });

  it('catches an inserted entry', async () => {
    const { file, kp } = await buildFile(4);
    const f = clone(file);
    const fake = { ...f.entries[1]!, aid: '1', reason: 'inserted' };
    f.entries.splice(2, 0, fake);
    expect((await verifyExport(f, kp.pub)).ok).toBe(false);
  });

  it('catches a forged checkpoint signature', async () => {
    const { file, kp } = await buildFile(4);
    const f = clone(file);
    const s = f.checkpoints[0]!.sig;
    f.checkpoints[0]!.sig = (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
    const r = await verifyExport(f, kp.pub);
    expect(r.problems.some((p) => p.kind === 'sig')).toBe(true);
  });

  it('rejects a file re-signed with another key when the real key is pinned', async () => {
    const { file, kp } = await buildFile(3);
    const other = await keypair();
    const f = clone(file);
    f.public_key = other.pub;
    f.checkpoints = [await sign(other.priv, { g: G, seq: 3, head: f.entries[2]!.hash, ts: 'x' })];
    const r = await verifyExport(f, kp.pub);
    expect(r.ok).toBe(false);
    expect(r.problems.some((p) => p.kind === 'key')).toBe(true);
  });

  it('reports unsigned newest entries without failing', async () => {
    const { file, kp } = await buildFile(5, 2);
    const f = clone(file);
    f.checkpoints = f.checkpoints.filter((c) => c.seq <= 4);
    const r = await verifyExport(f, kp.pub);
    expect(r.ok).toBe(true);
    expect(r.sealed).toBe(false);
    expect(r.unsignedTail).toBe(1);
  });

  it('a log with every checkpoint stripped is never "sealed"', async () => {
    const { file, kp } = await buildFile(4);
    const f = clone(file);
    f.checkpoints = [];
    const r = await verifyExport(f, kp.pub);
    expect(r.sealed).toBe(false);
    expect(r.lastSignedSeq).toBe(0);
  });

  it('a forged log signed with the forger’s own key fails against the pinned key', async () => {
    const { file: forged, kp: forger } = await buildFile(3);
    const real = await keypair();
    expect((await verifyExport(forged, forger.pub)).sealed).toBe(true); // self-consistent…
    expect((await verifyExport(forged, real.pub)).ok).toBe(false); // …but not ours
  });

  it('rejects seq 0, duplicate checkpoints and oversized fields', async () => {
    const { file, kp } = await buildFile(3);
    const f = clone(file);
    f.checkpoints.push(f.checkpoints[0]!);
    expect((await verifyExport(f, kp.pub)).ok).toBe(false);
    const z = clone(file);
    z.checkpoints.push({ ...z.checkpoints[0]!, seq: 0 });
    expect((await verifyExport(z, kp.pub)).ok).toBe(false);
    const big = clone(file);
    big.entries[0]!.reason = 'x'.repeat(5000);
    expect((await verifyExport(big, kp.pub)).ok).toBe(false);
  });

  it('caps the problem list on hostile files', async () => {
    const { file, kp } = await buildFile(2);
    const f = clone(file) as unknown as { entries: unknown[] };
    f.entries = Array.from({ length: 5000 }, () => ({ junk: 1 }));
    const r = await verifyExport(f, kp.pub);
    expect(r.problems.length).toBeLessThanOrEqual(100);
    expect(r.truncated).toBe(true);
  });

  it('rejects junk', async () => {
    const k = (await keypair()).pub;
    expect((await verifyExport(null, k)).ok).toBe(false);
    expect((await verifyExport({ format: 'nope' }, k)).ok).toBe(false);
    expect((await verifyExport({ format: FORMAT, guild_id: 'abc', entries: [], checkpoints: [], public_key: '' }, k)).ok).toBe(false);
    const { file, kp } = await buildFile(2);
    const f = clone(file) as unknown as { entries: unknown[] };
    f.entries[0] = { hello: 'world' };
    expect((await verifyExport(f, kp.pub)).ok).toBe(false);
  });

  it('moves the checkpoint to another guild = invalid', async () => {
    const { file, kp } = await buildFile(3);
    const f = clone(file);
    f.entries.forEach((e) => (e.g = '42'));
    expect((await verifyExport(f, kp.pub)).ok).toBe(false);
  });
});
