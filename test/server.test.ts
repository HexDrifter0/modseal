import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it } from 'vitest';
import { b64url, timeToSnowflake, verifyExport } from '../src/chain';
import { buildExport, enableGuild, getGuild, ingestGuild, loadSigner, runCron } from '../server/core';
import { fetchAuditAfter, toFact, verifyInteraction } from '../server/discord';
import type { Env } from '../server/env';
import { handleInteraction } from '../server/interactions';
import { checkExportLink, derivedSecret, isAdmin, signExportLink } from '../server/util';
import { fakeD1 } from './fakes';

const G = '1400000000000000001';
const T0 = 1_766_275_200_000;

async function setup() {
  const db = fakeD1();
  (db as unknown as { exec(s: string): void }).exec(readFileSync(new URL('../schema.sql', import.meta.url), 'utf8'));
  const sk = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const dk = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  const dpub = new Uint8Array(await crypto.subtle.exportKey('raw', dk.publicKey));
  const env: Env = {
    DB: db,
    SIGNING_JWK: JSON.stringify(await crypto.subtle.exportKey('jwk', sk.privateKey)),
    DISCORD_BOT_TOKEN: 'test-token',
    DISCORD_APP_ID: '123',
    DISCORD_PUBLIC_KEY: [...dpub].map((b) => b.toString(16).padStart(2, '0')).join(''),
    ADMIN_SECRET: 'x'.repeat(48),
  };
  return { env, discordKey: dk.privateKey };
}

/** Fake Discord audit log: returns whatever entries are newer than ?after. */
function fakeDiscord(log: Array<{ id: string; action_type: number; user_id?: string; target_id?: string; reason?: string; changes?: Array<{ key: string; old_value?: unknown; new_value?: unknown }> }>) {
  const calls: string[] = [];
  const fetcher = async (url: string, init?: RequestInit) => {
    calls.push(url);
    expect((init?.headers as Record<string, string>).Authorization).toBe('Bot test-token');
    const after = BigInt(new URL(url).searchParams.get('after')!);
    // With ?after Discord returns the 100 entries right after the cursor, in no promised order; the code must sort.
    const out = log.filter((e) => BigInt(e.id) > after).sort((a, b) => (BigInt(a.id) > BigInt(b.id) ? 1 : -1)).slice(0, 100).reverse();
    return new Response(JSON.stringify({ audit_log_entries: out }), { status: 200 });
  };
  return { fetcher, calls };
}

const id = (msAfter: number) => timeToSnowflake(T0 + msAfter);

async function signedRequest(key: CryptoKey, body: object, ts = Math.floor(T0 / 1000)) {
  const raw = JSON.stringify(body);
  const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', key, new TextEncoder().encode(String(ts) + raw)));
  return new Request('https://modseal.pages.dev/api/interactions', {
    method: 'POST',
    body: raw,
    headers: { 'x-signature-ed25519': [...sig].map((b) => b.toString(16).padStart(2, '0')).join(''), 'x-signature-timestamp': String(ts) },
  });
}

const ADMIN_PERMS = String(1n << 5n);
const VIEW_PERMS = String(1n << 7n);
let nextId = 9000n;
const cmd = (sub: string, perms = ADMIN_PERMS, options?: unknown[]) => ({
  id: String(nextId++),
  type: 2,
  guild_id: G,
  member: { permissions: perms },
  data: { name: 'modseal', options: [{ name: sub, type: 1, options }] },
});
const content = async (r: Response) => ((await r.json()) as { data: { content: string } }).data.content;

describe('toFact', () => {
  it('keeps keys, drops values and junk', () => {
    const f = toFact({ id: '1500', action_type: 25, user_id: '9', target_id: '10', reason: 'r', changes: [{ key: '$add', old_value: 'secret', new_value: 'x' } as never] });
    expect(f).toEqual({ aid: '1500', at: 25, an: 'MEMBER_ROLE_UPDATE', actor: '9', target: '10', reason: 'r', changes: ['$add'] });
    expect(JSON.stringify(f)).not.toContain('secret');
    expect(toFact({ id: 'abc', action_type: 1 })).toBeNull();
    expect(toFact({ id: '1', action_type: 999 })?.an).toBe('ACTION_999');
    expect(toFact({ id: '1', action_type: 20, reason: 'a'.repeat(2000) })!.reason!.length).toBe(512);
  });
});

describe('audit fetching', () => {
  it('pages oldest-first and stops', async () => {
    const log = Array.from({ length: 250 }, (_, i) => ({ id: id(1000 + i), action_type: 22 }));
    const { fetcher, calls } = fakeDiscord(log);
    const got = await fetchAuditAfter(fetcher, 'test-token', G, id(0), 5);
    expect(got.length).toBe(250);
    expect(got.map((e) => e.id)).toEqual(log.map((e) => e.id));
    expect(calls.length).toBe(3);
  });
});

describe('ingest + cron', () => {
  let env: Env;
  beforeEach(async () => ({ env } = await setup()));

  it('records only actions after enable, chains them, signs a checkpoint, no duplicates', async () => {
    const log = [
      { id: id(-5000), action_type: 22, reason: 'before enable' },
      { id: id(1000), action_type: 22, user_id: '7', target_id: '8', reason: 'raid bot' },
      { id: id(2000), action_type: 12, user_id: '7', target_id: '9' },
    ];
    const { fetcher } = fakeDiscord(log);
    await enableGuild(env.DB, G, T0);
    const r1 = await runCron(env, fetcher, T0 + 60_000);
    expect(r1).toEqual([{ guild: G, added: 2 }]);
    log.push({ id: id(3000), action_type: 20, user_id: '7', target_id: '11' });
    const r2 = await runCron(env, fetcher, T0 + 120_000);
    expect(r2[0]!.added).toBe(1);
    const r3 = await runCron(env, fetcher, T0 + 180_000);
    expect(r3[0]!.added).toBe(0);

    const signer = await loadSigner(env.SIGNING_JWK);
    const file = await buildExport(env, G, signer, T0);
    expect(file.entries.map((e) => e.an)).toEqual(['MEMBER_BAN_ADD', 'CHANNEL_DELETE', 'MEMBER_KICK']);
    expect(file.entries.some((e) => e.reason === 'before enable')).toBe(false);
    expect(file.checkpoints.length).toBe(2);
    const v = await verifyExport(file, signer.publicKey);
    expect(v.ok).toBe(true);
    expect(v.lastSignedSeq).toBe(3);
  });

  it('detects a row edited directly in the database', async () => {
    const log = [1, 2, 3].map((i) => ({ id: id(i * 1000), action_type: 22, reason: `r${i}` }));
    await enableGuild(env.DB, G, T0);
    await runCron(env, fakeDiscord(log).fetcher, T0 + 60_000);
    const row = await env.DB.prepare('SELECT body FROM entries WHERE guild_id = ? AND seq = 2').bind(G).first<{ body: string }>();
    await env.DB.prepare('UPDATE entries SET body = ? WHERE guild_id = ? AND seq = 2').bind(row!.body.replace('r2', 'ok'), G).run();
    const signer = await loadSigner(env.SIGNING_JWK);
    const v = await verifyExport(await buildExport(env, G, signer, T0, false), signer.publicKey);
    expect(v.ok).toBe(false);
    expect(v.firstBad).toBe(2);
  });

  it('two runs racing on the same guild write the batch once', async () => {
    const log = [1, 2].map((i) => ({ id: id(i * 1000), action_type: 22 }));
    await enableGuild(env.DB, G, T0);
    const g = (await getGuild(env.DB, G))!;
    const signer = await loadSigner(env.SIGNING_JWK);
    const { fetcher } = fakeDiscord(log);
    const results = await Promise.allSettled([ingestGuild(env, fetcher, signer, g, T0 + 1), ingestGuild(env, fetcher, signer, g, T0 + 2)]);
    const added = results.map((r) => (r.status === 'fulfilled' ? r.value.added : 0)).sort();
    expect(added).toEqual([0, 2]);
    const n = await env.DB.prepare('SELECT COUNT(*) AS n FROM entries').first<{ n: number }>();
    expect(n!.n).toBe(2);
    expect((await getGuild(env.DB, G))!.seq).toBe(2);
  });

  it('pauses a guild after repeated 403s but keeps its data', async () => {
    await enableGuild(env.DB, G, T0);
    const forbidden = async () => new Response('{}', { status: 403 });
    for (let i = 0; i < 12; i++) await runCron(env, forbidden, T0 + i);
    const g = await getGuild(env.DB, G);
    expect(g!.enabled).toBe(0);
    expect(g!.failures).toBe(12);
  });
});

describe('interactions', () => {
  let env: Env;
  let dk: CryptoKey;
  beforeEach(async () => ({ env, discordKey: dk } = await setup()));
  const call = async (body: object, ts?: number) => handleInteraction(await signedRequest(dk, body, ts), env, 'https://modseal.pages.dev', T0);

  it('answers PING and rejects bad or stale signatures', async () => {
    expect(await (await call({ type: 1 })).json()).toEqual({ type: 1 });
    const stale = await call({ type: 1 }, Math.floor(T0 / 1000) - 1000);
    expect(stale.status).toBe(401);
    const forged = await signedRequest(dk, { type: 1 });
    const tampered = new Request(forged.url, { method: 'POST', body: JSON.stringify({ type: 2 }), headers: forged.headers });
    expect((await handleInteraction(tampered, env, '', T0)).status).toBe(401);
    expect(await verifyInteraction(env.DISCORD_PUBLIC_KEY!, null, '1', '')).toBe(false);
  });

  it('enforces permissions', async () => {
    expect(await content(await call(cmd('enable', '0')))).toContain('View Audit Log');
    expect(await content(await call(cmd('enable', VIEW_PERMS)))).toContain('Manage Server');
    expect(await content(await call(cmd('export', VIEW_PERMS)))).toContain('Manage Server');
    expect(await content(await call(cmd('enable')))).toContain('Modseal is on');
    expect(await content(await call(cmd('status', VIEW_PERMS)))).toContain('0 actions sealed');
  });

  it('verify and export work end to end; export links cannot be forged', async () => {
    await call(cmd('enable'));
    await runCron(env, fakeDiscord([{ id: id(1000), action_type: 22 }]).fetcher, T0 + 60_000);
    expect(await content(await call(cmd('verify', VIEW_PERMS)))).toContain('Chain intact: 1 actions');
    const text = await content(await call(cmd('export')));
    const url = new URL(text.match(/https:\/\/\S+/)![0]);
    const g = url.searchParams.get('g')!;
    const exp = Number(url.searchParams.get('exp'));
    const sig = url.searchParams.get('sig')!;
    expect(await checkExportLink(env.ADMIN_SECRET!, g, exp, sig)).toBe(true);
    expect(await checkExportLink(env.ADMIN_SECRET!, '999', exp, sig)).toBe(false);
    expect(await checkExportLink(env.ADMIN_SECRET!, g, exp + 1, sig)).toBe(false);
    expect(await checkExportLink(env.ADMIN_SECRET!, g, exp, b64url(new Uint8Array(32)))).toBe(false);
    expect(sig).toBe(await signExportLink(env.ADMIN_SECRET!, g, exp));
  });

  it('disable with purge deletes everything', async () => {
    await call(cmd('enable'));
    await runCron(env, fakeDiscord([{ id: id(1000), action_type: 22 }]).fetcher, T0 + 60_000);
    expect(await content(await call(cmd('disable', ADMIN_PERMS, [{ name: 'purge', type: 5, value: true }])))).toContain('deleted');
    expect(await getGuild(env.DB, G)).toBeNull();
    expect((await env.DB.prepare('SELECT COUNT(*) AS n FROM entries').first<{ n: number }>())!.n).toBe(0);
  });
});

describe('review fixes', () => {
  let env: Env;
  let dk: CryptoKey;
  beforeEach(async () => ({ env, discordKey: dk } = await setup()));
  const call = async (body: object) => handleInteraction(await signedRequest(dk, body), env, 'https://modseal.pages.dev', T0);

  it('a replayed interaction runs only once', async () => {
    const body = cmd('enable');
    expect((await call(body)).status).toBe(200);
    expect((await call(body)).status).toBe(409);
  });

  it('rejects oversized bodies before reading them', async () => {
    const req = new Request('https://x/api/interactions', { method: 'POST', body: 'x', headers: { 'content-length': '999999' } });
    expect((await handleInteraction(req, env, '', T0)).status).toBe(413);
  });

  it('a purge during a running ingest leaves nothing behind', async () => {
    await enableGuild(env.DB, G, T0);
    const g = (await getGuild(env.DB, G))!;
    const signer = await loadSigner(env.SIGNING_JWK);
    const { disableGuild } = await import('../server/core');
    await disableGuild(env.DB, G, true); // happens while the cron run is fetching
    await ingestGuild(env, fakeDiscord([{ id: id(1000), action_type: 22 }]).fetcher, signer, g, T0 + 1);
    expect((await env.DB.prepare('SELECT COUNT(*) AS n FROM entries').first<{ n: number }>())!.n).toBe(0);
    expect((await env.DB.prepare('SELECT COUNT(*) AS n FROM checkpoints').first<{ n: number }>())!.n).toBe(0);
  });

  it('a disable during a running ingest is not undone (success or error path)', async () => {
    await enableGuild(env.DB, G, T0);
    const g = (await getGuild(env.DB, G))!;
    const signer = await loadSigner(env.SIGNING_JWK);
    const { disableGuild } = await import('../server/core');
    await disableGuild(env.DB, G, false);
    await ingestGuild(env, async () => new Response('{}', { status: 500 }), signer, g, T0 + 1);
    expect((await getGuild(env.DB, G))!.enabled).toBe(0);
    await ingestGuild(env, fakeDiscord([{ id: id(1000), action_type: 22 }]).fetcher, signer, g, T0 + 2);
    expect((await getGuild(env.DB, G))!.seq).toBe(0);
  });

  it('re-enabling skips what happened while it was off', async () => {
    const log = [{ id: id(1000), action_type: 22, reason: 'while on' }];
    const { fetcher } = fakeDiscord(log);
    await enableGuild(env.DB, G, T0);
    await runCron(env, fetcher, T0 + 1500);
    const { disableGuild } = await import('../server/core');
    await disableGuild(env.DB, G, false);
    log.push({ id: id(5000), action_type: 22, reason: 'while off' });
    await enableGuild(env.DB, G, T0 + 10_000);
    log.push({ id: id(20_000), action_type: 20, reason: 'after re-enable' });
    await runCron(env, fetcher, T0 + 30_000);
    const signer = await loadSigner(env.SIGNING_JWK);
    const file = await buildExport(env, G, signer, T0);
    expect(file.entries.map((e) => e.reason)).toEqual(['while on', 'after re-enable']);
    expect((await verifyExport(file, signer.publicKey)).sealed).toBe(true);
  });

  it('export seals the newest entry; /verify judges only stored seals', async () => {
    await enableGuild(env.DB, G, T0);
    await runCron(env, fakeDiscord([{ id: id(1000), action_type: 22 }]).fetcher, T0 + 2000);
    await env.DB.prepare('DELETE FROM checkpoints').run(); // lose the stored seal
    const signer = await loadSigner(env.SIGNING_JWK);
    expect((await verifyExport(await buildExport(env, G, signer, T0), signer.publicKey)).sealed).toBe(true);
    const { verifyGuild } = await import('../server/core');
    const v = await verifyGuild(env, G, signer, T0);
    expect(v.sealed).toBe(false);
  });
});

describe('admin keys', () => {
  it('needs the derived key for that purpose only', async () => {
    const secret = 's'.repeat(40);
    const cron = await derivedSecret(secret, 'cron');
    const req = (k: string) => new Request('https://x', { headers: { 'x-modseal-key': k } });
    expect(await isAdmin(req(cron), secret, 'cron')).toBe(true);
    expect(await isAdmin(req(cron), secret, 'admin')).toBe(false);
    expect(await isAdmin(req(secret), secret, 'cron')).toBe(false);
    expect(await isAdmin(req(cron), 'short', 'cron')).toBe(false);
  });
});
