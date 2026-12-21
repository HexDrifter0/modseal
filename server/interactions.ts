import type { VerifyResult } from '../src/chain';
import { disableGuild, enableGuild, getGuild, loadSigner, verifyGuild } from './core';
import { hasPerm, PERM, verifyInteraction } from './discord';
import { LIMITS, type Env } from './env';
import { json, signExportLink } from './util';

const EPHEMERAL = 64;

function reply(content: string): Response {
  return json({ type: 4, data: { content, flags: EPHEMERAL, allowed_mentions: { parse: [] } } });
}

export function describe(r: VerifyResult): string {
  if (r.entries === 0) return 'Nothing sealed yet. Actions show up a few minutes after they happen.';
  if (r.ok) {
    const tail = r.unsignedTail ? ` ⚠️ ${r.unsignedTail} newest not signed yet, so they can’t be proven until the next seal.` : '';
    return `✅ Chain intact: ${r.entries} actions, ${r.validCheckpoints} valid signatures, signed up to #${r.lastSignedSeq}.${tail}`;
  }
  const first = r.problems[0];
  const what =
    first?.kind === 'missing'
      ? `entries cut off after #${first.have}`
      : first?.kind === 'key'
        ? 'signed with a different key'
        : r.firstBad !== null
          ? `first broken entry: #${r.firstBad}`
          : 'malformed data';
  return `❌ Tampering detected (${what}). ${r.problems.length} problem(s) found.`;
}

export async function handleInteraction(req: Request, env: Env, origin: string, nowMs = Date.now()): Promise<Response> {
  const len = Number(req.headers.get('content-length') ?? '0');
  if (!Number.isFinite(len) || len > 64_000) return json({ error: 'too_large' }, 413);
  const body = await req.text();
  if (new TextEncoder().encode(body).length > 64_000) return json({ error: 'too_large' }, 413);
  const ok = await verifyInteraction(
    env.DISCORD_PUBLIC_KEY ?? '',
    req.headers.get('x-signature-ed25519'),
    req.headers.get('x-signature-timestamp'),
    body,
    Math.floor(nowMs / 1000),
  );
  if (!ok) return new Response('invalid request signature', { status: 401 });

  let i: {
    id?: string;
    type: number;
    guild_id?: string;
    member?: { permissions?: string };
    data?: { name?: string; options?: Array<{ name: string; options?: Array<{ name: string; value: unknown }> }> };
  };
  try {
    i = JSON.parse(body);
  } catch {
    return json({ error: 'bad_json' }, 400);
  }
  if (i.type === 1) return json({ type: 1 }); // PING
  // Replay guard: each signed interaction runs once.
  if (typeof i.id !== 'string' || !/^\d{1,25}$/.test(i.id)) return json({ error: 'bad_request' }, 400);
  const nowSec = Math.floor(nowMs / 1000);
  const fresh = await env.DB.prepare('INSERT OR IGNORE INTO seen (id, at) VALUES (?, ?)').bind(i.id, nowSec).run();
  if (!fresh.meta?.changes) return json({ error: 'replay' }, 409);
  await env.DB.prepare('DELETE FROM seen WHERE at < ?').bind(nowSec - 900).run();
  if (i.type !== 2 || i.data?.name !== 'modseal') return reply('Unknown command.');
  if (!i.guild_id || !/^\d{1,25}$/.test(i.guild_id)) return reply('Use this inside a server.');

  const sub = i.data.options?.[0];
  const perms = i.member?.permissions;
  const guildId = i.guild_id;
  const canManage = hasPerm(perms, PERM.MANAGE_GUILD);
  const canView = canManage || hasPerm(perms, PERM.VIEW_AUDIT_LOG);
  if (!canView) return reply('You need View Audit Log to use Modseal.');

  switch (sub?.name) {
    case 'enable': {
      if (!canManage) return reply('Only members with Manage Server can turn Modseal on.');
      const r = await enableGuild(env.DB, guildId, nowMs);
      return reply(
        r === 'already'
          ? 'Modseal is already recording this server.'
          : '🔏 Modseal is on. From now on, every moderation action in the audit log gets chained and signed every few minutes. Older history isn’t imported. The bot only needs **View Audit Log**; it never reads messages.',
      );
    }
    case 'disable': {
      if (!canManage) return reply('Only members with Manage Server can turn Modseal off.');
      const purge = sub.options?.find((o) => o.name === 'purge')?.value === true;
      await disableGuild(env.DB, guildId, purge);
      return reply(purge ? 'Modseal is off and everything stored for this server was deleted.' : 'Modseal is off. The sealed log is kept; use `purge` to delete it.');
    }
    case 'status': {
      const g = await getGuild(env.DB, guildId);
      if (!g) return reply('Modseal is not on here. A server manager can run `/modseal enable`.');
      const state = g.enabled ? 'recording' : 'paused';
      return reply(`Modseal is ${state}. ${g.seq} actions sealed. Head: \`${g.head.slice(0, 16)}…\`. Last check: ${g.last_run ?? 'not yet'}.`);
    }
    case 'verify': {
      const signer = await loadSigner(env.SIGNING_JWK);
      return reply(describe(await verifyGuild(env, guildId, signer, nowMs)));
    }
    case 'export': {
      if (!canManage) return reply('Only members with Manage Server can export the log.');
      if (!env.ADMIN_SECRET || env.ADMIN_SECRET.length < 32) return reply('Export is not configured.');
      const g = await getGuild(env.DB, guildId);
      if (!g) return reply('Nothing to export: Modseal is not on here.');
      const exp = Math.floor(nowMs / 1000) + LIMITS.exportSeconds;
      const sig = await signExportLink(env.ADMIN_SECRET, guildId, exp);
      const url = `${origin}/api/export?g=${guildId}&exp=${exp}&sig=${sig}`;
      return reply(`Download (valid 15 min): ${url}\nThen drop the file on ${origin}/#verify to check it yourself, in your browser.`);
    }
    default:
      return reply('Unknown subcommand.');
  }
}

