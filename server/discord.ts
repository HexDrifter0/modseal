import { LIMITS } from './env';

export const API = 'https://discord.com/api/v10';
export const USER_AGENT = 'DiscordBot (https://github.com/HexDrifter0/modseal, 1.0)';

// Discord permission bits we care about.
export const PERM = {
  MANAGE_GUILD: 1n << 5n,
  VIEW_AUDIT_LOG: 1n << 7n,
  ADMINISTRATOR: 1n << 3n,
};

/** Audit log action types (https://discord.com/developers/docs/resources/audit-log). */
export const ACTIONS: Record<number, string> = {
  1: 'GUILD_UPDATE',
  10: 'CHANNEL_CREATE',
  11: 'CHANNEL_UPDATE',
  12: 'CHANNEL_DELETE',
  13: 'CHANNEL_OVERWRITE_CREATE',
  14: 'CHANNEL_OVERWRITE_UPDATE',
  15: 'CHANNEL_OVERWRITE_DELETE',
  20: 'MEMBER_KICK',
  21: 'MEMBER_PRUNE',
  22: 'MEMBER_BAN_ADD',
  23: 'MEMBER_BAN_REMOVE',
  24: 'MEMBER_UPDATE',
  25: 'MEMBER_ROLE_UPDATE',
  26: 'MEMBER_MOVE',
  27: 'MEMBER_DISCONNECT',
  28: 'BOT_ADD',
  30: 'ROLE_CREATE',
  31: 'ROLE_UPDATE',
  32: 'ROLE_DELETE',
  33: 'ROLE_REORDER', // undocumented, seen live when a role is moved
  40: 'INVITE_CREATE',
  41: 'INVITE_UPDATE',
  42: 'INVITE_DELETE',
  50: 'WEBHOOK_CREATE',
  51: 'WEBHOOK_UPDATE',
  52: 'WEBHOOK_DELETE',
  60: 'EMOJI_CREATE',
  61: 'EMOJI_UPDATE',
  62: 'EMOJI_DELETE',
  72: 'MESSAGE_DELETE',
  73: 'MESSAGE_BULK_DELETE',
  74: 'MESSAGE_PIN',
  75: 'MESSAGE_UNPIN',
  80: 'INTEGRATION_CREATE',
  81: 'INTEGRATION_UPDATE',
  82: 'INTEGRATION_DELETE',
  121: 'APPLICATION_COMMAND_PERMISSION_UPDATE',
  140: 'AUTO_MODERATION_RULE_CREATE',
  141: 'AUTO_MODERATION_RULE_UPDATE',
  142: 'AUTO_MODERATION_RULE_DELETE',
  143: 'AUTO_MODERATION_BLOCK_MESSAGE',
  144: 'AUTO_MODERATION_FLAG_TO_CHANNEL',
  145: 'AUTO_MODERATION_USER_COMMUNICATION_DISABLED',
};

export interface AuditEntry {
  id: string;
  action_type: number;
  user_id?: string | null;
  target_id?: string | null;
  reason?: string;
  changes?: Array<{ key: string }>;
}

export interface Fact {
  aid: string;
  at: number;
  an: string;
  actor: string | null;
  target: string | null;
  reason: string | null;
  changes: string[];
}

const ID = /^\d{1,25}$/;

/** Keep only what the log needs: ids, action, reason, which fields changed. Never values, never content. */
export function toFact(a: AuditEntry): Fact | null {
  if (!a || typeof a.id !== 'string' || !ID.test(a.id) || !Number.isSafeInteger(a.action_type)) return null;
  const keys = Array.isArray(a.changes)
    ? [...new Set(a.changes.map((c) => (c && typeof c.key === 'string' ? c.key.slice(0, 64) : '')).filter(Boolean))].sort()
    : [];
  const reason = typeof a.reason === 'string' && a.reason.trim() ? a.reason.slice(0, LIMITS.reasonMax) : null;
  return {
    aid: a.id,
    at: a.action_type,
    an: ACTIONS[a.action_type] ?? `ACTION_${a.action_type}`,
    actor: typeof a.user_id === 'string' && ID.test(a.user_id) ? a.user_id : null,
    target: typeof a.target_id === 'string' && ID.test(a.target_id) ? a.target_id : null,
    reason,
    changes: keys.slice(0, 32),
  };
}

export type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;

export class DiscordError extends Error {
  constructor(public status: number) {
    super(`discord ${status}`);
  }
}

/** Fetch audit log entries newer than `after`, oldest first, up to `pages` x 100. */
export async function fetchAuditAfter(
  fetcher: Fetcher,
  token: string,
  guildId: string,
  after: string,
  pages = LIMITS.pagesPerGuild,
): Promise<AuditEntry[]> {
  const out: AuditEntry[] = [];
  let cursor = after;
  for (let p = 0; p < pages; p++) {
    const url = `${API}/guilds/${guildId}/audit-logs?limit=100&after=${cursor}`;
    const r = await fetcher(url, { headers: { Authorization: `Bot ${token}`, 'User-Agent': USER_AGENT } });
    if (!r.ok) throw new DiscordError(r.status);
    const body = (await r.json()) as { audit_log_entries?: AuditEntry[] };
    const batch = (body.audit_log_entries ?? []).filter((e) => e && typeof e.id === 'string' && ID.test(e.id));
    batch.sort((a, b) => (BigInt(a.id) < BigInt(b.id) ? -1 : 1));
    const fresh = batch.filter((e) => BigInt(e.id) > BigInt(cursor));
    out.push(...fresh);
    if (batch.length < 100 || fresh.length === 0) break;
    cursor = fresh[fresh.length - 1]!.id;
  }
  // Dedupe and keep strict order.
  const seen = new Set<string>();
  return out.filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true)));
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2) throw new Error('bad hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Verify a Discord interaction request (Ed25519 over timestamp + raw body). */
export async function verifyInteraction(
  publicKeyHex: string,
  signatureHex: string | null,
  timestamp: string | null,
  body: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<boolean> {
  if (!signatureHex || !timestamp || !/^\d{1,12}$/.test(timestamp)) return false;
  // Reject stale requests (replay window 5 minutes).
  if (Math.abs(nowSec - Number(timestamp)) > 300) return false;
  try {
    const key = await crypto.subtle.importKey('raw', hexToBytes(publicKeyHex), { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify('Ed25519', key, hexToBytes(signatureHex), new TextEncoder().encode(timestamp + body));
  } catch {
    return false;
  }
}

export function hasPerm(permissions: string | undefined, bit: bigint): boolean {
  if (!permissions || !/^\d+$/.test(permissions)) return false;
  const p = BigInt(permissions);
  return (p & PERM.ADMINISTRATOR) !== 0n || (p & bit) !== 0n;
}

export const COMMANDS = [
  {
    name: 'modseal',
    description: 'Tamper-evident moderation log',
    dm_permission: false,
    contexts: [0],
    default_member_permissions: String(PERM.VIEW_AUDIT_LOG),
    options: [
      { type: 1, name: 'enable', description: 'Start recording this server’s mod actions (Manage Server)' },
      {
        type: 1,
        name: 'disable',
        description: 'Stop recording (Manage Server)',
        options: [{ type: 5, name: 'purge', description: 'Also delete everything stored for this server', required: false }],
      },
      { type: 1, name: 'status', description: 'How many actions are sealed and when the last checkpoint was signed' },
      { type: 1, name: 'verify', description: 'Recheck the whole chain and every signature now' },
      { type: 1, name: 'export', description: 'Get a 15-minute link to download the log for the public verifier (Manage Server)' },
    ],
  },
];
