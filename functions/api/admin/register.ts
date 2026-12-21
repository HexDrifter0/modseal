import { API, COMMANDS, USER_AGENT } from '../../../server/discord';
import type { Env } from '../../../server/env';
import { isAdmin, json } from '../../../server/util';

// One-time: register the /modseal slash command. The bot token never leaves Cloudflare.
export const onRequestPost: PagesFunction<Env> = async (ctx) => {
  if (!(await isAdmin(ctx.request, ctx.env.ADMIN_SECRET, 'admin'))) return json({ error: 'forbidden' }, 403);
  const { DISCORD_APP_ID: app, DISCORD_BOT_TOKEN: token } = ctx.env;
  if (!app || !token) return json({ error: 'not_configured' }, 503);
  const r = await fetch(`${API}/applications/${app}/commands`, {
    method: 'PUT',
    headers: { Authorization: `Bot ${token}`, 'Content-Type': 'application/json', 'User-Agent': USER_AGENT },
    body: JSON.stringify(COMMANDS),
  });
  return json({ ok: r.ok, status: r.status });
};
