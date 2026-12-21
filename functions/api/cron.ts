import { runCron } from '../../server/core';
import type { Env } from '../../server/env';
import { isAdmin, json } from '../../server/util';

// Called every few minutes by the scheduled GitHub Action (header x-modseal-key).
export const onRequestPost: PagesFunction<Env> = async (ctx) => {
  if (!(await isAdmin(ctx.request, ctx.env.ADMIN_SECRET, 'cron'))) return json({ error: 'forbidden' }, 403);
  if (!ctx.env.DISCORD_BOT_TOKEN || !ctx.env.SIGNING_JWK) return json({ error: 'not_configured' }, 503);
  const report = await runCron(ctx.env, (u, i) => fetch(u, i), Date.now());
  return json({ ok: true, guilds: report.length, added: report.reduce((n, r) => n + r.added, 0), errors: report.filter((r) => r.error !== undefined).length });
};
