import { buildExport, loadSigner } from '../../server/core';
import type { Env } from '../../server/env';
import { checkExportLink, json } from '../../server/util';

// Signed, short-lived download link handed out by /modseal export.
export const onRequestGet: PagesFunction<Env> = async (ctx) => {
  const u = new URL(ctx.request.url);
  const g = u.searchParams.get('g') ?? '';
  const exp = Number(u.searchParams.get('exp'));
  const sig = u.searchParams.get('sig') ?? '';
  if (!/^\d{1,25}$/.test(g) || !Number.isSafeInteger(exp) || !ctx.env.ADMIN_SECRET || ctx.env.ADMIN_SECRET.length < 32) return json({ error: 'not_found' }, 404);
  if (exp < Math.floor(Date.now() / 1000)) return json({ error: 'expired' }, 410);
  if (!(await checkExportLink(ctx.env.ADMIN_SECRET, g, exp, sig))) return json({ error: 'not_found' }, 404);
  const signer = await loadSigner(ctx.env.SIGNING_JWK);
  const file = await buildExport(ctx.env, g, signer, Date.now());
  return new Response(JSON.stringify(file, null, 1), {
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': `attachment; filename="modseal-${g}.json"`,
      'Cache-Control': 'no-store',
    },
  });
};
