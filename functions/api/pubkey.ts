import { loadSigner } from '../../server/core';
import type { Env } from '../../server/env';
import { json } from '../../server/util';

// The public half of the checkpoint signing key. The verifier pins this.
export const onRequestGet: PagesFunction<Env> = async (ctx) => {
  try {
    const s = await loadSigner(ctx.env.SIGNING_JWK);
    return json(
      { alg: 'Ed25519', key: s.publicKey, app_id: ctx.env.DISCORD_APP_ID ?? null },
      200,
      { 'Cache-Control': 'public, max-age=300' },
    );
  } catch {
    return json({ error: 'not_configured' }, 503);
  }
};
