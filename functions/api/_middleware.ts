import type { Env } from '../../server/env';

// Unhandled routes and unexpected errors return plain JSON, never stack traces.
export const onRequest: PagesFunction<Env> = async (ctx) => {
  try {
    return await ctx.next();
  } catch {
    return new Response(JSON.stringify({ error: 'server_error' }), {
      status: 500,
      headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
    });
  }
};
